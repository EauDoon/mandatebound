import { constants } from "node:fs";
import { link, lstat, mkdir, open, opendir, unlink } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { dirname, join } from "node:path";
import { canonicalBytes, isSha256Digest, sha256Bytes } from "./canonical.js";
import { exactKeys, isPlainObject } from "./casepack/primitives.js";
import { actOnGovernanceCase, GovernanceError, governanceEventHead, governanceJournalHeads, handoffGovernanceCase,
  refreshGovernanceCase, verifyGovernanceJournal, type CaseFile } from "./case-governance.js";
import type { CaseAssessmentInput } from "./operator.js";
import { StoreError } from "./store.js";
import { parseStrictJson } from "./strict-json.js";

const MAX_BYTES = 1_048_576;
const MAX_RECORDS = 512;
const BACKUP_FORMAT = "MandateBoundCustodyBackup/v1";
const ADVANCE_FORMAT = "MandateBoundCustodyAdvance/v1";
// Permit the bounded backup envelope around a v1 case at its exact canonical limit.
const BACKUP_LIMITS = { maxBytes: MAX_BYTES + 1024, maxNodes: 100_016, maxDepth: 34 };
const pattern = /^\d{4}\.json$/u;
const staging = /^\.pending-[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}$/u;
const slot = (n: number) => String(n).padStart(4, "0") + ".json";
const code = (e: unknown) => (e as NodeJS.ErrnoException | null)?.code;
const invalid = (detail = "Malformed revision record.") => new GovernanceError(false, "Invalid local custody journal. " + detail);
const conflict = () => new GovernanceError(true, "A different revision occupies this head, or the supplied head is stale.");
const unavailable = () => new StoreError("ALB_STORE_OPEN", "Local custody directory unavailable.");

// The custodian controls this directory and its ancestry. Symlinks and special files
// are never accepted as journals. Staging debris does not occupy a revision.
async function checkDirectory(directory: string) {
  if (!(await lstat(directory)).isDirectory()) throw invalid("Expected a directory.");
}
async function slots(directory: string): Promise<number> {
  await checkDirectory(directory);
  const names: string[] = [];
  const dir = await opendir(directory);
  for await (const entry of dir) {
    if (staging.test(entry.name)) continue;
    if (!pattern.test(entry.name) || names.length >= MAX_RECORDS) throw invalid("Unexpected directory contents.");
    names.push(entry.name);
  }
  names.sort();
  if (names.some((name, i) => name !== slot(i))) throw invalid("Missing revision.");
  return names.length;
}

async function readSlot(directory: string, index: number, remaining: number) {
  const path = join(directory, slot(index));
  const stat = await lstat(path);
  if (!stat.isFile() || stat.size > Math.min(remaining, index === 0 ? BACKUP_LIMITS.maxBytes : MAX_BYTES)) throw invalid("Expected a bounded regular revision file.");
  const handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const actual = await handle.stat();
    if (!actual.isFile() || actual.size !== stat.size) throw invalid("Revision file changed during open.");
    // Windows path-based metadata can lack the identity fields available from
    // a handle. Check the named entry again and validate the bytes against the
    // journal digest. Keep the inode comparison on POSIX.
    if (process.platform === "win32") {
      if (!(await lstat(path)).isFile()) throw invalid("Revision path changed during open.");
    } else if (actual.dev !== stat.dev || actual.ino !== stat.ino) throw invalid("Revision identity changed during open.");
    const bytes = Buffer.alloc(stat.size + 1);
    let used = 0;
    while (used < bytes.length) {
      const { bytesRead } = await handle.read(bytes, used, bytes.length - used, used);
      if (!bytesRead) break;
      used += bytesRead;
    }
    if (used !== stat.size) throw invalid("Revision length changed during read.");
    let record: unknown;
    try {
      record = parseStrictJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes.subarray(0, used)), index === 0 ? BACKUP_LIMITS : {});
    } catch { throw invalid("Invalid UTF-8 or strict JSON record."); }
    return { record, size: used };
  } finally { await handle.close(); }
}

async function syncDirectory(path: string) {
  if (process.platform === "win32") return; // Node cannot flush a directory handle on Windows.
  const handle = await open(path, "r");
  try { await handle.sync(); } finally { await handle.close(); }
}

// A hard link to a fully written inode reserves a revision atomically on supported
// local filesystems. The caller examines an occupied slot to distinguish replay.
async function publish(directory: string, index: number, record: unknown) {
  const bytes = canonicalBytes(record, index === 0 ? BACKUP_LIMITS : {});
  const temp = join(directory, ".pending-" + randomUUID());
  const handle = await open(temp, "wx", 0o600);
  try {
    try { await handle.writeFile(bytes); await handle.sync(); }
    finally { await handle.close(); }
    try { await link(temp, join(directory, slot(index))); }
    catch (error) {
      if (code(error) !== "EEXIST") throw error;
      await syncDirectory(directory);
      return false;
    }
    await syncDirectory(directory);
    return true;
  } finally { await unlink(temp).catch(() => undefined); }
}

function backupFor(caseFile: CaseFile, importHead: string) {
  const material = { format: BACKUP_FORMAT, caseFile, importHead };
  return { ...material, backupDigest: sha256Bytes(canonicalBytes(material, BACKUP_LIMITS)) };
}

function readBackup(value: unknown) {
  if (!isPlainObject(value) || !exactKeys(value, ["format", "caseFile", "importHead", "backupDigest"])
    || value.format !== BACKUP_FORMAT || !isSha256Digest(value.importHead) || !isSha256Digest(value.backupDigest)
    || !isPlainObject(value.caseFile)) throw invalid("Expected a bounded custody backup.");
  const file = verifyGovernanceJournal(value.caseFile, value.caseFile.head);
  const backup = backupFor(file, value.importHead);
  if (value.backupDigest !== backup.backupDigest) throw conflict();
  const heads = governanceJournalHeads(file);
  const index = heads.indexOf(value.importHead);
  if (index === -1) throw conflict();
  const positions = heads.slice(index).map((head, offset) => ({ head, length: index + offset + 1 }));
  return { backup, file, positions };
}

function readStart(record: unknown) {
  if (isPlainObject(record) && record.format === BACKUP_FORMAT) return readBackup(record);
  const file = verifyGovernanceJournal(record, (record as Partial<CaseFile> | null)?.head);
  return { file, positions: [{ head: file.head, length: file.events.length }] };
}
// A requested position can lie inside a restored checkpoint or advance record.
// Finish checking that physical record before returning its verified snapshot.
async function readRecords(directory: string, count: number, through?: string) {
  // One full starting case plus subsequent events. Per-record envelopes add under
  // 256 bytes per event to the canonical case's existing 1 MiB limit.
  let remaining = BACKUP_LIMITS.maxBytes + MAX_RECORDS * 256;
  const start = await readSlot(directory, 0, remaining);
  remaining -= start.size;
  const { file: first, positions } = readStart(start.record);
  const events = [...first.events];
  let head = first.head;
  let reached = through !== undefined && positions.some(position => position.head === through);
  for (let i = 1; i < count && !reached; i++) {
    const { record, size } = await readSlot(directory, i, remaining).catch((error: unknown) => {
      if (through !== undefined && code(error) === "ENOENT") {
        throw new GovernanceError(true, "The confirmed recovery head was not reached before the next missing custody revision.");
      }
      throw error;
    });
    remaining -= size;
    if (!isPlainObject(record) || record.previous !== head || !isSha256Digest(record.head)) throw invalid();
    let suffix: unknown[];
    if (record.format === ADVANCE_FORMAT) {
      if (!exactKeys(record, ["format", "previous", "head", "events"]) || !Array.isArray(record.events)
        || !record.events.length || events.length + record.events.length > MAX_RECORDS) throw invalid();
      suffix = record.events;
    } else {
      if (!exactKeys(record, ["previous", "head", "event"])) throw invalid();
      suffix = [record.event];
    }
    for (const event of suffix) {
      if (!isPlainObject(event)) throw invalid();
      head = governanceEventHead(head, event);
      events.push(event);
      positions.push({ head, length: events.length });
      if (head === through) reached = true;
    }
    if (head !== record.head) throw invalid();
  }
  if (through !== undefined && !reached) throw conflict();
  return { file: verifyGovernanceJournal({ format: first.format, events, head }, head), positions };
}
async function history(directory: string) {
  const count = await slots(directory);
  if (count === 0) throw unavailable();
  return { ...await readRecords(directory, count), nextSlot: count };
}
function receipt(committedHead: string, replayed: boolean) {
  return { format: "MandateBoundCustodyReceipt/v1", committedHead, replayed };
}
async function filesystem<T>(work: () => Promise<T>) {
  try { return await work(); } catch (error) {
    if (error instanceof GovernanceError || error instanceof StoreError) throw error;
    if (typeof code(error) === "string" && !code(error)?.startsWith("ALB_")) throw unavailable();
    throw error;
  }
}

async function seedCustody(directory: string, initialRecord: unknown, importHead: string, throughHead: string) {
  return filesystem(async () => {
    try { await mkdir(directory, { mode: 0o700 }); }
    catch (error) { if (code(error) !== "EEXIST") throw error; }
    await syncDirectory(dirname(directory));
    const count = await slots(directory);
    if (count === 0 && await publish(directory, 0, initialRecord)) return receipt(throughHead, false);
    const { positions } = await history(directory);
    if (positions[0]?.head !== importHead || !positions.some(position => position.head === throughHead)) throw conflict();
    await syncDirectory(directory);
    return receipt(throughHead, true);
  });
}

export async function initializeCustody(directory: string, caseFile: unknown, pin: unknown, evidence: CaseAssessmentInput) {
  const verified = handoffGovernanceCase(caseFile, pin, evidence);
  return seedCustody(directory, caseFile, verified.head, verified.head);
}

/** Capture the original import boundary and every later committed transition at the pinned tip. */
export async function backupCustody(directory: string, pin: unknown, expectedImportHead: unknown, evidence: CaseAssessmentInput) {
  if (!isSha256Digest(expectedImportHead)) throw invalid("An independent import head is required.");
  return filesystem(async () => {
    const { file, positions } = await history(directory);
    if (positions[0]!.head !== expectedImportHead) throw conflict();
    handoffGovernanceCase(file, pin, evidence);
    return backupFor(file, expectedImportHead);
  });
}

/** Recover one externally confirmed cutoff, without reading later revision files or writing to the source. */
export async function recoverCustodyPrefix(directory: string, pin: unknown, expectedImportHead: unknown, evidence: CaseAssessmentInput) {
  if (!isSha256Digest(pin) || !isSha256Digest(expectedImportHead)) {
    throw invalid("Independent recovery and original import heads are required.");
  }
  return filesystem(async () => {
    await checkDirectory(directory);
    const { file, positions } = await readRecords(directory, MAX_RECORDS, pin);
    if (positions[0]!.head !== expectedImportHead) throw conflict();
    const cutoff = positions.find(position => position.head === pin)!;
    const prefix = { format: file.format, events: file.events.slice(0, cutoff.length), head: pin };
    handoffGovernanceCase(prefix, pin, evidence);
    return { format: "MandateBoundCustodyRecovery/v1", scope: "confirmed-prefix-only", backup: backupFor(prefix, expectedImportHead) };
  });
}

function confirmedBackup(value: unknown, expectedBackupDigest: unknown,
  pin: unknown, expectedImportHead: unknown, evidence: CaseAssessmentInput) {
  if (![expectedBackupDigest, pin, expectedImportHead].every(isSha256Digest)) throw invalid("Independent backup, tip and import pins are required.");
  const parsed = readBackup(value);
  const { backup, file } = parsed;
  if (backup.backupDigest !== expectedBackupDigest || backup.importHead !== expectedImportHead || file.head !== pin) throw conflict();
  handoffGovernanceCase(file, pin, evidence);
  return parsed;
}

/** Validate pins and evidence before publishing the entire recovery point as a single initial slot. */
export async function restoreCustody(directory: string, value: unknown, expectedBackupDigest: unknown,
  pin: unknown, expectedImportHead: unknown, evidence: CaseAssessmentInput) {
  const { backup, file } = confirmedBackup(value, expectedBackupDigest, pin, expectedImportHead, evidence);
  return seedCustody(directory, backup, backup.importHead, file.head);
}

/** Append only the confirmed backup suffix; existing local revision files remain in place. */
export async function advanceCustody(directory: string, value: unknown, expectedBackupDigest: unknown,
  pin: unknown, expectedImportHead: unknown, localPin: unknown, evidence: CaseAssessmentInput) {
  if (!isSha256Digest(localPin)) throw invalid("An independent starting head for this directory is required.");
  const { backup, file, positions } = confirmedBackup(value, expectedBackupDigest, pin, expectedImportHead, evidence);
  const start = positions.find(position => position.head === localPin);
  if (!start || start.head === file.head) throw conflict();
  return filesystem(async () => {
    const local = await history(directory);
    if (local.positions[0]!.head !== backup.importHead) throw conflict();
    if (!local.positions.some(position => position.head === file.head)) {
      if (local.file.head !== localPin) throw conflict();
      const record = { format: ADVANCE_FORMAT, previous: localPin, head: file.head, events: file.events.slice(start.length) };
      if (await publish(directory, local.nextSlot, record)) return receipt(file.head, false);
      // A racing writer may have published this target or a conflicting successor.
      const winner = await history(directory);
      if (!winner.positions.some(position => position.head === file.head)) throw conflict();
    }
    await syncDirectory(directory);
    return receipt(file.head, true);
  });
}

type Mutation = { kind: "act"; event: unknown } | { kind: "refresh"; evidence: CaseAssessmentInput; actor: unknown; at: unknown; reason: unknown };
export async function transactCustody(directory: string, pin: unknown, mutation: Mutation) {
  if (!isSha256Digest(pin)) throw new GovernanceError(false, "An independently retained case head is required.");
  return filesystem(async () => {
    const { file, positions, nextSlot } = await history(directory);
    const previous = positions.findIndex(position => position.head === pin);
    if (previous === -1) throw conflict();
    const prefix = { ...file, head: pin, events: file.events.slice(0, positions[previous]!.length) };
    const candidate = mutation.kind === "act" ? actOnGovernanceCase(prefix, pin, mutation.event)
      : refreshGovernanceCase(prefix, pin, mutation.evidence, mutation.actor, mutation.at, mutation.reason);
    const index = previous + 1;
    const next = positions[index];
    if (next !== undefined) {
      if (next.head !== candidate.head) throw conflict();
      await syncDirectory(directory);
      return receipt(candidate.head, true);
    }
    const record = { previous: pin, event: candidate.events.at(-1), head: candidate.head };
    // A restored checkpoint can hold multiple logical positions in slot zero.
    if (await publish(directory, nextSlot, record)) return receipt(candidate.head, false);
    // Another process won this slot while we validated the transition.
    const winner = await history(directory);
    if (winner.positions[index]?.head !== candidate.head) throw conflict();
    return receipt(candidate.head, true);
  });
}
export async function exportCustody(directory: string, pin: unknown, evidence: CaseAssessmentInput) {
  return filesystem(async () => {
    const { file: caseFile } = await history(directory);
    return { caseFile, handoff: handoffGovernanceCase(caseFile, pin, evidence) };
  });
}

/** Review the locally observed suffix before independently adopting its head. */
export async function reviewCustody(directory: string, pin: unknown, evidence: CaseAssessmentInput) {
  if (!isSha256Digest(pin)) throw new GovernanceError(false, "Expected an independently retained ancestor head.");
  return filesystem(async () => {
    const { file, positions } = await history(directory);
    const ancestor = positions.find(position => position.head === pin);
    if (!ancestor) throw conflict();
    const handoff = handoffGovernanceCase(file, file.head, evidence);
    return { format: "MandateBoundCustodyReview/v1", confirmedAncestor: pin, observedHead: file.head,
      requiresHeadConfirmation: file.head !== pin, interveningEvents: file.events.slice(ancestor.length), handoff };
  });
}
