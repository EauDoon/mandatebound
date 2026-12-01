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
async function slots(directory: string): Promise<number> {
  if (!(await lstat(directory)).isDirectory()) throw invalid("Expected a directory.");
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
async function history(directory: string) {
  const count = await slots(directory);
  if (count === 0) throw unavailable();
  // One full starting case plus subsequent events. Per-record envelopes add under
  // 256 bytes per event to the canonical case's existing 1 MiB limit.
  let remaining = BACKUP_LIMITS.maxBytes + MAX_RECORDS * 256;
  const start = await readSlot(directory, 0, remaining);
  remaining -= start.size;
  const { file: first, positions } = readStart(start.record);
  const events = [...first.events];
  let head = first.head;
  for (let i = 1; i < count; i++) {
    const { record, size } = await readSlot(directory, i, remaining);
    remaining -= size;
    const entry = record as { previous?: unknown; head?: unknown; event?: CaseFile["events"][number] } | null;
    if (!entry || Object.keys(entry).length !== 3 || entry.previous !== head || !entry.event
      || !isSha256Digest(entry.head) || governanceEventHead(head, entry.event) !== entry.head) throw invalid();
    head = entry.head;
    events.push(entry.event);
    positions.push({ head, length: events.length });
  }
  return { file: verifyGovernanceJournal({ format: first.format, events, head }, head), positions, nextSlot: count };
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

/** Validate pins and evidence before publishing the entire recovery point as a single initial slot. */
export async function restoreCustody(directory: string, value: unknown, expectedBackupDigest: unknown,
  pin: unknown, expectedImportHead: unknown, evidence: CaseAssessmentInput) {
  if (![expectedBackupDigest, pin, expectedImportHead].every(isSha256Digest)) throw invalid("Independent backup, tip and import pins are required.");
  const { backup, file } = readBackup(value);
  if (backup.backupDigest !== expectedBackupDigest || backup.importHead !== expectedImportHead || file.head !== pin) throw conflict();
  handoffGovernanceCase(file, pin, evidence);
  return seedCustody(directory, backup, backup.importHead, file.head);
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
