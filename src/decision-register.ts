import { canonicalBytes, isSha256Digest, sha256Digest } from "./canonical.js";
import { exactKeys, isIdentifier, isPlainObject, isTimestamp } from "./casepack/primitives.js";
import { GovernanceError } from "./case-governance.js";
import { assessVerifiedReceiptDisposition, verifyReceiptDisposition, type ReceiptDispositionSource } from "./receipt-disposition.js";

const FORMAT = "MandateBoundReceiptDecisionRegister/v1" as const;
const LIMIT = 128;
type Decision = ReturnType<typeof verifyReceiptDisposition>["verified"];
export type DecisionRegisterEntry = {
  supersedes: string | null; decisionDigest: string; subjectHead: string; caseId: string; participantId: string;
  caseHead: string; eventCount: number; actor: string; at: string; outcome: string;
};
type Entry = DecisionRegisterEntry;
const KEYS = ["supersedes", "decisionDigest", "subjectHead", "caseId", "participantId", "caseHead", "eventCount", "actor", "at", "outcome"];

function input(ok: unknown, message: string): asserts ok {
  if (!ok) throw new GovernanceError(false, message);
}
function match(ok: unknown, message: string): asserts ok {
  if (!ok) throw new GovernanceError(true, message);
}

function entryFor(record: Decision, supersedes: string | null): Entry {
  const subjectHead = record.finding.participantHead ?? record.finding.proposedHead;
  match(isSha256Digest(subjectHead), "Locate a receipt head or reconstruct its request before registering a decision.");
  return { supersedes, decisionDigest: record.decisionDigest, subjectHead, caseId: record.caseId, participantId: record.participantId,
    caseHead: record.caseHead, eventCount: record.eventCount, actor: record.actor, at: record.at, outcome: record.outcome };
}
function step(previous: string | null, entry: Entry) { return sha256Digest({ format: FORMAT, previous, entry }); }

function checkSuccessor(entry: Entry, previous: Entry | undefined) {
  match(entry.supersedes === (previous?.decisionDigest ?? null), "The selected predecessor is not the registered choice.");
  if (!previous) return;
  match(entry.caseId === previous.caseId && entry.participantId === previous.participantId && entry.subjectHead === previous.subjectHead,
    "The register belongs to another case, participant, or claimed revision.");
  match(entry.eventCount >= previous.eventCount && entry.at >= previous.at
    && (entry.eventCount !== previous.eventCount || entry.caseHead === previous.caseHead),
    "A replacement must use the same or a later case snapshot and decision time.");
}

export function readRegister(value: unknown, pin: unknown) {
  input(isSha256Digest(pin) && isPlainObject(value) && exactKeys(value, ["format", "entries", "head"])
    && value.format === FORMAT && Array.isArray(value.entries) && value.entries.length > 0 && value.entries.length <= LIMIT
    && isSha256Digest(value.head), "Expected a bounded register and an independently retained register head.");
  canonicalBytes(value);
  const entries: Entry[] = [];
  const prefixHeads: string[] = [];
  const seen = new Set<string>();
  let head: string | null = null;
  for (const row of value.entries) {
    input(isPlainObject(row) && exactKeys(row, KEYS)
      && (row.supersedes === null || isSha256Digest(row.supersedes)) && isSha256Digest(row.decisionDigest)
      && isSha256Digest(row.subjectHead) && isSha256Digest(row.caseHead) && isIdentifier(row.caseId)
      && isIdentifier(row.participantId) && isIdentifier(row.actor) && isTimestamp(row.at)
      && Number.isSafeInteger(row.eventCount) && Number(row.eventCount) >= 1 && Number(row.eventCount) <= 512
      && (row.outcome === "investigate" || row.outcome === "retain-adopted-history"), "Malformed registered decision.");
    const entry = row as Entry;
    checkSuccessor(entry, entries.at(-1));
    match(!seen.has(entry.decisionDigest), "A decision appears twice in the register.");
    seen.add(entry.decisionDigest);
    head = step(head, entry);
    entries.push(entry);
    prefixHeads.push(head);
  }
  match(head === value.head && head === pin, "Register differs from the independently retained head.");
  return { entries, head, prefixHeads };
}

/** A copied portable register can fork. The custodian explicitly selects and independently retains its new head. */
export function registerReceiptDecision(source: ReceiptDispositionSource, record: unknown, decisionPin: unknown,
  register: unknown, registerPin: unknown, supersedes: unknown) {
  const prior = register === null ? null : readRegister(register, registerPin);
  input(prior !== null || (registerPin === null && supersedes === null), "Initial registration must have null predecessor and register pin.");
  input(supersedes === null || isSha256Digest(supersedes), "Expected the explicitly superseded decision digest.");
  const { verified, prior: context } = verifyReceiptDisposition(source, record, decisionPin);
  const entry = entryFor(verified, supersedes);
  const entries = prior?.entries ?? [];
  checkSuccessor(entry, entries.at(-1));
  match(entries.length < LIMIT, "The register is full.");
  match(entries.every(item => item.decisionDigest !== entry.decisionDigest), "A registered decision cannot be adopted twice.");
  match(entries.every(item => context.adopted[item.eventCount - 1] === item.caseHead),
    "A registered decision falls outside the supplied case ancestry.");
  return { format: FORMAT, entries: [...entries, entry], head: step(prior?.head ?? null, entry) };
}

/** A valid standalone disposition can be superseded or absent from the independently selected register. */
export function inspectRegisteredDecision(original: ReturnType<typeof verifyReceiptDisposition>, current: ReceiptDispositionSource,
  { entries, head }: ReturnType<typeof readRegister>) {
  const { verified, next, report } = assessVerifiedReceiptDisposition(original, current);
  const entry = entryFor(verified, null);
  const active = entries.at(-1)!;
  match(entry.caseId === active.caseId && entry.participantId === active.participantId && entry.subjectHead === active.subjectHead,
    "The decision belongs to another register subject.");
  const position = entries.findIndex(item => item.decisionDigest === verified.decisionDigest);
  if (position >= 0) {
    const retained = entries[position]!;
    match(sha256Digest(entryFor(verified, retained.supersedes)) === sha256Digest(retained),
      "Registered metadata differs from the verified decision.");
  }
  const selection = position < 0 ? "unregistered" : position === entries.length - 1 ? "active" : "superseded";
  const snapshotCoversRegister = entries.every(item => next.adopted[item.eventCount - 1] === item.caseHead);
  const canUse = selection === "active" && snapshotCoversRegister && report.canCarryForward;
  const result = { format: "MandateBoundRegisteredDecisionReview/v1", caseId: verified.caseId, participantId: verified.participantId,
    subjectHead: entry.subjectHead, registerHead: head, decisionDigest: verified.decisionDigest,
    activeDecisionDigest: active.decisionDigest, supersededBy: selection === "superseded" ? entries[position + 1]!.decisionDigest : null,
    selection, snapshotCoversRegister, continuityVerdict: report.verdict, continuityChanges: report.changes,
    canUse, ownerFollowUpRequired: !canUse || report.ownerFollowUpRequired,
    identityAuthenticated: false, sourceTruth: report.sourceTruth, legalEffect: report.legalEffect };
  return { result, next };
}

export function reviewRegisteredDecision(original: ReceiptDispositionSource, current: ReceiptDispositionSource, record: unknown,
  decisionPin: unknown, register: unknown, registerPin: unknown) {
  const selected = readRegister(register, registerPin);
  return inspectRegisteredDecision(verifyReceiptDisposition(original, record, decisionPin), current, selected).result;
}
