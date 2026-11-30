import { canonicalBytes, isSha256Digest } from "./canonical.js";
import { compareAscii, exactKeys, expectedKeys, isIdentifier, isPlainObject, isTimestamp } from "./casepack/primitives.js";
import { actOnGovernanceCase, GovernanceError, governanceEventHead, handoffGovernanceCase,
  verifyGovernanceJournal, type CaseFile } from "./case-governance.js";
import type { CaseAssessmentInput } from "./operator.js";

type Row = Record<string, unknown>;

function requireInput(value: unknown, message: string): asserts value {
  if (!value) throw new GovernanceError(false, message);
}

function record(value: unknown, required: string[], optional: string[] = []) {
  requireInput(isPlainObject(value) && exactKeys(value, expectedKeys(required, value, optional)), "Unexpected reconciliation fields.");
  return value;
}

function journalHeads(file: CaseFile) {
  const heads: string[] = [];
  let head: string | null = null;
  for (const event of file.events) {
    head = governanceEventHead(head, event);
    heads.push(head);
  }
  return heads;
}

const actions = {
  "adopted-tip": "retain-current-head",
  "adopted-ancestor": "retain-historical-receipt",
  "ahead-of-export": "obtain-newer-confirmed-export",
  "divergent": "review-competing-histories",
  "unrelated": "check-journal-intake",
  "unlocated": "obtain-comparison-journal",
  "receipt-missing": "recover-original-request-or-receipt",
  "prior-request-adopted": "retain-matched-transition-head",
  "competing-successor": "review-adopted-successor",
  "no-adopted-successor": "check-current-custody-before-retry",
  "base-unlocated": "locate-original-request-base",
} as const;
type Status = keyof typeof actions;
type Finding = {
  status: Status;
  participantHead?: string;
  sharedHead?: string;
  proposedHead?: string;
  adoptedSuccessor?: string;
  eventsBehindTip?: number;
};

function classifyReceipt(receiptValue: unknown, alternate: unknown, adopted: string[]): Finding {
  const receipt = record(receiptValue, ["format", "committedHead", "replayed"]);
  requireInput(receipt.format === "MandateBoundCustodyReceipt/v1" && isSha256Digest(receipt.committedHead)
    && typeof receipt.replayed === "boolean", "Invalid custody receipt.");
  const participantHead = receipt.committedHead;
  let sharedHead: string | undefined;
  if (alternate !== undefined) {
    const witness = record(alternate, ["caseFile", "expectedHead"]);
    // A verified comparison journal establishes hash ancestry. Its source evidence is not reassessed.
    const other = journalHeads(verifyGovernanceJournal(witness.caseFile, witness.expectedHead));
    const position = other.indexOf(participantHead);
    requireInput(position !== -1, "Receipt head is absent from its comparison journal.");
    for (let i = 0; i <= position && other[i] === adopted[i]; i++) sharedHead = other[i];
  }
  const index = adopted.indexOf(participantHead);
  if (index !== -1) {
    const eventsBehindTip = adopted.length - 1 - index;
    return { status: eventsBehindTip ? "adopted-ancestor" : "adopted-tip", participantHead,
      sharedHead: participantHead, eventsBehindTip };
  }
  if (alternate === undefined) return { status: "unlocated", participantHead };
  if (sharedHead === undefined) return { status: "unrelated", participantHead };
  return { status: sharedHead === adopted.at(-1) ? "ahead-of-export" : "divergent", sharedHead, participantHead };
}

function classifyAttempt(attemptValue: unknown, file: CaseFile, adopted: string[]): Finding {
  if (attemptValue === undefined) return { status: "receipt-missing" };
  const attempt = record(attemptValue, ["expectedHead", "event"]);
  requireInput(isSha256Digest(attempt.expectedHead) && isPlainObject(attempt.event)
    && isIdentifier(attempt.event.kind) && isIdentifier(attempt.event.actor) && isTimestamp(attempt.event.at)
    && attempt.event.kind !== "open" && attempt.event.kind !== "refresh", "Expected an original case-act request.");
  const index = adopted.indexOf(attempt.expectedHead);
  if (index === -1) return { status: "base-unlocated" };
  const prefix = { ...file, head: attempt.expectedHead, events: file.events.slice(0, index + 1) };
  const proposedHead = actOnGovernanceCase(prefix, prefix.head, attempt.event).head;
  const adoptedSuccessor = adopted[index + 1];
  if (adoptedSuccessor === undefined) return { status: "no-adopted-successor", sharedHead: prefix.head, proposedHead };
  return { status: proposedHead === adoptedSuccessor ? "prior-request-adopted" : "competing-successor",
    sharedHead: prefix.head, proposedHead, adoptedSuccessor };
}

function inspectParticipant(row: Row, file: CaseFile, adopted: string[]) {
  const finding = row.receipt === null ? classifyAttempt(row.attempt, file, adopted)
    : classifyReceipt(row.receipt, row.alternate, adopted);
  const status = finding.status;
  return { id: row.id as string, status, participantHead: finding.participantHead ?? null,
    sharedHead: finding.sharedHead ?? null, proposedHead: finding.proposedHead ?? null,
    adoptedSuccessor: finding.adoptedSuccessor ?? null, eventsBehindTip: finding.eventsBehindTip ?? null,
    nextAction: actions[status], needsReview: status !== "adopted-tip" && status !== "adopted-ancestor" && status !== "prior-request-adopted" };
}

/** Match participant claims to a pinned snapshot. This function never adopts a head or writes a receipt. */
export function analyzeCustodyReceipts(caseFile: unknown, expectedHead: unknown, evidence: CaseAssessmentInput, participants: unknown) {
  requireInput(Array.isArray(participants) && participants.length > 0 && participants.length <= 32, "Expected one to 32 participant records.");
  // Bound object traversal for direct SDK callers, including repeated comparison journals.
  canonicalBytes(participants, { maxBytes: 8 * 1024 * 1024, maxNodes: 250_000 });
  const ids = new Set<string>();
  let witnesses = 0;
  const rows = participants.map(value => {
    const row = record(value, ["id", "receipt"], ["alternate", "attempt"]);
    requireInput(isIdentifier(row.id) && !ids.has(row.id), "Expected unique participant row IDs.");
    ids.add(row.id);
    requireInput(row.receipt === null ? row.alternate === undefined : row.attempt === undefined,
      "Use a comparison journal with a receipt, or an original request with a missing receipt.");
    if (row.alternate !== undefined) witnesses++;
    return row;
  });
  requireInput(witnesses <= 8, "At most eight comparison journals are accepted.");
  const handoff = handoffGovernanceCase(caseFile, expectedHead, evidence);
  // Handoff replay has validated the exact journal, current assessment and external head.
  const file = caseFile as CaseFile;
  const adopted = journalHeads(file);
  const results = rows.map(row => inspectParticipant(row, file, adopted)).sort((a, b) => compareAscii(a.id, b.id));
  const outstanding = results.filter(row => row.needsReview).map(({ id, nextAction }) => ({ id, nextAction }));
  const report = { format: "MandateBoundCustodyReconciliation/v1", confirmedHead: file.head, caseId: handoff.caseId,
    eventCount: adopted.length, assessmentValid: handoff.basis.valid, readyForEvidenceDisposition: handoff.readyForEvidenceDisposition,
    needsReview: outstanding.length > 0, outstanding, participants: results,
    identityAuthenticated: false, sourceTruth: handoff.sourceTruth, legalEffect: handoff.legalEffect };
  return { file, adopted, handoff, report };
}

export function reconcileCustodyReceipts(caseFile: unknown, expectedHead: unknown, evidence: CaseAssessmentInput, participants: unknown) {
  return analyzeCustodyReceipts(caseFile, expectedHead, evidence, participants).report;
}
