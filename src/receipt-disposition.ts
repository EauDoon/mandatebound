import { canonicalBytes, isSha256Digest, sha256Bytes, sha256Digest } from "./canonical.js";
import { exactKeys, isIdentifier, isPlainObject, isTimestamp } from "./casepack/primitives.js";
import { GovernanceError } from "./case-governance.js";
import { analyzeCustodyReceipts } from "./custody-reconciliation.js";
import type { CaseAssessmentInput } from "./operator.js";

export interface ReceiptDispositionSource {
  readonly caseFile: unknown;
  readonly expectedHead: unknown;
  readonly invocation: CaseAssessmentInput;
  readonly participant: unknown;
}

function input(ok: unknown, message: string): asserts ok {
  if (!ok) throw new GovernanceError(false, message);
}
function requireMatch(ok: unknown, message: string): asserts ok {
  if (!ok) throw new GovernanceError(true, message);
}

function assess(source: ReceiptDispositionSource) {
  const { file, adopted, handoff, report } = analyzeCustodyReceipts(
    source.caseFile, source.expectedHead, source.invocation, [source.participant],
  );
  const finding = report.participants[0]!;
  // Use the same input budget as reconciliation. A participant can carry a full comparison journal.
  const submissionDigest = sha256Bytes(canonicalBytes(source.participant, { maxBytes: 8 * 1024 * 1024, maxNodes: 250_000 }));
  return { file, adopted, handoff, finding, submissionDigest };
}
type Assessment = ReturnType<typeof assess>;

function decisionRecord(context: Assessment, instruction: unknown) {
  input(isPlainObject(instruction) && exactKeys(instruction, ["actor", "at", "outcome", "reason"]), "Invalid owner decision fields.");
  const { actor, at, outcome, reason } = instruction;
  input(isIdentifier(actor) && isTimestamp(at), "Expected an operator ID and UTC decision time.");
  input(outcome === "investigate" || outcome === "retain-adopted-history", "Unsupported receipt disposition.");
  input(typeof reason === "string" && reason.length <= 512 && reason.trim().length > 0
    && !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(reason), "Supply a single-line decision reason of up to 512 characters.");
  const { handoff, file, finding, submissionDigest } = context;
  requireMatch(handoff.phase === "open" && handoff.owner === actor, "An open case and its current owner are required.");
  requireMatch(at >= (file.events.at(-1)!.at as string), "Decision time precedes the retained export.");
  requireMatch(finding.needsReview, "The participant submission is already reconciled.");
  if (outcome === "retain-adopted-history") {
    requireMatch(finding.status === "divergent" || finding.status === "competing-successor",
      "Retaining the adopted history requires a verified competing journal or exact competing action.");
  }
  const material = { format: "MandateBoundReceiptDisposition/v1" as const, caseId: handoff.caseId, caseHead: file.head,
    eventCount: file.events.length, assessmentReceipt: handoff.basis.receipt, participantId: finding.id,
    submissionDigest, finding, actor, at, outcome, reason, identityAuthenticated: false,
    sourceTruth: handoff.sourceTruth, legalEffect: handoff.legalEffect };
  return { ...material, decisionDigest: sha256Digest(material) };
}

/** Record a local owner's treatment of one unresolved participant submission. */
export function decideReceiptDisposition(source: ReceiptDispositionSource, instruction: unknown) {
  return decisionRecord(assess(source), instruction);
}

/** Recompute a retained record from its original sources, then assess its scope on the current snapshot. */
export function verifyReceiptDisposition(original: ReceiptDispositionSource, record: unknown, expectedDecisionDigest: unknown) {
  input(isPlainObject(record) && isSha256Digest(expectedDecisionDigest) && isSha256Digest(record.decisionDigest),
    "Expected a disposition record and an independently retained SHA-256 digest.");
  const { decisionDigest, ...material } = record;
  requireMatch(decisionDigest === expectedDecisionDigest && sha256Digest(material) === expectedDecisionDigest,
    "Decision differs from the independently retained digest.");
  const prior = assess(original);
  const verified = decisionRecord(prior, { actor: record.actor, at: record.at, outcome: record.outcome, reason: record.reason });
  requireMatch(verified.decisionDigest === expectedDecisionDigest, "Original inputs do not reconstruct the retained decision.");
  return { prior, verified };
}

export function analyzeReceiptDisposition(original: ReceiptDispositionSource, current: ReceiptDispositionSource,
  record: unknown, expectedDecisionDigest: unknown) {
  const { prior, verified } = verifyReceiptDisposition(original, record, expectedDecisionDigest);
  const next = assess(current);
  input(next.finding.id === verified.participantId, "Current participant label differs from the decided label.");
  const descendant = next.adopted[verified.eventCount - 1] === verified.caseHead;
  const changes: string[] = [];
  if (!descendant) {
    if (prior.adopted[next.adopted.length - 1] === next.file.head) changes.push("snapshot-precedes-decision");
    else if (prior.adopted[0] !== next.adopted[0]) changes.push("different-intake");
    else changes.push("history-diverged");
  }
  else {
    // Check each intervening event, even when ownership or evidence eventually returned to its original value.
    const intervening = next.file.events.slice(verified.eventCount);
    const kinds = new Set(intervening.map(event => event.kind));
    if (kinds.has("transfer")) changes.push("ownership-transfer");
    if (kinds.has("refresh") || next.handoff.basis.receipt !== verified.assessmentReceipt) changes.push("evidence-refresh");
    if (kinds.has("reopen")) changes.push("case-reopened");
    if (next.handoff.phase !== "open") changes.push("case-not-open");
    if (next.submissionDigest !== verified.submissionDigest) changes.push("participant-submission");
    if (sha256Digest(next.finding) !== sha256Digest(verified.finding)) changes.push("finding-changed");
  }
  const verdict = !descendant ? "not-descendant" : changes.length ? "reassess" : "applicable";
  const report = { format: "MandateBoundReceiptDispositionReview/v1" as const, decisionDigest: verified.decisionDigest,
    caseId: next.handoff.caseId, originalHead: verified.caseHead, currentHead: next.file.head,
    participantId: verified.participantId, originalStatus: verified.finding.status, currentStatus: next.finding.status,
    disposition: verified.outcome, verdict, canCarryForward: verdict === "applicable", changes,
    ownerFollowUpRequired: verdict !== "applicable" || verified.outcome === "investigate",
    currentReceiptNeedsReview: next.finding.needsReview, currentEvidenceReady: next.handoff.readyForEvidenceDisposition,
    identityAuthenticated: false, sourceTruth: next.handoff.sourceTruth, legalEffect: next.handoff.legalEffect };
  return { verified, next, report };
}

export function reviewReceiptDisposition(original: ReceiptDispositionSource, current: ReceiptDispositionSource,
  record: unknown, expectedDecisionDigest: unknown) {
  return analyzeReceiptDisposition(original, current, record, expectedDecisionDigest).report;
}
