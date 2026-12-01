import { canonicalBytes, isSha256Digest, sha256Bytes, sha256Digest } from "./canonical.js";
import { isPlainObject } from "./casepack/primitives.js";
import { actOnGovernanceCase, GovernanceError, governanceJournalHeads, handoffGovernanceCase,
  verifyGovernanceJournal, type CaseFile } from "./case-governance.js";
import type { CaseAssessmentInput } from "./operator.js";

type Basis = ReturnType<typeof handoffGovernanceCase>["basis"];
type Reference = Basis["references"][number];

function requireInput(ok: unknown, message: string): asserts ok {
  if (!ok) throw new GovernanceError(false, message);
}
function match(ok: unknown, message: string): asserts ok {
  if (!ok) throw new GovernanceError(true, message);
}

function descriptor(reference: Reference | undefined) {
  if (!reference) return null;
  return { status: reference.status, descriptor: reference.descriptor };
}

function refreshStep(before: Basis, after: Basis, eventNumber: number, eventHead: string) {
  const prior = new Map(before.references.map(ref => [ref.id, ref]));
  const next = new Map(after.references.map(ref => [ref.id, ref]));
  const ids = [...new Set([...prior.keys(), ...next.keys()])].sort();
  const references = ids.flatMap(id => {
    const left = prior.get(id);
    const right = next.get(id);
    if (left?.status === right?.status && left?.descriptor === right?.descriptor) return [];
    return [{ id, before: descriptor(left), after: descriptor(right) }];
  });
  const keys = ["assessedAt", "pack", "policy", "contract", "valid", "gaps"] as const;
  const fields = keys.filter(key => sha256Digest(before[key]) !== sha256Digest(after[key]))
    .map(field => ({ field, before: before[field], after: after[field] }));
  return { eventNumber, eventHead, fromReceipt: before.receipt, toReceipt: after.receipt, fields, references };
}

/** Reassess the supplied tip evidence and describe each recorded change since intake or the last acknowledgment. */
export function reviewEvidenceChanges(caseFile: unknown, expectedHead: unknown, invocation: CaseAssessmentInput) {
  const handoff = handoffGovernanceCase(caseFile, expectedHead, invocation);
  const file = caseFile as CaseFile;
  const heads = governanceJournalHeads(file);
  let baseline = file.events.length - 1;
  while (baseline > 0 && file.events[baseline]!.kind !== "acknowledge") baseline--;
  // An acknowledgment preserves the assessment from the most recent refresh or intake.
  let basisIndex = baseline;
  while (basisIndex > 0 && file.events[basisIndex]!.kind !== "refresh") basisIndex--;
  let current = file.events[basisIndex]!.basis as Basis;
  const baselineReceipt = current.receipt;
  const steps: ReturnType<typeof refreshStep>[] = [];
  for (let index = baseline + 1; index < file.events.length; index++) {
    const event = file.events[index]!;
    if (event.kind !== "refresh") continue;
    const next = event.basis as Basis;
    steps.push(refreshStep(current, next, index + 1, heads[index]!));
    current = next;
  }
  const material = {
    format: "MandateBoundEvidenceChangeReview/v1" as const, caseId: handoff.caseId, reviewHead: file.head,
    owner: handoff.owner, phase: handoff.phase, baselineHead: heads[baseline]!, baselineReceipt,
    assessmentReceipt: handoff.basis.receipt, assessmentValid: handoff.basis.valid,
    otherBlockers: handoff.blockers.filter(item => !item.startsWith("unreviewed-change/")),
    steps, canAcknowledge: handoff.phase === "open" && steps.length > 0,
    identityAuthenticated: false, sourceTruth: handoff.sourceTruth, legalEffect: handoff.legalEffect,
  };
  // A transition may repeat both sides of an inventory. The underlying complete v1 journal remains capped at 1 MiB.
  const reviewDigest = sha256Bytes(canonicalBytes(material, { maxBytes: 8 * 1024 * 1024, maxNodes: 500_000 }));
  return { ...material, reviewDigest };
}

function acknowledgmentFor(review: ReturnType<typeof reviewEvidenceChanges>, acknowledgedHead: string) {
  const material = { format: "MandateBoundEvidenceChangeAcknowledgment/v1" as const,
    caseId: review.caseId, reviewHead: review.reviewHead, reviewDigest: review.reviewDigest,
    assessmentReceipt: review.assessmentReceipt, acknowledgedHead };
  return { ...material, acknowledgmentDigest: sha256Digest(material) };
}

/** Produce a regular v1 acknowledgment and a detached receipt linking it to the owner's reviewed interval. */
export function acknowledgeEvidenceChanges(caseFile: unknown, expectedHead: unknown, invocation: CaseAssessmentInput,
  expectedReviewDigest: unknown, actor: unknown, at: unknown, reason: unknown) {
  requireInput(isSha256Digest(expectedReviewDigest), "Supply the independently retained review digest.");
  const review = reviewEvidenceChanges(caseFile, expectedHead, invocation);
  match(review.reviewDigest === expectedReviewDigest, "The supplied journal differs from the reviewed interval.");
  match(review.canAcknowledge, "An open case with unacknowledged evidence changes is required.");
  const event = { kind: "acknowledge", actor, at, reason, receipt: review.assessmentReceipt };
  const updated = actOnGovernanceCase(caseFile, expectedHead, event);
  return { caseFile: updated, acknowledgment: acknowledgmentFor(review, updated.head) };
}

/** Locate the v1 acknowledgment in a confirmed journal, then reproduce its review with acknowledgment-era evidence. */
export function verifyEvidenceAcknowledgment(caseFile: unknown, expectedHead: unknown, invocation: CaseAssessmentInput,
  acknowledgment: unknown, expectedAcknowledgmentDigest: unknown) {
  requireInput(isPlainObject(acknowledgment) && isSha256Digest(acknowledgment.acknowledgedHead)
    && isSha256Digest(acknowledgment.acknowledgmentDigest) && isSha256Digest(expectedAcknowledgmentDigest),
    "Expected a detached acknowledgment and independent digest.");
  const { acknowledgmentDigest, ...material } = acknowledgment;
  match(acknowledgmentDigest === expectedAcknowledgmentDigest && sha256Digest(material) === acknowledgmentDigest,
    "The acknowledgment differs from its external pin.");
  const file = verifyGovernanceJournal(caseFile, expectedHead);
  const heads = governanceJournalHeads(file);
  const index = heads.indexOf(acknowledgment.acknowledgedHead);
  match(index > 0 && file.events[index]!.kind === "acknowledge", "The acknowledgment is absent from the confirmed journal.");
  const event = file.events[index]!;
  const prefix: CaseFile = { format: file.format, events: file.events.slice(0, index), head: heads[index - 1]! };
  const review = reviewEvidenceChanges(prefix, prefix.head, invocation);
  match(acknowledgmentFor(review, heads[index]!).acknowledgmentDigest === expectedAcknowledgmentDigest,
    "The recorded evidence interval does not reconstruct the acknowledgment.");
  return { format: "MandateBoundVerifiedEvidenceAcknowledgment/v1" as const, acknowledgmentDigest, reviewDigest: review.reviewDigest,
    confirmedHead: file.head, acknowledgedHead: heads[index]!, relation: index === heads.length - 1 ? "tip" : "ancestor",
    laterRefreshCount: file.events.slice(index + 1).filter(item => item.kind === "refresh").length,
    actor: event.actor, at: event.at, reason: event.reason, review,
    identityAuthenticated: false, sourceTruth: review.sourceTruth, legalEffect: review.legalEffect };
}
