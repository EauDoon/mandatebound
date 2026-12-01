import { isSha256Digest, sha256Digest } from "./canonical.js";
import { compareAscii, exactKeys, isIdentifier, isPlainObject, isTimestamp } from "./casepack/primitives.js";
import { GovernanceError } from "./case-governance.js";
import { inspectRegisteredDecision, readRegister } from "./decision-register.js";
import type { ReceiptDispositionSource } from "./receipt-disposition.js";

function input(ok: unknown, message: string): asserts ok {
  if (!ok) throw new GovernanceError(false, message);
}
function match(ok: unknown, message: string): asserts ok {
  if (!ok) throw new GovernanceError(true, message);
}
function copy(value: unknown) {
  input(isPlainObject(value) && exactKeys(value, ["register", "expectedRegisterHead"]), "Expected a portable register and independent pin.");
  return readRegister(value.register, value.expectedRegisterHead);
}
type Register = ReturnType<typeof readRegister>;

function relationOf(left: Register, right: Register, commonLength: number) {
  const first = left.entries[0]!;
  const second = right.entries[0]!;
  if (first.caseId !== second.caseId || first.participantId !== second.participantId || first.subjectHead !== second.subjectHead) {
    return "different-subject";
  }
  if (left.head === right.head) return "identical";
  if (commonLength === 0) return "separate-roots";
  if (commonLength === Math.min(left.entries.length, right.entries.length)) return "extension";
  return "siblings";
}

function comparison(value: unknown) {
  input(Array.isArray(value) && value.length === 2, "Provide exactly two pinned register copies.");
  const copies = [copy(value[0]), copy(value[1])].sort((a, b) => compareAscii(a.head, b.head));
  const left = copies[0]!;
  const right = copies[1]!;
  let commonLength = 0;
  const shorter = Math.min(left.entries.length, right.entries.length);
  while (commonLength < shorter && left.prefixHeads[commonLength] === right.prefixHeads[commonLength]) {
    commonLength++;
  }
  const report = {
    format: "MandateBoundRegisterComparison/v1" as const,
    relation: relationOf(left, right, commonLength),
    commonLength,
    commonHead: left.prefixHeads[commonLength - 1] ?? null,
    copies: copies.map(branch => {
      const active = branch.entries.at(-1)!;
      return { head: branch.head, length: branch.entries.length, caseId: active.caseId, participantId: active.participantId,
        subjectHead: active.subjectHead, activeDecisionDigest: active.decisionDigest, registeredOutcome: active.outcome,
        exclusiveDecisions: branch.entries.slice(commonLength).map(entry => entry.decisionDigest) };
    }),
  };
  return { copies, report };
}

/** A structural comparison of externally pinned registers; chooses no branch. */
export function compareRegisterCopies(copies: unknown) {
  return comparison(copies).report;
}

function buildChoice(copies: unknown, original: ReceiptDispositionSource, current: ReceiptDispositionSource,
  record: unknown, decisionPin: unknown, choice: unknown) {
  input(isPlainObject(choice) && exactKeys(choice, ["selectedHead", "actor", "at", "reason"]), "Invalid register choice fields.");
  const { selectedHead, actor, at, reason } = choice;
  input(isSha256Digest(selectedHead) && isIdentifier(actor) && isTimestamp(at), "Expected a selected head, operator ID and UTC choice time.");
  input(typeof reason === "string" && reason.trim().length > 0 && reason.length <= 512
    && !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(reason), "Supply a single-line choice reason of up to 512 characters.");
  const pair = comparison(copies);
  match(pair.report.relation === "siblings", "Explicit sibling selection requires two divergent registers with a shared prefix.");
  const winner = pair.copies.find(branch => branch.head === selectedHead);
  match(winner, "The selected head is absent from the compared copies.");
  const other = pair.copies.find(branch => branch.head !== selectedHead)!;
  const { next, result } = inspectRegisteredDecision(original, current, record, decisionPin, winner);
  match(result.canUse, "The selected decision must be active and applicable to the current case.");
  match(next.handoff.owner === actor && next.handoff.phase === "open", "The current open case owner must make the choice.");
  match(other.entries.every(entry => next.adopted[entry.eventCount - 1] === entry.caseHead),
    "The other register cites a case revision outside the confirmed journal.");
  const selected = winner.entries.at(-1)!;
  const otherTip = other.entries.at(-1)!;
  match(at >= selected.at && at >= otherTip.at && at >= (next.file.events.at(-1)!.at as string),
    "Choice time precedes a presented decision or the case snapshot.");
  const material = { format: "MandateBoundRegisterChoice/v1" as const, caseId: result.caseId, participantId: result.participantId,
    subjectHead: result.subjectHead, commonHead: pair.report.commonHead, commonLength: pair.report.commonLength,
    selectedHead, otherHead: other.head, selectedDecisionDigest: selected.decisionDigest, otherDecisionDigest: otherTip.decisionDigest,
    caseHead: next.file.head, assessmentReceipt: next.handoff.basis.receipt, actor, at, reason,
    identityAuthenticated: false, sourceTruth: result.sourceTruth, legalEffect: result.legalEffect };
  return { winner, receipt: { ...material, choiceDigest: sha256Digest(material) } };
}

export function chooseRegisterCopy(copies: unknown, original: ReceiptDispositionSource, current: ReceiptDispositionSource,
  record: unknown, decisionPin: unknown, choice: unknown) {
  return buildChoice(copies, original, current, record, decisionPin, choice).receipt;
}

/** Rebuild the frozen choice from both pinned copies and source evidence before returning the selected v1 register. */
export function verifyRegisterChoice(copies: unknown, original: ReceiptDispositionSource, current: ReceiptDispositionSource,
  record: unknown, decisionPin: unknown, choiceRecord: unknown, expectedChoiceDigest: unknown) {
  input(isPlainObject(choiceRecord) && isSha256Digest(choiceRecord.choiceDigest) && isSha256Digest(expectedChoiceDigest),
    "Expected a choice receipt and independent digest.");
  const { choiceDigest, ...material } = choiceRecord;
  match(choiceDigest === expectedChoiceDigest && sha256Digest(material) === expectedChoiceDigest, "Choice differs from the independently retained pin.");
  const { selectedHead, actor, at, reason } = choiceRecord;
  const { receipt, winner } = buildChoice(copies, original, current, record, decisionPin, { selectedHead, actor, at, reason });
  match(receipt.choiceDigest === expectedChoiceDigest, "The supplied copies or case inputs do not reconstruct the pinned choice.");
  return { format: "MandateBoundVerifiedRegisterChoice/v1" as const, choiceDigest: receipt.choiceDigest, selectedHead: receipt.selectedHead,
    otherHead: receipt.otherHead, selectedDecisionDigest: receipt.selectedDecisionDigest, caseHead: receipt.caseHead,
    selectedRegister: { format: "MandateBoundReceiptDecisionRegister/v1" as const, entries: winner.entries, head: winner.head },
    identityAuthenticated: false, sourceTruth: receipt.sourceTruth, legalEffect: receipt.legalEffect };
}
