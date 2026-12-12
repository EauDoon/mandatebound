import { canonicalBytes, isSha256Digest, sha256Digest } from "./canonical.js";
import { isIdentifier, isTimestamp } from "./casepack/primitives.js";
import type { MandateBoundCasePack } from "./casepack.js";
import { collectionRequests, receiptFromReport } from "./operator-review.js";
import { triageReport, type CaseAssessmentInput } from "./operator.js";
import { createCaseReport } from "./report.js";

const FORMAT = "MandateBoundGovernanceCase/v1";
const MAX_EVENTS = 512;
type Row = Record<string, unknown>;

export class GovernanceError extends Error {
  constructor(readonly conflict: boolean, message: string) { super(message); }
}
function check(value: unknown, message: string): asserts value {
  if (!value) throw new GovernanceError(false, message);
}
function requireState(value: unknown, message: string): asserts value {
  if (!value) throw new GovernanceError(true, message);
}
function object(value: unknown): Row {
  check(value && typeof value === "object" && !Array.isArray(value), "Expected an object.");
  return value as Row;
}
function fields(row: Row, names: string[]) {
  check(Object.keys(row).length === names.length && names.every(key => Object.hasOwn(row, key)), "Unexpected or missing fields.");
}
function identifier(value: unknown) {
  check(isIdentifier(value), "Expected a bounded identifier.");
  return value;
}
function reason(value: unknown) {
  check(typeof value === "string" && value.trim().length > 0 && value.length <= 512
    && !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value), "A single-line reason of 1 to 512 characters is required.");
  return value;
}
function digest(value: unknown) {
  check(isSha256Digest(value), "Expected a SHA-256 digest.");
  return value;
}
function assessmentBasis(input: CaseAssessmentInput) {
  const report = createCaseReport(input.casePack, input.anchors);
  check(report.casePackId && report.casePackDigest && isTimestamp(report.assessedAt),
    "Case intake needs an identifiable CasePack and a canonical assessment time.");
  const { receipt, snapshots } = receiptFromReport(input, report);
  const requests = collectionRequests(input.casePack as MandateBoundCasePack, snapshots);
  return { caseId: report.casePackId, assessedAt: report.assessedAt, pack: report.casePackDigest,
    receipt: receipt.receiptDigest, policy: input.anchors.coveragePolicyDigest, contract: input.anchors.coverageContractDigest,
    valid: report.valid, gaps: triageReport(report).map(item => item.area + "." + item.status),
    references: requests.map(item => ({ id: item.referenceId, status: item.status,
      descriptor: sha256Digest([item.expectedDigests, item.expectedByteLengths]) })) };
}
type Basis = ReturnType<typeof assessmentBasis>;
function basisFrom(value: unknown): Basis {
  const row = object(value);
  fields(row, ["caseId", "assessedAt", "pack", "receipt", "policy", "contract", "valid", "gaps", "references"]);
  identifier(row.caseId);
  check(isTimestamp(row.assessedAt) && typeof row.valid === "boolean", "Invalid assessment snapshot.");
  [row.pack, row.receipt, row.policy, row.contract].forEach(digest);
  check(Array.isArray(row.gaps) && row.gaps.length <= 16 && row.gaps.every(isIdentifier), "Invalid assurance gaps.");
  check(Array.isArray(row.references) && row.references.length <= 2048, "Invalid reference inventory.");
  let previous = "";
  for (const item of row.references) {
    const ref = object(item);
    fields(ref, ["id", "status", "descriptor"]);
    const id = identifier(ref.id);
    check(id > previous && typeof ref.status === "string" && ["supplied", "missing", "mismatched", "conflicting"].includes(ref.status),
      "Invalid reference order or status.");
    digest(ref.descriptor);
    previous = id;
  }
  return row as unknown as Basis;
}
type Request = { reference: string; descriptor: string; assignee: string; status: "open" | "fulfilled" | "withdrawn"; reason: string };
type Dispute = { reference: string; raisedBy: string; reason: string; resolution: string | null };
type Proposal = { by: string; disposition: string; reason: string; receipt: string; reviewer: string; review: string | null; outcome: "pending" | "returned" | "accepted" | "superseded" };
type State = { owner: string; basis: Basis; drift: string[]; requests: Map<string, Request>;
  disputes: Map<string, Dispute>; decisions: Proposal[]; phase: "open" | "in-review" | "closed" };

function blockers(state: State) {
  return [
    ...(!state.basis.valid ? ["assessment.invalid"] : []), ...state.basis.gaps.map(area => "assurance." + area),
    ...state.basis.references.filter(ref => ref.status !== "supplied").map(ref => "evidence." + ref.status + "/" + ref.id),
    ...state.drift.map(key => "unreviewed-change/" + key),
    ...[...state.requests].filter(([, item]) => item.status === "open").map(([id]) => "request/" + id),
    ...[...state.disputes].filter(([, item]) => item.resolution === null).map(([id]) => "dispute/" + id),
  ];
}
function transition(state: State | undefined, event: Row): State {
  const kind = event.kind;
  const actor = identifier(event.actor);
  check(isTimestamp(event.at), "Expected a canonical UTC event time.");
  const shape = (...extra: string[]) => fields(event, ["kind", "actor", "at", ...extra]);
  if (kind === "open") {
    shape("basis");
    requireState(!state, "Intake must be first.");
    const basis = basisFrom(event.basis);
    check(basis.assessedAt <= event.at, "Assessment is later than intake.");
    return { owner: actor, basis, drift: [], requests: new Map(), disputes: new Map(), decisions: [], phase: "open" };
  }
  requireState(state, "Intake is missing.");
  if (kind === "review") {
    shape("outcome", "reason");
    const pending = state.decisions.at(-1);
    requireState(state.phase === "in-review" && pending?.reviewer === actor && actor !== pending.by, "Expected the designated independent reviewer.");
    check(event.outcome === "accepted" || event.outcome === "returned", "Invalid review outcome.");
    pending.review = reason(event.reason);
    pending.outcome = event.outcome;
    state.phase = event.outcome === "accepted" ? "closed" : "open";
    return state;
  }
  requireState(actor === state.owner, "The case owner must perform this transition.");
  if (kind === "reopen") {
    shape("reason");
    reason(event.reason);
    requireState(state.phase === "closed", "Only a closed case can be reopened.");
    state.phase = "open";
    return state;
  }
  if (kind === "refresh") {
    shape("basis", "reason");
    reason(event.reason);
    requireState(state.phase !== "closed", "Reopen the case before refreshing evidence.");
    const next = basisFrom(event.basis);
    requireState(next.caseId === state.basis.caseId && next.assessedAt >= state.basis.assessedAt && next.assessedAt <= event.at,
      "Assessment must identify the same case and move forward within the event time.");
    requireState(next.receipt !== state.basis.receipt, "Assessment is already recorded.");
    const keys = Object.keys(next) as (keyof Basis)[];
    const changed = keys.filter(key => sha256Digest(next[key]) !== sha256Digest(state.basis[key]));
    state.drift = [...new Set([...state.drift, ...changed])].sort();
    if (state.phase === "in-review") state.decisions.at(-1)!.outcome = "superseded";
    state.phase = "open";
    state.basis = next;
    return state;
  }
  requireState(state.phase === "open", "Return or reopen the case before changing its record.");
  switch (kind) {
    case "transfer": {
      shape("to", "reason");
      reason(event.reason);
      const to = identifier(event.to);
      requireState(to.toLowerCase() !== actor.toLowerCase(), "Select a different owner.");
      state.owner = to;
      break;
    }
    case "acknowledge": {
      shape("receipt", "reason");
      reason(event.reason);
      requireState(state.drift.length && event.receipt === state.basis.receipt, "No matching outstanding assessment change.");
      state.drift = [];
      break;
    }
    case "request": {
      shape("id", "reference", "assignee", "reason");
      const id = identifier(event.id);
      const ref = state.basis.references.find(item => item.id === event.reference);
      requireState(ref && ref.status !== "supplied" && !state.requests.has(id)
        && ![...state.requests.values()].some(item => item.reference === ref.id && item.status === "open"),
        "A new request requires an outstanding reference without an open request.");
      state.requests.set(id, { reference: ref.id, descriptor: ref.descriptor, assignee: identifier(event.assignee),
        reason: reason(event.reason), status: "open" });
      break;
    }
    case "close-request": {
      shape("id", "outcome", "reason");
      reason(event.reason);
      const request = state.requests.get(identifier(event.id));
      requireState(request?.status === "open", "Expected an open request.");
      check(event.outcome === "fulfilled" || event.outcome === "withdrawn", "Invalid request outcome.");
      if (event.outcome === "fulfilled") requireState(state.basis.references.some(ref => ref.id === request.reference
        && ref.status === "supplied" && ref.descriptor === request.descriptor), "Fulfillment requires matching verified reference bytes.");
      request.status = event.outcome;
      break;
    }
    case "dispute": {
      shape("id", "reference", "reason");
      const id = identifier(event.id);
      const ref = identifier(event.reference);
      requireState(!state.disputes.has(id) && state.basis.references.some(item => item.id === ref), "Dispute requires a new ID and known reference.");
      state.disputes.set(id, { reference: ref, raisedBy: actor, reason: reason(event.reason), resolution: null });
      break;
    }
    case "resolve": {
      shape("id", "reason");
      const dispute = state.disputes.get(identifier(event.id));
      requireState(dispute && dispute.resolution === null, "Expected an unresolved dispute.");
      dispute.resolution = reason(event.reason);
      break;
    }
    case "propose": {
      shape("disposition", "reviewer", "reason", "receipt");
      const reviewer = identifier(event.reviewer);
      requireState(reviewer.toLowerCase() !== actor.toLowerCase() && event.receipt === state.basis.receipt, "Proposal needs a distinct reviewer and current assessment receipt.");
      check(event.disposition === "evidence-reviewed" || event.disposition === "escalate", "Invalid disposition.");
      if (event.disposition === "evidence-reviewed") requireState(!blockers(state).length, "Resolve readiness blockers before proposing evidence-reviewed.");
      state.decisions.push({ by: actor, reviewer, disposition: event.disposition, reason: reason(event.reason),
        receipt: state.basis.receipt, review: null, outcome: "pending" });
      state.phase = "in-review";
      break;
    }
    default: throw new GovernanceError(false, "Unknown case event.");
  }
  return state;
}

export type CaseFile = { format: string; events: Row[]; head: string };
export function governanceEventHead(previous: string | null, event: Row) {
  return sha256Digest({ format: FORMAT, previous, event });
}
export function governanceJournalHeads(file: CaseFile) {
  const heads: string[] = [];
  let head: string | null = null;
  for (const event of file.events) {
    head = governanceEventHead(head, event);
    heads.push(head);
  }
  return heads;
}

function replay(value: unknown, expectedHead: unknown) {
  const file = object(value);
  fields(file, ["format", "events", "head"]);
  check(file.format === FORMAT && Array.isArray(file.events) && file.events.length >= 1 && file.events.length <= MAX_EVENTS, "Invalid case format or event count.");
  canonicalBytes(file); // Bound the complete document, including operator notes.
  let head: string | null = null;
  let state: State | undefined;
  let previousAt = "";
  for (const value of file.events) {
    const event = object(value);
    check(isTimestamp(event.at) && event.at >= previousAt, "Events must have nondecreasing UTC times.");
    state = transition(state, event);
    head = governanceEventHead(head, event);
    previousAt = event.at;
  }
  requireState(head === digest(file.head) && head === digest(expectedHead), "Case head differs from the independently retained head.");
  check(state, "Missing case state.");
  return { file: file as unknown as CaseFile, state, previousAt };
}
export function verifyGovernanceJournal(value: unknown, pin: unknown): CaseFile {
  return replay(value, pin).file;
}
function seal(events: Row[], head: string): CaseFile {
  const file = { format: FORMAT, events, head };
  check(events.length <= MAX_EVENTS, "Case event limit reached.");
  canonicalBytes(file);
  return file;
}

/** Evidence bodies stay with the operator. Only assessment metadata enters the journal. */
export function openGovernanceCase(input: CaseAssessmentInput, actor: unknown, at: unknown) {
  const event = { kind: "open", actor, at, basis: assessmentBasis(input) };
  transition(undefined, event);
  return seal([event], governanceEventHead(null, event));
}
function append(file: unknown, pin: unknown, event: Row) {
  const prior = replay(file, pin);
  check(isTimestamp(event.at) && event.at >= prior.previousAt, "Event predates the latest case event.");
  transition(prior.state, event);
  return seal([...prior.file.events, event], governanceEventHead(prior.file.head, event));
}
export function refreshGovernanceCase(file: unknown, pin: unknown, input: CaseAssessmentInput, actor: unknown, at: unknown, why: unknown) {
  return append(file, pin, { kind: "refresh", actor, at, reason: why, basis: assessmentBasis(input) });
}
export function actOnGovernanceCase(file: unknown, pin: unknown, value: unknown) {
  const event = object(value);
  check(event.kind !== "open" && event.kind !== "refresh", "Use evidence intake or refresh to record an assessment.");
  return append(file, pin, event);
}
export function handoffGovernanceCase(file: unknown, pin: unknown, input: CaseAssessmentInput) {
  const { state, file: retained } = replay(file, pin);
  const now = assessmentBasis(input);
  requireState(sha256Digest(now) === sha256Digest(state.basis), "Supplied evidence differs from the retained assessment.");
  const outstanding = blockers(state);
  return { format: "MandateBoundGovernanceHandoff/v1", caseId: now.caseId, head: retained.head, eventCount: retained.events.length,
    owner: state.owner, phase: state.phase, basis: state.basis, unreviewedChanges: state.drift,
    readyForEvidenceDisposition: !outstanding.length, blockers: outstanding, requests: [...state.requests].map(([id, request]) => ({ id, ...request })),
    disputes: [...state.disputes].map(([id, dispute]) => ({ id, ...dispute })), decisions: state.decisions,
    legalEffect: "not-determined", sourceTruth: "unknown", globalCompleteness: "not-established" };
}
