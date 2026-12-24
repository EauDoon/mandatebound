import type { CasePackVerificationAnchors, CasePackStatus } from "./casepack.js";
import { createCaseReport, csvCell, type MandateBoundCaseReport } from "./report.js";

export interface CaseAssessmentInput {
  readonly casePack: unknown;
  readonly anchors: CasePackVerificationAnchors;
}

export class OperatorInputError extends Error {
  readonly code = "ALB_OPERATOR_INPUT";
  constructor(message: string) {
    super(message);
    this.name = "OperatorInputError";
  }
}

export interface NamedCaseAssessment extends CaseAssessmentInput {
  readonly id: string;
}

export const MAX_ASSESSMENT_CASES = 100;

export function isCaseAssessmentId(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value);
}

/** Input order is preserved and each case retains its own independently supplied anchors. */
export function assessCases(inputs: readonly NamedCaseAssessment[]) {
  if (!Array.isArray(inputs) || inputs.length === 0 || inputs.length > MAX_ASSESSMENT_CASES) {
    throw new OperatorInputError("Provide between 1 and 100 cases.");
  }
  const ids = new Set<string>();
  for (const input of inputs) {
    if (input === null || typeof input !== "object" || !isCaseAssessmentId(input.id) || ids.has(input.id)
      || !Object.hasOwn(input, "casePack") || !Object.hasOwn(input, "anchors")
      || Object.keys(input).some((key) => !["id", "casePack", "anchors"].includes(key))) {
      throw new OperatorInputError("Each case requires a unique ASCII id, casePack, and anchors.");
    }
    ids.add(input.id);
  }
  const cases = inputs.map((input) => ({ id: input.id, report: createCaseReport(input.casePack, input.anchors) }));
  const verified = cases.filter((item) => item.report.valid).length;
  return {
    format: "MandateBoundCaseBatch/v1" as const,
    valid: verified === cases.length,
    legalEffect: "not-determined" as const,
    summary: { total: cases.length, verified, needsReview: cases.length - verified },
    cases,
  };
}

export interface CaseTriageItem {
  readonly area: string;
  readonly status: CasePackStatus;
  readonly priority: "high" | "normal";
  readonly action: string;
}

const ACTIONS: Record<CasePackStatus, string> = {
  satisfied: "Retain verified evidence and its independently held anchors.",
  not_applicable: "No collection action for this declared requirement.",
  conflicting: "Investigate conflicting bytes or bindings. Preserve the original evidence.",
  missing: "Collect the required evidence and independently verify its provenance.",
  unsupported: "Use a supported evidence format or arrange a separate manual review.",
  unknown: "Establish the missing trust or verification context before relying on this evidence.",
};

export function actionForStatus(status: CasePackStatus): string {
  return ACTIONS[status];
}

export function triageReport(report: MandateBoundCaseReport): CaseTriageItem[] {
  const statuses: [string, CasePackStatus][] = Object.entries(report.status)
    .filter(([area]) => area !== "sourceTruth") as [string, CasePackStatus][];
  return statuses
    .filter(([, status]) => status !== "satisfied" && status !== "not_applicable")
    .map(([area, status]): CaseTriageItem => ({
      area, status, priority: status === "conflicting" ? "high" : "normal", action: ACTIONS[status],
    }))
    .sort((a, b) => Number(b.priority === "high") - Number(a.priority === "high")
      || (a.area < b.area ? -1 : a.area > b.area ? 1 : 0));
}

/** Re-verifies source evidence; triage never upgrades policy or legal assurance. */
export function triageCase(input: CaseAssessmentInput) {
  const report = createCaseReport(input.casePack, input.anchors);
  return {
    format: "MandateBoundCaseTriage/v1" as const,
    ...(report.casePackId === undefined ? {} : { casePackId: report.casePackId }),
    ...(report.casePackDigest === undefined ? {} : { casePackDigest: report.casePackDigest }),
    assessedAt: report.assessedAt,
    valid: report.valid,
    legalEffect: "not-determined" as const,
    globalCompleteness: "not-established" as const,
    sourceTruth: "unknown" as const,
    items: triageReport(report),
    findings: report.findings,
  };
}

/** A collection task does not establish that newly supplied evidence is true. */
export function createEvidenceChecklist(input: CaseAssessmentInput) {
  const report = createCaseReport(input.casePack, input.anchors);
  return {
    format: "MandateBoundEvidenceChecklist/v1" as const,
    ...(report.casePackId === undefined ? {} : { casePackId: report.casePackId }),
    ...(report.casePackDigest === undefined ? {} : { casePackDigest: report.casePackDigest }),
    assessedAt: report.assessedAt,
    valid: report.valid,
    legalEffect: "not-determined" as const,
    globalCompleteness: "not-established" as const,
    requirements: report.coverage.map((item) => ({
      ...item,
      needsReview: item.status !== "satisfied" && item.status !== "not_applicable",
      action: ACTIONS[item.status],
    })),
    assuranceTasks: triageReport(report),
    findings: report.findings,
  };
}

/** Prioritize verifier work while preserving every case and its own anchors. */
export function createCaseReviewQueue(inputs: readonly NamedCaseAssessment[]) {
  const batch = assessCases(inputs);
  const cases = batch.cases.map(({ id, report }) => {
    const tasks = triageReport(report);
    const requirements = report.coverage.filter((item) => item.status !== "satisfied" && item.status !== "not_applicable");
    const highPriority = tasks.some((item) => item.priority === "high") || requirements.some((item) => item.status === "conflicting");
    return { id, casePackId: report.casePackId ?? null, casePackDigest: report.casePackDigest ?? null,
      assessedAt: report.assessedAt, valid: report.valid, priority: highPriority ? "high" as const : "normal" as const,
      needsReview: !report.valid || tasks.length > 0 || requirements.length > 0,
      assuranceTasks: tasks, requirements: requirements.map((item) => ({ ...item, action: ACTIONS[item.status] })),
      findingCount: report.findings.length };
  }).sort((left, right) => Number(right.priority === "high") - Number(left.priority === "high")
    || Number(right.needsReview) - Number(left.needsReview)
    || (left.id < right.id ? -1 : left.id > right.id ? 1 : 0));
  return { format: "MandateBoundReviewQueue/v1" as const, valid: batch.valid,
    legalEffect: "not-determined" as const, globalCompleteness: "not-established" as const,
    summary: { total: cases.length, needsReview: cases.filter((item) => item.needsReview).length,
      highPriority: cases.filter((item) => item.priority === "high").length }, cases };
}

/** Plan whole reviews in queue order. Never skip an urgent case to fill spare capacity. */
export function budgetCaseReviews(queue: ReturnType<typeof createCaseReviewQueue>, limit: number) {
  if (!Number.isSafeInteger(limit) || limit < 0) throw new RangeError("Expected a nonnegative task budget.");
  const work = queue.cases.filter(item => item.needsReview).map(item => ({
    id: item.id, priority: item.priority,
    assurance: item.assuranceTasks.length, requirements: item.requirements.length,
    tasks: Math.max(1, item.assuranceTasks.length + item.requirements.length),
  }));
  let remaining = limit;
  let count = 0;
  for (const item of work) {
    if (item.tasks > remaining) break;
    remaining -= item.tasks;
    count++;
  }
  const deferred = work.slice(count);
  return { limit, plannedTasks: limit - remaining, remaining, selected: work.slice(0, count), deferred,
    additionalTasksForNext: deferred[0] ? deferred[0].tasks - remaining : 0 };
}

/** Assign whole reviews without changing priority or carrying unused slots into later rounds. */
export function planReviewRounds(queue: ReturnType<typeof createCaseReviewQueue>, request: number | number[]) {
  const work = budgetCaseReviews(queue, 0).deferred;
  function allocate(limits: number[]) {
    let next = 0;
    const rounds = limits.map((limit, index) => {
      const start = next;
      let remaining = limit;
      for (const item of work.slice(start)) {
        if (item.tasks > remaining) break;
        remaining -= item.tasks;
        next++;
      }
      return { round: index + 1, limit, plannedTasks: limit - remaining, remaining,
        selected: work.slice(start, next) };
    });
    return { rounds, deferred: work.slice(next) };
  }
  if (Array.isArray(request)) return allocate(request);

  // The longest fitting prefix leaves the least work for later rounds.
  // Once a uniform limit fits, any larger limit fits as well.
  let lower = 0;
  let upper = work.reduce((sum, item) => sum + item.tasks, 0);
  const uniform = (limit: number) => allocate(Array.from({ length: request }, () => limit));
  while (lower < upper) {
    const middle = Math.floor((lower + upper) / 2);
    if (uniform(middle).deferred.length) lower = middle + 1;
    else upper = middle;
  }
  return { minimumTasksPerRound: lower, ...uniform(lower) };
}

/** Presentation only; rows include ready cases even when they have no tasks. */
export function renderCaseReviewQueueCsv(queue: ReturnType<typeof createCaseReviewQueue>): string {
  const rows: (string | number)[][] = [["id", "casePackDigest", "assessedAt", "verification", "priority", "kind", "item", "status", "action", "legalEffect"]];
  for (const item of queue.cases) {
    const tasks = [
      ...item.assuranceTasks.map((task) => ({ kind: "assurance", id: task.area, ...task })),
      ...item.requirements.map((task) => ({ kind: "coverage", id: task.requirementId, ...task })),
    ];
    for (const task of tasks.length === 0 ? [{ kind: "summary", id: "", status: "", action: "No review tasks reported." }] : tasks) {
      rows.push([item.id, item.casePackDigest ?? "unavailable", item.assessedAt, item.valid ? "valid" : "not valid",
        item.priority, task.kind, task.id, task.status, task.action, "not-determined"]);
    }
  }
  return `${rows.map((row) => row.map(csvCell).join(",")).join("\r\n")}\r\n`;
}

export function compareCaseAssessments(before: CaseAssessmentInput, after: CaseAssessmentInput) {
  const left = createCaseReport(before.casePack, before.anchors);
  const right = createCaseReport(after.casePack, after.anchors);
  return compareAssessmentReports(left, before.anchors, right, after.anchors);
}

/** Shared eligibility check for summary and detailed comparisons. */
export function assessmentCompatibility(left: MandateBoundCaseReport, before: CasePackVerificationAnchors,
  right: MandateBoundCaseReport, after: CasePackVerificationAnchors) {
  const reasons: string[] = [];
  if (left.casePackId === undefined) reasons.push("Before case identifier unavailable.");
  if (right.casePackId === undefined) reasons.push("After case identifier unavailable.");
  if (left.casePackId !== undefined && right.casePackId !== undefined && left.casePackId !== right.casePackId) {
    reasons.push("Case identifiers differ.");
  }
  if (before.coveragePolicyDigest !== after.coveragePolicyDigest) reasons.push("Coverage policy digests differ.");
  if (before.coverageContractDigest !== after.coverageContractDigest) reasons.push("Coverage contract digests differ.");
  return reasons.length === 0 ? { comparable: true as const } : { comparable: false as const, reason: reasons.join(" ") };
}

/** Internal projection of reports already verified for these inputs. */
export function compareAssessmentReports(left: MandateBoundCaseReport, before: CasePackVerificationAnchors,
  right: MandateBoundCaseReport, after: CasePackVerificationAnchors) {
  const { comparable, reason } = assessmentCompatibility(left, before, right, after);
  const changes = comparable ? Object.keys(left.status).flatMap((key) => {
    const area = key as keyof typeof left.status;
    const previous = left.status[area];
    const current = right.status[area];
    return previous === current ? [] : [{ area, before: previous, after: current,
      regression: previous === "satisfied" }];
  }) : [];
  return {
    format: "MandateBoundAssessmentComparison/v1" as const,
    comparable,
    legalEffect: "not-determined" as const,
    before: { assessedAt: left.assessedAt, valid: left.valid,
      ...(left.casePackDigest === undefined ? {} : { casePackDigest: left.casePackDigest }) },
    after: { assessedAt: right.assessedAt, valid: right.valid,
      ...(right.casePackDigest === undefined ? {} : { casePackDigest: right.casePackDigest }) },
    changes,
    hasRegression: comparable && ((left.valid && !right.valid) || changes.some((item) => item.regression)),
    reason: reason ?? "Same case identifier and coverage anchors.",
  };
}
