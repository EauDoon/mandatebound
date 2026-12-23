import type { MandateBoundCasePack } from "./casepack.js";
import type { CaseAssessmentInput } from "./operator.js";
import { createCaseReport } from "./report.js";

/** One verification and the metadata every evidence report derives from it. */
export function evidenceContext(input: CaseAssessmentInput) {
  const asOf = typeof input.anchors.asOf === "string" ? input.anchors.asOf : null;
  const report = createCaseReport(input.casePack, asOf === null ? { ...input.anchors, asOf: "" } : input.anchors);
  const parsedTime = asOf === null ? Number.NaN : Date.parse(asOf);
  const assessmentMillis = asOf !== null && Number.isFinite(parsedTime) && asOf.length === 24
    && new Date(parsedTime).toISOString() === asOf
    ? parsedTime : null;
  const pack = report.casePackDigest === undefined ? undefined : input.casePack as MandateBoundCasePack;
  const boundary = { valid: report.valid, casePackDigest: report.casePackDigest ?? null,
    assessedAt: asOf, legalEffect: "not-determined" as const,
    sourceTruth: "unknown" as const, globalCompleteness: "not-established" as const };
  return { report, pack, boundary, assessmentMillis };
}

/** Captured records in time order, each checked against its requirement's window and media types. */
export function createCaptureEvents({ pack, report, assessmentMillis }: ReturnType<typeof evidenceContext>) {
  const verified = new Map(report.envelopes.map((item) => [item.envelopeId, item]));
  // Coverage contracts declare at most one requirement for each source and event class.
  const requirements = new Map(pack?.coverageContract.requirements.map((row) => [`${row.sourceId}\0${row.eventClass}`, row]));
  return (pack?.protocolEvidence ?? []).map((item) => {
    const captured = Date.parse(item.capturedAt);
    const rule = requirements.get(`${item.sourceId}\0${item.eventClass}`);
    const early = rule ? Date.parse(rule.windowStart) - captured : 0;
    const late = rule ? captured - Date.parse(rule.windowEnd) : 0;
    const timing = early > 0 ? "before_window" as const : late > 0 ? "after_window" as const : "within_window" as const;
    const coverageFilter = rule ? { requirementId: rule.requirementId, timing,
      outsideByMilliseconds: Math.max(0, early, late), mediaTypeAccepted: rule.mediaTypes.includes(item.mediaType) } : null;
    return { envelopeId: item.envelopeId, sourceId: item.sourceId, eventClass: item.eventClass,
      capturedAt: item.capturedAt, afterAssessment: assessmentMillis === null ? null : captured > assessmentMillis,
      mediaType: item.mediaType, coverageFilter,
      evidenceEligible: verified.get(item.envelopeId)?.evidenceEligible === true,
      integrityStatus: verified.get(item.envelopeId)?.integrityStatus ?? "unknown",
    };
  }).sort((a, b) => {
    // Validated captures use fixed-width UTC timestamps with milliseconds.
    if (a.capturedAt !== b.capturedAt) return a.capturedAt < b.capturedAt ? -1 : 1;
    return a.envelopeId < b.envelopeId ? -1 : a.envelopeId > b.envelopeId ? 1 : 0;
  });
}
