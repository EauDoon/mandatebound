import type { CasePackStatus, MandateBoundCasePack } from "./casepack.js";
import { rawSnapshots } from "./operator-review.js";
import { actionForStatus, triageReport, type CaseAssessmentInput } from "./operator.js";
import { createCaptureEvents, evidenceContext } from "./evidence-context.js";
import { describeCaseReport } from "./report.js";

/** Any of these leaves every requirement unassessed, whatever records were supplied. */
const RULE_REJECTIONS: ReadonlySet<string> = new Set([
  "MBCP_ANCHOR_INVALID", "MBCP_COVERAGE_PIN_MISMATCH", "MBCP_COVERAGE_EXPIRED",
]);

type CaptureEvent = ReturnType<typeof createCaptureEvents>[number];

interface DeskRecord extends CaptureEvent {
  readonly upstreamValid: boolean;
  readonly referenceId: string;
  readonly expectedDigest: string;
  readonly expectedBytes: number;
  readonly suppliedDigest: string | null;
  readonly suppliedBytes: number | null;
  readonly nativePaths: readonly string[];
}

function matchesSealedBytes(record: DeskRecord): boolean {
  return record.suppliedDigest === record.expectedDigest && record.suppliedBytes === record.expectedBytes;
}

function describeDelay(milliseconds: number): string {
  const minutes = Math.floor(milliseconds / 60_000);
  if (minutes < 1) return "less than a minute";
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return minutes % 60 === 0 ? `${hours} h` : `${hours} h ${minutes % 60} min`;
  return `${Math.floor(hours / 24)} days`;
}

function explainRequirement(
  status: CasePackStatus,
  rulesAccepted: boolean,
  records: readonly DeskRecord[],
): string {
  if (!rulesAccepted) return "Not assessed, because the case's evidence rules were not accepted for this review.";
  const outside = records.find((item) => item.coverageFilter !== null && item.coverageFilter.timing !== "within_window");
  const wrongType = records.find((item) => item.coverageFilter?.mediaTypeAccepted === false);
  switch (status) {
    case "satisfied":
      return "Captured inside its window, and the supplied file matches its sealed digest.";
    case "conflicting":
      return records.some((item) => item.suppliedDigest !== null && !matchesSealedBytes(item))
        ? "The supplied file does not match the digest sealed in the case. One of them changed after the case was sealed."
        : "The case holds commitments for this record that contradict each other.";
    case "missing":
      if (outside?.coverageFilter) {
        const { timing, outsideByMilliseconds } = outside.coverageFilter;
        return `A record exists, but it was captured ${describeDelay(outsideByMilliseconds)} ${
          timing === "after_window" ? "after its window closed" : "before its window opened"}, so it does not count.`;
      }
      if (wrongType !== undefined) return `A record exists, but its format (${wrongType.mediaType}) is not accepted for this requirement.`;
      if (records.some((item) => !item.upstreamValid)) return "A record exists, but its own source check did not pass.";
      return records.length === 0
        ? "The case requires this record, and none was supplied."
        : "Fewer records were supplied than the case requires.";
    case "unknown":
      return records.some((item) => item.suppliedDigest === null)
        ? "The case names this file, but the file was not supplied. There is nothing to compare with its digest."
        : "The supplied evidence is not enough to establish this result.";
    case "unsupported":
      return "The record uses a form this version cannot verify.";
    case "not_applicable":
      return "Not needed for this case.";
  }
}

/**
 * One verification, joined for display: each declared requirement with the
 * window it covers, and each captured record with the digest of the bytes the
 * reviewer actually supplied. Statuses come from the verifier unchanged.
 */
export function createCaseDeskView(input: CaseAssessmentInput) {
  const supplied = new Map(rawSnapshots(input.anchors).map((item) => [item.referenceId, item]));
  const context = evidenceContext(input);
  const { report } = context;
  const pack: MandateBoundCasePack | undefined = context.pack;
  const declared = new Map(pack?.coverageContract.requirements.map((item) => [item.requirementId, item]));
  const envelopes = new Map(pack?.protocolEvidence.map((item) => [item.envelopeId, item]));
  const upstream = new Map(report.envelopes.map((item) => [item.envelopeId, item.upstreamValid]));
  const records = createCaptureEvents(context).map((event): DeskRecord => {
    const envelope = envelopes.get(event.envelopeId)!;
    const raw = envelope.rawEvidence;
    const actual = supplied.get(raw.reference.referenceId);
    return {
      ...event,
      upstreamValid: upstream.get(event.envelopeId) ?? false,
      referenceId: raw.reference.referenceId,
      expectedDigest: raw.digest,
      expectedBytes: raw.byteLength,
      suppliedDigest: actual?.digest ?? null,
      suppliedBytes: actual?.byteLength ?? null,
      nativePaths: envelope.mapping.outputArtifacts.map((output) => output.path),
    };
  });
  const rulesAccepted = !report.findings.some((item) => RULE_REJECTIONS.has(item.code));
  return {
    format: "MandateBoundCaseDeskView/v1" as const,
    legalEffect: "not-determined" as const,
    globalCompleteness: "not-established" as const,
    sourceTruth: "unknown" as const,
    headline: describeCaseReport(report),
    report,
    assuranceTasks: triageReport(report),
    requirements: report.coverage.map((item) => {
      const rule = declared.get(item.requirementId);
      return {
        ...item,
        explanation: explainRequirement(item.status, rulesAccepted,
          records.filter((record) => record.coverageFilter?.requirementId === item.requirementId)),
        action: actionForStatus(item.status),
        ...(rule === undefined ? {} : {
          sourceId: rule.sourceId, eventClass: rule.eventClass, mediaTypes: [...rule.mediaTypes],
          windowStart: rule.windowStart, windowEnd: rule.windowEnd, minEnvelopes: rule.minEnvelopes,
        }),
      };
    }),
    records,
    delegation: pack === undefined ? null : {
      delegationId: pack.delegationContext.delegationId,
      validFrom: pack.delegationContext.validFrom,
      validUntil: pack.delegationContext.validUntil,
    },
  };
}

export type CaseDeskView = ReturnType<typeof createCaseDeskView>;
