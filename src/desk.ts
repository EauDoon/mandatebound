import type { CasePackStatus, MandateBoundCasePack } from "./casepack.js";
import { sha256Bytes } from "./canonical.js";
import { actionForStatus, triageReport, type CaseAssessmentInput } from "./operator.js";
import { createCaptureEvents, evidenceContext } from "./evidence-context.js";
import { describeCaseReport, type CaseReportCoverage } from "./report.js";

/** Any of these leaves every requirement unassessed, whatever records were supplied. */
const RULE_REJECTIONS: ReadonlySet<string> = new Set([
  "MBCP_ANCHOR_INVALID", "MBCP_COVERAGE_PIN_MISMATCH", "MBCP_COVERAGE_EXPIRED",
]);

type CaptureEvent = ReturnType<typeof createCaptureEvents>[number];

interface DeskRecord extends CaptureEvent {
  /** This record on its own. The status of its requirement can differ when other records count toward it. */
  readonly status: CasePackStatus;
  readonly upstreamValid: boolean;
  readonly referenceId: string;
  readonly expectedDigest: string;
  readonly expectedBytes: number;
  readonly suppliedDigest: string | null;
  readonly suppliedBytes: number | null;
  readonly nativePaths: readonly string[];
}

/** The verifier reports a repeated or malformed entry as a finding, so here it is only skipped. */
function suppliedDigests(values: CaseAssessmentInput["anchors"]["rawEvidence"]) {
  const result = new Map<string, { readonly digest: string; readonly byteLength: number }>();
  for (const item of Array.isArray(values) ? values as NonNullable<typeof values> : []) {
    if (!(item?.bytes instanceof Uint8Array) || result.has(item.referenceId)) continue;
    result.set(item.referenceId, { digest: sha256Bytes(item.bytes), byteLength: item.bytes.byteLength });
  }
  return result;
}

function recordStatus(event: CaptureEvent, upstreamValid: boolean): CasePackStatus {
  if (event.integrityStatus === "conflicting") return "conflicting";
  const filter = event.coverageFilter;
  if (filter !== null && (filter.timing !== "within_window" || !filter.mediaTypeAccepted)) return "missing";
  return event.integrityStatus === "satisfied" && !upstreamValid ? "missing" : event.integrityStatus;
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
  { status, matchedEnvelopes }: CaseReportCoverage,
  minEnvelopes: number,
  rulesAccepted: boolean,
  records: readonly DeskRecord[],
): string {
  if (!rulesAccepted) return "Not assessed, because the case's evidence rules were not accepted for this review.";
  const outside = records.find((item) => item.coverageFilter !== null && item.coverageFilter.timing !== "within_window");
  const wrongType = records.find((item) => item.coverageFilter?.mediaTypeAccepted === false);
  // The verifier reads a requirement from these alone, so only they can explain its status.
  const counted = records.filter((item) => item.coverageFilter?.timing === "within_window" && item.coverageFilter.mediaTypeAccepted);
  switch (status) {
    case "satisfied":
      return records.every((item) => item.status === "satisfied")
        ? "Captured inside its window, and the supplied file matches its sealed digest."
        : "The case holds enough good records here, but another record for it does not count. Each one is listed below.";
    case "conflicting":
      return counted.some((item) => item.suppliedDigest !== null && !matchesSealedBytes(item))
        ? "The supplied file does not match the digest sealed in the case. One of them changed after the case was sealed."
        : counted.some((item) => item.integrityStatus === "conflicting")
          ? "The digests recorded for this record contradict another part of the case."
          : "The source checkpoint for this record failed its check or contradicts another checkpoint.";
    case "missing":
      if (matchedEnvelopes >= minEnvelopes) {
        if (counted.some((item) => item.integrityStatus === "missing")) {
          return "The record is present, but the case does not hold an artifact that it refers to.";
        }
        return counted.some((item) => !item.upstreamValid)
          ? "The record is present, but its own source check did not pass."
          : "The record is present, but its source checkpoint is absent, too old, unproven or declares a gap.";
      }
      if (outside?.coverageFilter) {
        const { timing, outsideByMilliseconds } = outside.coverageFilter;
        return `A record exists, but it was captured ${describeDelay(outsideByMilliseconds)} ${
          timing === "after_window" ? "after its window closed" : "before its window opened"}, so it does not count.`;
      }
      if (wrongType !== undefined) return `A record exists, but its format (${wrongType.mediaType}) is not accepted for this requirement.`;
      return records.length === 0
        ? "The case requires this record, and none was supplied."
        : `The case requires ${minEnvelopes} records, and ${matchedEnvelopes} can be counted.`;
    case "unknown":
      return counted.some((item) => item.suppliedDigest === null)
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
  const supplied = suppliedDigests(input.anchors.rawEvidence);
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
    const upstreamValid = upstream.get(event.envelopeId) ?? false;
    return {
      ...event,
      status: recordStatus(event, upstreamValid),
      upstreamValid,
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
    /** False when the evidence rules themselves were rejected, so no requirement was assessed. */
    rulesAccepted,
    report,
    assuranceTasks: triageReport(report),
    requirements: report.coverage.map((item) => {
      const rule = declared.get(item.requirementId);
      return {
        ...item,
        explanation: explainRequirement(item, rule?.minEnvelopes ?? 1, rulesAccepted,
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
