import type {
  CasePackStatus,
  CasePackVerificationAnchors,
  MandateBoundCasePack,
} from "./casepack.js";
import { verifyMandateBoundCasePack } from "./casepack.js";
import type { Sha256Digest } from "./domain.js";
import { REPORT_STYLE } from "./report-style.js";
import { csvCell, markdownText } from "./text-export.js";

export { csvCell };

export interface CaseReportFinding {
  readonly code: string;
  readonly path: string;
  readonly message: string;
}

export interface CaseReportCoverage {
  readonly requirementId: string;
  readonly status: CasePackStatus;
  readonly matchedEnvelopes: number;
}

export interface CaseReportEnvelope {
  readonly envelopeId: string;
  readonly integrityStatus: CasePackStatus;
  readonly coverageStatus: CasePackStatus;
  readonly sourceTruthStatus: "unknown";
  readonly upstreamValid: boolean;
  readonly evidenceEligible: boolean;
}

export interface MandateBoundCaseReport {
  readonly format: "MandateBoundCaseReport/v1";
  readonly casePackId?: string;
  readonly casePackDigest?: Sha256Digest;
  readonly assessedAt: string;
  readonly valid: boolean;
  readonly legalEffect: "not-determined";
  readonly globalCompleteness: "not-established";
  readonly status: {
    readonly integrity: CasePackStatus;
    readonly coverage: CasePackStatus;
    readonly sourceTruth: "unknown" | "not_applicable";
    readonly upstreamValidity: CasePackStatus;
    readonly evidenceEligibility: CasePackStatus;
    readonly externalTrust: CasePackStatus;
    readonly delegation: CasePackStatus;
  };
  readonly nativeBundle: {
    readonly valid: boolean;
    readonly verifiedEntries: number;
    readonly totalEntries: number;
    readonly trustChecked: boolean;
  };
  readonly coverage: readonly CaseReportCoverage[];
  readonly envelopes: readonly CaseReportEnvelope[];
  readonly findings: readonly CaseReportFinding[];
}

function compareAscii(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

export function createCaseReport(
  casePack: unknown,
  anchors: CasePackVerificationAnchors,
): MandateBoundCaseReport {
  const verification = verifyMandateBoundCasePack(casePack, anchors);
  return {
    format: "MandateBoundCaseReport/v1",
    ...(verification.casePackId === undefined
      ? {}
      : { casePackId: verification.casePackId }),
    ...(verification.casePackDigest === undefined
      ? {}
      : { casePackDigest: verification.casePackDigest }),
    assessedAt: anchors.asOf,
    valid: verification.valid,
    legalEffect: "not-determined",
    globalCompleteness: verification.globalCompleteness,
    status: {
      integrity: verification.integrityStatus,
      coverage: verification.coverageStatus,
      sourceTruth: verification.sourceTruthStatus,
      upstreamValidity: verification.upstreamValidStatus,
      evidenceEligibility: verification.evidenceEligibilityStatus,
      externalTrust: verification.externalTrustStatus,
      delegation: verification.delegationStatus,
    },
    nativeBundle: {
      valid: verification.nativeBundle.valid,
      verifiedEntries: verification.nativeBundle.verifiedEntries,
      totalEntries: verification.nativeBundle.totalEntries,
      trustChecked: verification.nativeBundle.trustChecked,
    },
    coverage: [...verification.requirements]
      .sort((left, right) => compareAscii(left.requirementId, right.requirementId)),
    envelopes: [...verification.envelopes]
      .sort((left, right) => compareAscii(left.envelopeId, right.envelopeId)),
    findings: verification.issues.map((issue) => ({
      code: issue.code,
      path: issue.path,
      message: issue.message,
    })),
  };
}

function count(total: number, one: string, many: string): string {
  return total === 1 ? `One ${one}` : `${total} ${many}`;
}

/** The first cause a reviewer has to act on. It restates verifier results and adds no judgment. */
export function describeCaseReport(report: MandateBoundCaseReport): string {
  if (report.valid) return "The evidence holds together.";
  if (report.casePackDigest === undefined) return "This case file could not be verified.";
  const codes = new Set(report.findings.map((item) => item.code));
  if (codes.has("MBCP_ANCHOR_INVALID")) return "The reviewer's own reference values could not be read.";
  if (report.findings.some((item) => item.code === "MBCP_COVERAGE_PIN_MISMATCH" && item.path === "$.nativeEvidenceBundle.rootDigest")) {
    return "The case holds a different evidence bundle from the one its rules name.";
  }
  if (codes.has("MBCP_COVERAGE_PIN_MISMATCH")) return "The case's evidence rules are not the ones the reviewer expects.";
  if (codes.has("MBCP_COVERAGE_EXPIRED")) return "The case's evidence rules were not in force on the review date.";
  const total = (status: CasePackStatus): number => report.coverage.filter((item) => item.status === status).length;
  const conflicting = total("conflicting");
  const altered = report.envelopes.filter((item) => item.coverageStatus === "conflicting" && item.integrityStatus === "conflicting").length;
  // Blame the files only when every conflicting record failed on its own bytes. A
  // checkpoint or a mapping can conflict while the supplied file still matches.
  const onlyAltered = codes.has("MBCP_RAW_DIGEST_MISMATCH") && !codes.has("MBCP_DIGEST_MISMATCH")
    && report.envelopes.every((item) => item.coverageStatus !== "conflicting" || item.integrityStatus === "conflicting")
    && report.coverage.every((item) => item.status !== "conflicting" || item.matchedEnvelopes > 0);
  const missing = total("missing");
  const absent = report.coverage.filter((item) => item.status === "missing" && item.matchedEnvelopes === 0).length;
  const unknown = total("unknown") + total("unsupported");
  if (conflicting > 0) {
    return onlyAltered && altered > 0 ? `${count(altered, "record does", "records do")} not match what was sealed.`
      : `${count(conflicting, "required record has", "required records have")} conflicting evidence.`;
  }
  if (absent > 0) return `${count(absent, "required record is", "required records are")} missing.`;
  if (missing > 0) return `${count(missing, "required record is", "required records are")} incomplete.`;
  if (unknown > 0) return `${count(unknown, "record", "records")} cannot be checked yet.`;
  if (report.status.integrity === "conflicting") {
    return codes.has("MBCP_RAW_DIGEST_MISMATCH") ? "Some supplied evidence does not match what was sealed."
      : "Parts of this case contradict each other.";
  }
  if (report.status.delegation !== "satisfied") return "The agent's authority was not current on the review date.";
  if (report.status.externalTrust !== "satisfied" && report.status.externalTrust !== "not_applicable") {
    return "The external trust snapshot was not accepted.";
  }
  return "This case needs review.";
}

function escapeHtml(value: unknown): string {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll("\"", "&quot;")
    .replaceAll("'", "&#39;");
}

function statusCell(status: string): string {
  return `<span class="status status-${escapeHtml(status)}">${escapeHtml(status.replaceAll("_", " "))}</span>`;
}

function emptyCoverageMessage(report: MandateBoundCaseReport): string {
  return report.valid
    ? "No coverage requirements were reported."
    : "No coverage results were returned. An invalid assessment cannot establish that no requirements apply.";
}

function reviewCount(report: MandateBoundCaseReport): string {
  const total = report.coverage.filter((item) => item.status !== "satisfied" && item.status !== "not_applicable").length;
  return total === 1 ? "1 coverage requirement needs review" : `${total} coverage requirements need review`;
}

const AREA_LABELS: Readonly<Record<string, string>> = {
  integrity: "Files unchanged since sealing",
  coverage: "Required records present",
  sourceTruth: "Whether the sources told the truth",
  upstreamValidity: "Checks made at the source",
  evidenceEligibility: "Usable as evidence",
  externalTrust: "External trust list",
  delegation: "Agent's authority",
};

export function renderCaseReportHtml(report: MandateBoundCaseReport): string {
  const statusRows = Object.entries(report.status)
    .map(([name, value]) => `<tr><th scope="row">${escapeHtml(AREA_LABELS[name] ?? name)}</th><td>${statusCell(value)}</td></tr>`)
    .join("");
  const coverageRows = report.coverage.length === 0
    ? `<tr><td colspan="3">${emptyCoverageMessage(report)}</td></tr>`
    : report.coverage.map((item) =>
      `<tr><td>${escapeHtml(item.requirementId)}</td><td>${statusCell(item.status)}</td><td>${escapeHtml(item.matchedEnvelopes)}</td></tr>`)
      .join("");
  const envelopeRows = report.envelopes.length === 0
    ? "<tr><td colspan=\"5\">No protocol evidence envelopes were reported.</td></tr>"
    : report.envelopes.map((item) =>
      `<tr><td>${escapeHtml(item.envelopeId)}</td><td>${statusCell(item.integrityStatus)}</td><td>${statusCell(item.coverageStatus)}</td><td>${escapeHtml(item.upstreamValid)}</td><td>${escapeHtml(item.evidenceEligible)}</td></tr>`)
      .join("");
  const findingRows = report.findings.length === 0
    ? "<li>No verifier findings.</li>"
    : report.findings.map((finding) =>
      `<li><code>${escapeHtml(finding.code)}</code> at <code>${escapeHtml(finding.path)}</code>: ${escapeHtml(finding.message)}</li>`)
      .join("");
  const titleId = report.casePackId ?? "unidentified-casepack";
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>MandateBound case report: ${escapeHtml(titleId)}</title>
<style>${REPORT_STYLE}</style>
</head>
<body>
<a class="skip" href="#main">Skip to report</a>
<header>
<h1>${escapeHtml(describeCaseReport(report))}</h1>
<div class="meta">
<strong>Case</strong><span>${escapeHtml(titleId)}</span>
<strong>CasePack digest</strong><code>${escapeHtml(report.casePackDigest ?? "unavailable")}</code>
<strong>Assessed at</strong><time>${escapeHtml(report.assessedAt)}</time>
<strong>Verification</strong><span>${report.valid ? "valid" : "not valid"}</span>
<strong>Format</strong><span>MandateBoundCaseReport/v1</span>
</div>
<p class="boundary">This report is policy-relative decision support. Global completeness is not established and legal effect is not determined.</p>
<div class="summary" aria-label="Report summary">
<strong class="status status-${report.valid ? "satisfied" : "conflicting"}">${report.valid ? "Verification passed" : "Review required"}</strong>
<span>${report.coverage.length === 0 ? emptyCoverageMessage(report) : reviewCount(report)}</span>
<span>${report.findings.length} verifier ${report.findings.length === 1 ? "finding" : "findings"}</span>
</div>
<nav aria-label="Report sections"><a href="#assurance">Assurance</a><a href="#native-bundle">Native bundle</a><a href="#coverage">Coverage</a><a href="#evidence">Evidence</a><a href="#findings">Findings</a></nav>
</header>
<main id="main" tabindex="-1">
<h2 id="assurance">Assurance status</h2>
<table><tbody>${statusRows}</tbody></table>
<h2 id="native-bundle">Native bundle</h2>
<p>Verification: ${report.nativeBundle.valid ? "valid" : "not valid"}. Verified entries: ${escapeHtml(report.nativeBundle.verifiedEntries)} / ${escapeHtml(report.nativeBundle.totalEntries)}. Trust checked: ${report.nativeBundle.trustChecked ? "yes" : "no"}.</p>
<h2 id="coverage">Coverage requirements</h2>
<div class="table-scroll" role="region" aria-label="Coverage requirements" tabindex="0"><table><caption>Declared requirements only</caption><thead><tr><th scope="col">Requirement</th><th scope="col">Status</th><th scope="col">Matched envelopes</th></tr></thead><tbody>${coverageRows}</tbody></table></div>
<h2 id="evidence">Protocol evidence</h2>
<div class="table-scroll" role="region" aria-label="Protocol evidence" tabindex="0"><table><caption>Envelope verification, source truth remains unknown</caption><thead><tr><th scope="col">Envelope</th><th scope="col">Integrity</th><th scope="col">Coverage</th><th scope="col">Upstream valid</th><th scope="col">Evidence eligible</th></tr></thead><tbody>${envelopeRows}</tbody></table></div>
<h2 id="findings">Verifier findings</h2>
<ul>${findingRows}</ul>
</main>
</body>
</html>
`;
}

export function isCaseReportFor(
  report: MandateBoundCaseReport,
  casePack: MandateBoundCasePack,
): boolean {
  return report.casePackId === casePack.casePackId
    && report.casePackDigest === casePack.casePackDigest;
}

/** Presentation only. Re-verify the source CasePack to establish assurance. */
export function renderCaseReportMarkdown(report: MandateBoundCaseReport): string {
  const lines = [
    `# Case report: ${markdownText(report.casePackId ?? "unidentified-casepack")}`,
    "", `Assessed at: ${markdownText(report.assessedAt)}`,
    `Verification: ${report.valid ? "valid" : "not valid"}`,
    `CasePack digest: ${markdownText(report.casePackDigest ?? "unavailable")}`,
    "", "Legal effect is not determined. Global completeness is not established. Source truth remains unknown.",
    "", "## Assurance status", "", "| Area | Status |", "| --- | --- |",
    ...Object.entries(report.status).map(([key, value]) => `| ${markdownText(key)} | ${markdownText(value)} |`),
    "", "## Native bundle", "",
    `Verification: ${report.nativeBundle.valid ? "valid" : "not valid"}`,
    `Verified entries: ${report.nativeBundle.verifiedEntries} / ${report.nativeBundle.totalEntries}`,
    `Trust checked: ${report.nativeBundle.trustChecked ? "yes" : "no"}`,
    "", "## Protocol evidence", "",
    "Source truth remains unknown.", "",
    "| Envelope | Integrity | Coverage | Upstream valid | Evidence eligible |",
    "| --- | --- | --- | --- | --- |",
    ...report.envelopes.map((item) => `| ${markdownText(item.envelopeId)} | ${markdownText(item.integrityStatus)} | ${markdownText(item.coverageStatus)} | ${item.upstreamValid} | ${item.evidenceEligible} |`),
    ...(report.envelopes.length === 0 ? ["", "No protocol evidence envelopes were reported."] : []),
    "", "## Coverage requirements", "", "| Requirement | Status | Matched envelopes |", "| --- | --- | --- |",
    ...report.coverage.map((item) => `| ${markdownText(item.requirementId)} | ${markdownText(item.status)} | ${item.matchedEnvelopes} |`),
    ...(report.coverage.length === 0 ? ["", emptyCoverageMessage(report)] : []),
    "", "## Verifier findings", "",
    ...(report.findings.length === 0 ? ["No verifier findings."] : report.findings.map((item) =>
      `- ${markdownText(item.code)} at ${markdownText(item.path)}: ${markdownText(item.message)}`)),
  ];
  return `${lines.join("\n")}\n`;
}

type CsvValue = string | number;

function renderReportCsv(
  report: MandateBoundCaseReport,
  columns: readonly string[],
  values: readonly CsvValue[][],
): string {
  const heading = ["casePackId", "assessedAt", "verification", ...columns, "legalEffect", "globalCompleteness"];
  const context = [report.casePackId ?? "unidentified-casepack", report.assessedAt, report.valid ? "valid" : "not valid"];
  const records = values.length ? values : [columns.map(() => "")];
  const rows = [heading, ...records.map((row) => [...context, ...row, "not-determined", "not-established"])];
  return `${rows.map((row) => row.map(csvCell).join(",")).join("\r\n")}\r\n`;
}

/** RFC 4180 coverage export, with formula-neutralized cells and explicit assurance boundaries. */
export function renderCaseCoverageCsv(report: MandateBoundCaseReport): string {
  return renderReportCsv(report, ["requirementId", "status", "matchedEnvelopes"],
    report.coverage.map((row) => [row.requirementId, row.status, row.matchedEnvelopes]));
}

export function renderCaseFindingsCsv(report: MandateBoundCaseReport): string {
  return renderReportCsv(report, ["code", "path", "message"],
    report.findings.map((row) => [row.code, row.path, row.message]));
}

export function renderCaseEnvelopesCsv(report: MandateBoundCaseReport): string {
  const columns = ["envelopeId", "integrity", "coverage", "upstreamValid", "evidenceEligible", "sourceTruth"];
  return renderReportCsv(report, columns, report.envelopes.map((row) => [
    row.envelopeId, row.integrityStatus, row.coverageStatus,
    String(row.upstreamValid), String(row.evidenceEligible), row.sourceTruthStatus,
  ]));
}
