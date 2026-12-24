import type { CasePackStatus } from "./casepack.js";
import type { MandateBoundCaseReport } from "./report.js";
import type { SimulationResult } from "./simulator.js";

/** Plain-text views for a person at a terminal. JSON stays the default wherever a program may read stdout. */
export interface TextStyle {
  readonly bold: (text: string) => string;
  readonly dim: (text: string) => string;
  readonly good: (text: string) => string;
  readonly warn: (text: string) => string;
  readonly bad: (text: string) => string;
}

const ESCAPE = String.fromCharCode(27);

export function textStyle(color: boolean): TextStyle {
  const wrap = (open: number, close: number) => (text: string): string =>
    color ? `${ESCAPE}[${open}m${text}${ESCAPE}[${close}m` : text;
  return { bold: wrap(1, 22), dim: wrap(2, 22), good: wrap(32, 39), warn: wrap(33, 39), bad: wrap(31, 39) };
}

/** Values from a case file must not move the cursor, recolor the terminal or reorder text. */
function safe(value: string): string {
  return value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, "?");
}

function styledStatus(status: CasePackStatus, width: number, style: TextStyle): string {
  const text = status.replaceAll("_", " ").padEnd(width);
  if (status === "satisfied") return style.good(text);
  if (status === "conflicting") return style.bad(text);
  return status === "not_applicable" ? style.dim(text) : style.warn(text);
}

function table(rows: readonly (readonly [string, string])[]): string[] {
  const width = Math.max(...rows.map(([left]) => left.length));
  return rows.map(([left, right]) => `  ${left.padEnd(width)}  ${right}`);
}

export interface HelpContent {
  readonly releaseVersion: string;
  readonly commands: readonly { readonly name: string; readonly summary: string; readonly actions?: readonly string[] }[];
  readonly exitCodes: Readonly<Record<string, { readonly code: number; readonly meaning: string }>>;
}

function wrapWords(words: readonly string[], width: number, indent: string): string[] {
  const lines: string[] = [];
  let line = "";
  for (const word of words) {
    if (line !== "" && line.length + word.length + 1 > width) {
      lines.push(indent + line);
      line = "";
    }
    line = line === "" ? word : `${line} ${word}`;
  }
  return line === "" ? lines : [...lines, indent + line];
}

export function renderHelpText(help: HelpContent, style: TextStyle): string {
  const families = help.commands.filter((item) => item.actions !== undefined);
  return [
    `${style.bold("MandateBound")} ${help.releaseVersion}`,
    "Check the evidence behind an AI agent's purchase, offline.",
    "",
    style.bold("Start here"),
    ...table([
      ["mandatebound desk", "Open the evidence desk in your browser, with sample cases"],
      ["mandatebound sample altered-checkout > case.json", "Write a sample case file"],
      ["mandatebound case-report case.json --format text", "Check it and read the result"],
    ]),
    "",
    style.bold("Commands"),
    ...table(help.commands.map((item) => [item.name, item.summary])),
    "",
    style.bold("Actions"),
    ...families.flatMap((item) => [`  ${item.name}`,
      ...wrapWords((item.actions ?? []).map((action, index, all) => index === all.length - 1 ? action : `${action},`), 72, "    ")]),
    "",
    style.bold("Exit codes"),
    ...table(Object.values(help.exitCodes).map((item) => [String(item.code), item.meaning])),
    "",
    style.dim("Add --format json for the machine-readable form. Full reference: docs/CLI.md"),
    "",
  ].join("\n");
}

const AREA_LABELS: Readonly<Record<keyof MandateBoundCaseReport["status"], string>> = {
  integrity: "Records match their digests",
  coverage: "Required records present",
  upstreamValidity: "Source checks recorded as passed",
  evidenceEligibility: "Records usable for this case",
  delegation: "Agent authority current",
  externalTrust: "External trust snapshot",
  sourceTruth: "Records are true",
};

type CoverageView = "all" | "outstanding" | MandateBoundCaseReport;

function coverageLines(report: MandateBoundCaseReport, style: TextStyle, view: CoverageView): string[] {
  const unavailable = "  Not available. The assessment could not read them.";
  if (typeof view !== "string") {
    const heading = [style.bold("Required record changes"),
      style.dim(`Compared with ${safe(view.casePackId ?? "Unidentified CasePack")} as of ${safe(view.assessedAt)}`),
      style.dim("Matched by requirement ID only. Case identity may differ.")];
    if ((!view.valid && !view.coverage.length) || (!report.valid && !report.coverage.length)) {
      return [...heading, unavailable];
    }
    const before = new Map(view.coverage.map((item) => [item.requirementId, item]));
    const after = new Map(report.coverage.map((item) => [item.requirementId, item]));
    if (before.size !== view.coverage.length || after.size !== report.coverage.length) {
      return [...heading, "  Comparison unavailable. Requirement IDs repeat."];
    }
    const rows: string[] = [];
    const describe = (item: MandateBoundCaseReport["coverage"][number] | undefined) =>
      item ? `${styledStatus(item.status, 0, style)} (${item.matchedEnvelopes} matched)` : "absent from report";
    for (const id of [...new Set([...before.keys(), ...after.keys()])].sort()) {
      const left = before.get(id);
      const right = after.get(id);
      if (left?.status !== right?.status || left?.matchedEnvelopes !== right?.matchedEnvelopes) {
        rows.push(`  ${safe(id)}  ${describe(left)} -> ${describe(right)}`);
      }
    }
    return [...heading, ...(rows.length ? rows : ["  No changes in requirement coverage."])];
  }
  const items = view === "all" ? report.coverage : report.coverage.filter((item) =>
    item.status !== "satisfied" && item.status !== "not_applicable");
  const width = Math.max(0, ...items.map((item) => item.requirementId.length));
  const heading = view === "all" ? "Required records" : "Outstanding required records";
  if (!report.coverage.length) return [style.bold(heading), report.valid ? "  None declared." : unavailable];
  return [style.bold(heading), ...(items.length ? items.map((item) =>
    `  ${safe(item.requirementId).padEnd(width)}  ${styledStatus(item.status, 14, style)}  ${item.matchedEnvelopes} matched`)
    : ["  None among assessed requirements."])];
}

export function renderCaseReportText(
  report: MandateBoundCaseReport, style: TextStyle, view: CoverageView = "all",
): string {
  const areas = Object.keys(AREA_LABELS) as (keyof typeof AREA_LABELS)[];
  const areaWidth = Math.max(...areas.map((area) => AREA_LABELS[area].length));
  return [
    `${style.bold(safe(report.casePackId ?? "Unidentified CasePack"))}  ${report.valid
      ? style.good("evidence verified") : style.warn("needs review")}`,
    style.dim(`Assessed as of ${safe(report.assessedAt)}`),
    "",
    style.bold("Checks"),
    ...areas.map((area) => `  ${AREA_LABELS[area].padEnd(areaWidth)}  ${styledStatus(report.status[area], 0, style)}`),
    "",
    ...coverageLines(report, style, view),
    "",
    style.bold("Findings"),
    ...(report.findings.length === 0 ? ["  None."] : report.findings.flatMap((item) => [
      `  ${safe(item.message)}`, style.dim(`    ${safe(item.code)} at ${safe(item.path)}`),
    ])),
    "",
    style.dim("Legal effect is not determined. Records outside this case are not assessed."),
    "",
  ].join("\n");
}

export function renderSimulationText(
  results: SimulationResult | readonly SimulationResult[],
  style: TextStyle,
): string {
  const rows = Array.isArray(results) ? results as readonly SimulationResult[] : [results as SimulationResult];
  const width = Math.max("Scenario".length, ...rows.map((item) => item.scenario.length));
  const reasons = (item: SimulationResult): string => (item.decision?.reasonCodes ?? item.verification?.issues.map((issue) => issue.code) ?? []).join(", ");
  return [
    style.bold(`${"Scenario".padEnd(width)}  ${"Outcome".padEnd(12)}  Reason`),
    ...rows.map((item) => `${item.scenario.padEnd(width)}  ${item.passed
      ? String(item.observed).padEnd(12) : style.bad(String(item.observed).padEnd(12))}  ${reasons(item)}`),
    "",
    style.dim("Synthetic cases. An outcome is a policy branch, and its legal effect is not determined."),
    "",
  ].join("\n");
}
