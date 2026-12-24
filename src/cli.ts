#!/usr/bin/env node

import { Buffer } from "node:buffer";
import { realpathSync } from "node:fs";
import { lstat, readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { TextDecoder } from "node:util";
import type { Readable, Writable } from "node:stream";
import { isAppealCheckpoint, replayAppealEvents } from "./appeals.js";
import {
  createApiServer,
  createDefaultPlatformEngine,
  isLoopbackAddress,
  type ApiServer,
  type PlatformEngine,
} from "./api.js";
import {
  createMandateBoundCasePack,
  verifyMandateBoundCasePack,
  type CasePackVerificationAnchors,
  type MandateBoundCasePack,
} from "./casepack.js";
import {
  CASEPACK_INPUT_LIMITS,
  CasePackInputError,
  parseCasePackInvocation,
  type CasePackInvocation,
} from "./casepack-input.js";
import {
  diffMandateBoundCasePacks,
  unpackMandateBoundCasePack,
} from "./casepack-tools.js";
import {
  assembleAp2DisputeEvidence,
  createAp2EvidenceTimeline,
  packAp2DisputeEvidence,
  reconcileAp2DisputeEvidencePack,
  buildAp2DisputeResponsePacket,
  renderAp2DisputeResponsePacketMarkdown,
  AP2_DISPUTE_PACKET_CATEGORIES,
  type Ap2DisputePacketCategory,
  renderAp2EvidenceTimelineCsv,
  renderAp2EvidenceTimelineHtml,
  renderAp2EvidenceTimelineMarkdown,
  verifyAp2DisputeEvidencePack,
  verifyAp2DisputeEvidencePacks,
  type Ap2EvidencePackBatchInputItem,
  type AssembleAp2DisputeEvidenceInput,
  type PackAp2DisputeEvidenceInput,
} from "./ap2-dispute.js";
import { isSha256Digest } from "./canonical.js";
import { renderCaseReportText, renderHelpText, renderSimulationText, textStyle, type TextStyle } from "./cli-text.js";
import { getConformanceStatement } from "./conformance.js";
import { assertEvaluationInput, EvaluationInputError } from "./evaluation-input.js";
import type {
  AppealEvent,
  EvidenceBundle,
  EvaluationInput,
  LiabilityDecision,
  Sha256Digest,
} from "./domain.js";
import {
  diffRulebooks,
  testPolicyPack,
  validatePolicyPack,
} from "./policy-tools.js";
import {
  createCaseReport, renderCaseReportHtml, renderCaseReportMarkdown,
  renderCaseCoverageCsv, renderCaseFindingsCsv, renderCaseEnvelopesCsv,
} from "./report.js";
import { MAX_ASSESSMENT_CASES, planReviewRounds, assessCases, budgetCaseReviews, compareCaseAssessments, createEvidenceChecklist, createCaseReviewQueue, isCaseAssessmentId, renderCaseReviewQueueCsv, triageCase } from "./operator.js";
import { createCrossCaseDossier, inventoryCaseEvidence, compareCaseCoverage, compareCaseEnvelopes, compareCaseFindings, compareCaseAnchorContext, createAssessmentReceipt, verifyAssessmentReceipt } from "./operator-review.js";
import { chooseRegisterCopy, compareRegisterCopies, reviewChoiceHandoff, verifyRegisterChoice } from "./register-choice.js";
import { acknowledgeEvidenceChanges, reviewEvidenceChanges, verifyEvidenceAcknowledgment } from "./evidence-change-review.js";
import { registerReceiptDecision, reviewRegisteredDecision } from "./decision-register.js";
import { decideReceiptDisposition, reviewReceiptDisposition } from "./receipt-disposition.js";
import { reconcileCustodyReceipts } from "./custody-reconciliation.js";
import { advanceCustody, backupCustody, recoverCustodyPrefix, restoreCustody, initializeCustody, transactCustody, reviewCustody, exportCustody } from "./case-custody.js";
import { openGovernanceCase, actOnGovernanceCase, refreshGovernanceCase, handoffGovernanceCase, GovernanceError } from "./case-governance.js";
import { auditJsonlStore } from "./store-audit.js";
import { planCaseCollection, summarizeCaseSources, createCaseCaptureTimeline, traceCaseMappings, inspectCaseCheckpoints, inspectCaseValidityWindows, findCaseContentReuse, findBatchCollectionBottlenecks, budgetCollectionSearches, renderCollectionBottlenecksCsv, summarizeBatchFindings, compareCaseBatches } from "./operator-evidence.js";
import type { StoreCheckpoint } from "./store.js";
import { ReviewInputError, reviewExternalEvidence } from "./review.js";
import { buildSampleCase, encodeCasePackInvocation, isSampleCaseName, SAMPLE_CASES } from "./samples.js";
import { buildScenario, SIMULATION_SCENARIOS, simulateScenario } from "./simulator.js";
import { DEFAULT_STRICT_JSON_LIMITS, parseStrictJson, StrictJsonError } from "./strict-json.js";
import type { DecisionAppealStore } from "./store.js";
import { JsonlStore, MemoryStore, StoreError } from "./store.js";
import { AP2_DISPUTE_FORMAT_RELEASE, ENGINE_VERSION, PROTOCOL_VERSION, RELEASE_VERSION } from "./version.js";
import { validateArtifact } from "./validation.js";
import { verifyVerifiableIntentChain } from "./verifiable-intent.js";
import type { VerifyVerifiableIntentChainInput } from "./verifiable-intent.js";

export const CLI_EXIT = Object.freeze({
  SUCCESS: 0,
  USAGE: 2,
  INVALID: 3,
  NOT_FOUND: 4,
  CONFLICT: 5,
  UNAVAILABLE: 6,
  INTERNAL: 70,
} as const);

export interface CliIo {
  readonly stdin?: Readable;
  readonly stdout?: Pick<Writable, "write">;
  readonly stderr?: Pick<Writable, "write">;
  readonly engine?: PlatformEngine;
  readonly store?: DecisionAppealStore;
  readonly signal?: AbortSignal;
  readonly onServer?: (server: ApiServer) => void;
}

interface ParsedArgs {
  readonly command?: string;
  readonly positionals: readonly string[];
  readonly options: Readonly<Record<string, string | boolean>>;
}

class CliError extends Error {
  public readonly code: string;
  public readonly exitCode: number;
  public readonly offset?: number;
  public readonly line?: number;

  public constructor(
    code: string,
    exitCode: number,
    message: string,
    options: { cause?: unknown; offset?: number; line?: number } = {},
  ) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = "CliError";
    this.code = code;
    this.exitCode = exitCode;
    if (options.offset !== undefined) this.offset = options.offset;
    if (options.line !== undefined) this.line = options.line;
  }
}

function diagnosticFields(error: { readonly offset?: number; readonly line?: number }): {
  readonly offset?: number;
  readonly line?: number;
} {
  return {
    ...(error.offset === undefined ? {} : { offset: error.offset }),
    ...(error.line === undefined ? {} : { line: error.line }),
  };
}

function locationFrom(error: unknown): { readonly offset?: number; readonly line?: number } {
  if (typeof error !== "object" || error === null) return {};
  const candidate = error as { readonly offset?: unknown; readonly line?: unknown };
  const offset = candidate.offset;
  const line = candidate.line;
  return {
    ...(typeof offset === "number" && Number.isSafeInteger(offset) && offset >= 0 ? { offset } : {}),
    ...(typeof line === "number" && Number.isSafeInteger(line) && line >= 1 ? { line } : {}),
  };
}

const VALUE_OPTIONS = new Set([
  "--store",
  "--host",
  "--port",
  "--scenario",
  "--input",
  "--format",
  "--compare",
  "--expected-pack-digest",
  "--category",
  "--expected-receipt-digest",
  "--task-budget",
  "--round-budgets",
  "--finish-in",
  "--max-searches",
]);
const FLAG_OPTIONS = new Set(["--help", "--version", "--collection"]);
const MAX_CLI_INPUT_BYTES = 4 * 1024 * 1024;
const MAX_AP2_CLI_INPUT_BYTES = 17 * 1024 * 1024;
/**
 * The JSON document budgets each command family reads with, as documented in
 * docs/CLI.md. A document's string values share its byte cap; depth and node
 * limits not overridden here are the strict-JSON defaults. Exported so the
 * documentation drift test reads the real values.
 */
export const CLI_INPUT_LIMITS = Object.freeze({
  default: Object.freeze({
    maxBytes: MAX_CLI_INPUT_BYTES,
    maxDepth: DEFAULT_STRICT_JSON_LIMITS.maxDepth,
    maxNodes: DEFAULT_STRICT_JSON_LIMITS.maxNodes,
  }),
  casepack: CASEPACK_INPUT_LIMITS,
  dispositionReview: Object.freeze({ maxBytes: 35 * 1024 * 1024, maxDepth: 50, maxNodes: 510_000 }),
  choiceHandoffReview: Object.freeze({ maxBytes: 53 * 1024 * 1024, maxDepth: 52, maxNodes: 770_000 }),
  ap2Dispute: Object.freeze({
    maxBytes: MAX_AP2_CLI_INPUT_BYTES,
    maxDepth: DEFAULT_STRICT_JSON_LIMITS.maxDepth,
    maxNodes: DEFAULT_STRICT_JSON_LIMITS.maxNodes,
  }),
});
const SIMULATE_SCENARIOS: readonly string[] = Object.freeze(["all", ...SIMULATION_SCENARIOS]);
const SAMPLE_NAMES: readonly string[] = Object.freeze([
  ...SAMPLE_CASES.map((item) => item.name), "batch", "evaluation", "bundle",
]);
const SERVE_UNAVAILABLE_CODES: ReadonlySet<string> = new Set(["EADDRINUSE", "EADDRNOTAVAIL", "EACCES"]);
const STORE_LOCKED_MESSAGE =
  "Store already has a writer. If no MandateBound process is using it, remove the stale .lock file next to the store.";
// `version` keeps its original meaning, the protocol version, for existing
// callers; the explicit fields say which version layer each value is.
const VERSION_FIELDS = Object.freeze({
  version: PROTOCOL_VERSION,
  protocolVersion: PROTOCOL_VERSION,
  releaseVersion: RELEASE_VERSION,
  engineVersion: ENGINE_VERSION,
  ap2PackFormatRelease: AP2_DISPUTE_FORMAT_RELEASE,
});
// One list per subcommand family: the dispatcher validates against it and
// --help prints it, so the two cannot drift apart.
const CASEPACK_ACTIONS = Object.freeze(["build", "verify", "unpack", "diff"] as const);
const POLICY_ACTIONS = Object.freeze(["validate", "test", "diff"] as const);
const AP2_DISPUTE_ACTIONS = Object.freeze([
  "resolve", "pack", "verify", "render", "batch", "reconcile", "packet",
] as const);
const VERIFIABLE_INTENT_ACTIONS = Object.freeze(["verify"] as const);
const VERIFIABLE_INTENT_INPUT_KEYS = Object.freeze([
  "l1", "l2", "l2PaymentPresentation", "l2CheckoutPresentation", "l3Payment", "l3Checkout",
  "issuerKeySnapshot", "expectedIssuerKeySourceDigest", "merchantKeySnapshot",
  "expectedMerchantKeySourceDigest", "asOf", "expected",
]);
const OPERATOR_ACTIONS = Object.freeze([
  "triage", "checklist", "batch", "compare", "audit", "inventory", "queue", "coverage-diff",
  "envelope-diff", "finding-diff", "anchor-diff", "receipt", "receipt-verify", "collect",
  "sources", "timeline", "lineage", "checkpoints", "windows", "reuse", "bottlenecks",
  "findings", "batch-diff", "dossier", "case-open", "case-act", "case-refresh", "case-handoff",
  "case-review-changes", "case-acknowledge-changes", "case-verify-acknowledgment",
  "custody-init", "custody-act", "custody-refresh", "custody-export", "custody-review", "custody-backup", "custody-restore", "custody-advance", "custody-recover-prefix", "reconcile-receipts",
  "decide-receipt", "review-receipt-decision", "register-receipt-decision", "review-registered-decision",
  "compare-register-copies", "choose-register-copy", "verify-register-choice", "review-choice-handoff",
] as const);
const CLI_COMMANDS = Object.freeze([
  { name: "desk", summary: "Open the evidence desk, a browser page served from this computer" },
  { name: "sample", summary: "Print a synthetic case file to try the other commands with" },
  { name: "verify", summary: "Verify a native evidence bundle" },
  { name: "decide", summary: "Evaluate a case and persist the policy result" },
  { name: "preview", summary: "Evaluate a native case without creating or writing a store" },
  { name: "explain", summary: "Explain a stored decision without legal effect" },
  { name: "appeal", summary: "Append an appeal event" },
  { name: "replay", summary: "Replay an appeal event history" },
  { name: "simulate", summary: "Run a named synthetic scenario" },
  { name: "review", summary: "Bind external source evidence to a review record" },
  { name: "serve", summary: "Listen on loopback with the reference API" },
  { name: "casepack", summary: "Build, verify, unpack, or diff a CasePack", actions: CASEPACK_ACTIONS },
  { name: "policy", summary: "Validate, test, or diff a policy pack", actions: POLICY_ACTIONS },
  { name: "case-report", summary: "Render reports, outstanding records or coverage changes with --compare" },
  {
    name: "ap2-dispute",
    summary: "Resolve, pack, verify, render, batch-verify, reconcile or packet AP2 dispute evidence",
    actions: AP2_DISPUTE_ACTIONS,
  },
  {
    name: "verifiable-intent",
    summary: "Verify one preserved Verifiable Intent v0.1 chain for dispute evidence",
    actions: VERIFIABLE_INTENT_ACTIONS,
  },
  { name: "conformance", summary: "Print the bounded capability statement" },
  {
    name: "operator",
    summary: "Inspect evidence, prioritize review, compare revisions, anchor receipts or audit snapshots",
    actions: OPERATOR_ACTIONS,
  },
] as const);
const CLI_COMMAND_NAMES = CLI_COMMANDS.map((command) => command.name);
const CLI_EXIT_MEANINGS: Readonly<Record<keyof typeof CLI_EXIT, string>> = Object.freeze({
  SUCCESS: "Completed; an unresolved policy outcome is still a successful evaluation.",
  USAGE: "Unknown command, action or option, or an invalid option value.",
  INVALID: "Invalid input, evidence or artifact, or a noncomparable or failed verification.",
  NOT_FOUND: "A requested stored resource does not exist.",
  CONFLICT: "A regression, conflict, mismatch or unresolved verification that needs review.",
  UNAVAILABLE: "Storage, a held store lock, or the requested loopback address or port is unavailable.",
  INTERNAL: "Unexpected internal failure; the command could not be completed.",
});
const CLI_EXIT_HELP = Object.freeze(Object.fromEntries(
  (Object.keys(CLI_EXIT) as (keyof typeof CLI_EXIT)[]).map((name) => [
    name,
    Object.freeze({ code: CLI_EXIT[name], meaning: CLI_EXIT_MEANINGS[name] }),
  ]),
));
const CLI_USAGE =
  "mandatebound <desk|sample|verify|decide|preview|explain|appeal|replay|simulate|review|serve|casepack|policy|case-report|ap2-dispute|verifiable-intent|conformance|operator> [--input PATH] [--format json|text|outstanding|html|markdown|csv|findings-csv|envelopes-csv]";
const CLI_INPUT_HELP =
  "JSON commands read one document from --input PATH, a positional path, or stdin (-). Empty documents are rejected. Interactive terminals require an explicit path instead of implicit stdin.";

function decodeUtf8(bytes: Uint8Array): string {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new CliError("ALB_JSON_INVALID", CLI_EXIT.INVALID, "Input JSON is invalid.");
  }
}

function parseArgs(argv: readonly string[]): ParsedArgs {
  const first = argv[0];
  const command = first === "--help" || first === "-h" ? "help" : first === "--version" ? "version" : first;
  const positionals: string[] = [];
  const options: Record<string, string | boolean> = Object.create(null) as Record<string, string | boolean>;
  for (let index = 1; index < argv.length; index += 1) {
    const given = argv[index];
    if (given === undefined) continue;
    // -h is the one short option: the conventional alias for --help.
    const argument = given === "-h" ? "--help" : given;
    if (VALUE_OPTIONS.has(argument)) {
      const value = argv[index + 1];
      if (value === undefined || value.startsWith("--")) {
        throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "A command option is missing its value.");
      }
      const name = argument.slice(2);
      if (options[name] !== undefined) {
        throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "Command option was provided more than once.");
      }
      options[name] = value;
      index += 1;
      continue;
    }
    if (FLAG_OPTIONS.has(argument)) {
      const name = argument.slice(2);
      if (options[name] !== undefined) {
        throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "Command option was provided more than once.");
      }
      options[name] = true;
      continue;
    }
    if (argument.startsWith("--")) {
      throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "Command option is not supported.");
    }
    positionals.push(argument);
  }
  return { ...(command === undefined ? {} : { command }), positionals, options };
}

function isTerminal(stream: object): boolean {
  return "isTTY" in stream && stream.isTTY === true;
}

function styleFor(stream: object): TextStyle {
  // https://no-color.org: any non-empty value turns color off.
  return textStyle(isTerminal(stream) && !process.env["NO_COLOR"]);
}

function writeJson(stream: Pick<Writable, "write">, value: unknown): void {
  stream.write(`${JSON.stringify(value)}\n`);
}

async function readStdin(stream: Readable, maxBytes: number): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunkValue of stream) {
    const chunk = Buffer.isBuffer(chunkValue) ? chunkValue : Buffer.from(chunkValue as Uint8Array);
    size += chunk.length;
    if (size > maxBytes) {
      throw new CliError("ALB_CLI_INPUT_LIMIT", CLI_EXIT.INVALID, "Input exceeds the configured limit.");
    }
    chunks.push(chunk);
  }
  return decodeUtf8(Buffer.concat(chunks, size));
}

function isInteractiveStdin(stream: Readable): boolean {
  return "isTTY" in stream && (stream as { readonly isTTY?: boolean }).isTTY === true;
}

async function readInput(
  pathValue: string | undefined,
  stdin: Readable,
  maxBytes = MAX_CLI_INPUT_BYTES,
  jsonLimits: { readonly maxDepth?: number; readonly maxNodes?: number } = {},
): Promise<unknown> {
  if (pathValue === undefined && isInteractiveStdin(stdin)) {
    throw new CliError(
      "ALB_CLI_USAGE",
      CLI_EXIT.USAGE,
      "Command requires a JSON input path. Pass --input PATH, a positional path, or pipe JSON on stdin.",
    );
  }
  const path = pathValue ?? "-";
  let text: string;
  if (path === "-") {
    text = await readStdin(stdin, maxBytes);
  } else {
    try {
      const metadata = await lstat(path);
      if (!metadata.isFile() || metadata.isSymbolicLink() || metadata.size > maxBytes) {
        throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Input file is not accepted.");
      }
      text = decodeUtf8(await readFile(path));
    } catch (error) {
      if (error instanceof CliError) throw error;
      throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Input file could not be read.", { cause: error });
    }
  }
  if (text.trim().length === 0) {
    throw new CliError(
      "ALB_CLI_INPUT",
      CLI_EXIT.INVALID,
      "Input is empty. Provide a JSON document via --input PATH or stdin.",
    );
  }
  try {
    return parseStrictJson(text, { maxBytes, maxStringBytes: maxBytes, ...jsonLimits });
  } catch (error) {
    if (error instanceof StrictJsonError) {
      throw new CliError(error.code, CLI_EXIT.INVALID, error.message, {
        cause: error,
        offset: error.offset,
      });
    }
    throw error;
  }
}

function readCasePackInput(pathValue: string | undefined, stdin: Readable): Promise<unknown> {
  const { maxBytes, maxDepth, maxNodes } = CASEPACK_INPUT_LIMITS;
  return readInput(pathValue, stdin, maxBytes, { maxDepth, maxNodes });
}

function decodeDispositionSource(value: unknown) {
  const source = asObject(value);
  if (!hasExactKeys(source, ["caseFile", "expectedHead", "invocation", "participant"])) {
    throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "A case file, independent head, invocation and participant are required.");
  }
  return { caseFile: source.caseFile, expectedHead: source.expectedHead,
    invocation: decodeCasePackInvocation(source.invocation), participant: source.participant };
}

function decodeNamedCases(value: unknown, side: "cases" | "before" | "after") {
  if (!Array.isArray(value) || value.length === 0 || value.length > 100) {
    throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, `${side}: Batch requires between 1 and 100 named cases.`);
  }
  const cases = value.map((entry: unknown, index) => {
    try {
      const item = asObject(entry);
      if (!hasExactKeys(item, ["id", "casePack", "anchors"]) || typeof item["id"] !== "string") {
        throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Batch cases require id, casePack, and anchors.");
      }
      return { id: item["id"], ...decodeCasePackInvocation({ casePack: item["casePack"], anchors: item["anchors"] }) };
    } catch (error) {
      if (!(error instanceof CliError) || error.code !== "ALB_CLI_INPUT") throw error;
      throw new CliError(error.code, error.exitCode, `${side}[${index}]: ${error.message}`, {
        cause: error, ...diagnosticFields(error),
      });
    }
  });
  const positions = new Map<string, number>();
  for (const [index, item] of cases.entries()) {
    if (!isCaseAssessmentId(item.id)) {
      throw new CliError("ALB_OPERATOR_INPUT", CLI_EXIT.INVALID,
        `${side}[${index}]: id requires 1 to 128 ASCII characters. Start with a letter or digit. `
        + "Use letters, digits, period, underscore, colon or hyphen for the rest.");
    }
    const first = positions.get(item.id);
    if (first !== undefined) {
      throw new CliError("ALB_OPERATOR_INPUT", CLI_EXIT.INVALID,
        `${side}[${index}]: duplicate id first used at ${side}[${first}].`);
    }
    positions.set(item.id, index);
  }
  return cases;
}

function asObject(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Input has an invalid shape.");
  }
  return value as Record<string, unknown>;
}

function hasExactKeys(
  value: Record<string, unknown>,
  required: readonly string[],
  optional: readonly string[] = [],
): boolean {
  const allowed = new Set([...required, ...optional]);
  return required.every((key) => Object.hasOwn(value, key))
    && Object.keys(value).every((key) => allowed.has(key));
}

async function storeFor(
  args: ParsedArgs,
  injected: DecisionAppealStore | undefined,
): Promise<{ store: DecisionAppealStore; owned: boolean }> {
  if (injected !== undefined) return { store: injected, owned: false };
  const path = args.options["store"];
  if (typeof path === "string") return { store: await JsonlStore.open(path), owned: true };
  return { store: new MemoryStore(), owned: true };
}

/**
 * Apply the API's complete-case boundary before the engine runs or a store is
 * opened. The engine would otherwise turn any JSON into a fabricated
 * `malformed-case` decision that decide persists and both commands print as a
 * successful evaluation.
 */
function evaluationCase(value: unknown): EvaluationInput {
  try {
    return assertEvaluationInput(value);
  } catch (error) {
    if (error instanceof EvaluationInputError) {
      throw new CliError(error.code, CLI_EXIT.INVALID, error.message, { cause: error });
    }
    throw error;
  }
}

function mappedCliError(error: unknown): CliError {
  const location = locationFrom(error);
  if (error instanceof CliError) return error;
  if (error instanceof GovernanceError) {
    return new CliError("ALB_CASE_GOVERNANCE", error.conflict ? CLI_EXIT.CONFLICT : CLI_EXIT.INVALID, error.message);
  }
  if (error instanceof StoreError) {
    const options = { cause: error, ...location };
    if (error.code.endsWith("NOT_FOUND")) {
      return new CliError(error.code, CLI_EXIT.NOT_FOUND, "Requested resource was not found.", options);
    }
    if (error.code === "ALB_STORE_LOCKED") {
      // Another writer, or a lock left by a process that was killed, holds the
      // store. That is an availability condition, not a state conflict, and
      // the message stays path-free.
      return new CliError(error.code, CLI_EXIT.UNAVAILABLE, STORE_LOCKED_MESSAGE, options);
    }
    if (/CONFLICT|FORK|DUPLICATE|SEQUENCE|TERMINAL|SUPERSESSION|EVENT_CAP/.test(error.code)) {
      return new CliError(error.code, CLI_EXIT.CONFLICT, "Requested state transition conflicts with current state.", options);
    }
    if (/OPEN|WRITE|CLOSED/.test(error.code)) {
      return new CliError(error.code, CLI_EXIT.UNAVAILABLE, "Storage is unavailable.", options);
    }
    return new CliError(error.code, CLI_EXIT.INVALID, "Stored artifact is invalid.", options);
  }
  const hasCode = typeof error === "object" && error !== null && "code" in error;
  const code = hasCode ? String(Reflect.get(error, "code")) : "ALB_INTERNAL";
  if (hasCode && /^ALB_[A-Z0-9_]+$/.test(code)) {
    return new CliError(code, CLI_EXIT.INVALID, "Artifact validation failed.", { cause: error, ...location });
  }
  if (error instanceof TypeError || error instanceof RangeError) {
    return new CliError("ALB_ARTIFACT_INVALID", CLI_EXIT.INVALID, "Protocol artifact is invalid.", {
      cause: error,
      ...location,
    });
  }
  return new CliError("ALB_INTERNAL", CLI_EXIT.INTERNAL, "Command could not be completed.", { cause: error });
}

function requireSingleInput(args: ParsedArgs): string | undefined {
  const option = args.options["input"];
  if (args.positionals.length > 1 || (args.positionals.length === 1 && option !== undefined)) {
    throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "Command accepts at most one input path.");
  }
  return typeof option === "string" ? option : args.positionals[0];
}

function assertOutputFormat(args: ParsedArgs, allowed: readonly string[]): string {
  const format = args.options["format"];
  const resolved = typeof format === "string" ? format : allowed[0];
  if (resolved === undefined || !allowed.includes(resolved)) {
    throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "Requested output format is not supported.");
  }
  return resolved;
}

function reviewRounds(args: ParsedArgs, format: string): number | number[] | undefined {
  const budgets = args.options["round-budgets"];
  const count = args.options["finish-in"];
  if (budgets === undefined && count === undefined) return undefined;
  if (format !== "json" || args.options["task-budget"] !== undefined ||
    (budgets !== undefined && count !== undefined)) {
    throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "Choose one queue planning option and use JSON output.");
  }
  if (typeof count === "string" && /^[1-9][0-9]*$/.test(count) && Number(count) <= MAX_ASSESSMENT_CASES) {
    return Number(count);
  }
  if (typeof budgets === "string") {
    const items = budgets.split(",");
    if (items.length <= MAX_ASSESSMENT_CASES &&
      items.every(item => /^(0|[1-9][0-9]*)$/.test(item) && Number.isSafeInteger(Number(item)))) {
      return items.map(Number);
    }
  }
  throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE,
    `Use 1 to ${MAX_ASSESSMENT_CASES} rounds and nonnegative integer task budgets.`);
}

function assertAllowedOptions(args: ParsedArgs, allowed: readonly string[]): void {
  const allowlist = new Set([...allowed, "format"]);
  if (Object.keys(args.options).some((name) => !allowlist.has(name))) {
    throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "Command option is not valid for this command.");
  }
}

function requireExpectedPackDigest(args: ParsedArgs): Sha256Digest {
  const value = args.options["expected-pack-digest"];
  if (typeof value !== "string" || !isSha256Digest(value)) {
    throw new CliError(
      "ALB_CLI_USAGE",
      CLI_EXIT.USAGE,
      "AP2 Pack verification requires --expected-pack-digest with a valid sha256 digest.",
    );
  }
  return value;
}

function requirePacketCategory(args: ParsedArgs): Ap2DisputePacketCategory {
  const value = args.options["category"];
  if (typeof value !== "string" || !(AP2_DISPUTE_PACKET_CATEGORIES as readonly string[]).includes(value)) {
    throw new CliError(
      "ALB_CLI_USAGE",
      CLI_EXIT.USAGE,
      `AP2 dispute packet requires --category with one of: ${AP2_DISPUTE_PACKET_CATEGORIES.join(", ")}.`,
    );
  }
  return value as Ap2DisputePacketCategory;
}

function parsePort(value: string | boolean | undefined): number {
  if (value === undefined) return 0;
  if (typeof value !== "string" || !/^[0-9]+$/.test(value)) {
    throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "Port is invalid.");
  }
  const port = Number(value);
  if (!Number.isSafeInteger(port) || port < 0 || port > 65_535) {
    throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "Port is invalid.");
  }
  return port;
}

function requireSubcommandInput(
  args: ParsedArgs,
  actions: readonly string[],
): { readonly action: string; readonly path?: string } {
  const action = args.positionals[0];
  const expected = actions.join(", ");
  if (action === undefined) {
    throw new CliError(
      "ALB_CLI_USAGE",
      CLI_EXIT.USAGE,
      `Command action is missing. Expected one of: ${expected}.`,
    );
  }
  if (!actions.includes(action) || args.positionals.length > 2) {
    throw new CliError(
      "ALB_CLI_USAGE",
      CLI_EXIT.USAGE,
      `Command action is unsupported. Expected one of: ${expected}.`,
    );
  }
  const positionalPath = args.positionals[1];
  const optionPath = args.options["input"];
  if (positionalPath !== undefined && optionPath !== undefined) {
    throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "Command accepts at most one input path.");
  }
  const path = typeof optionPath === "string" ? optionPath : positionalPath;
  return { action, ...(path === undefined ? {} : { path }) };
}

/** The shared decoder's messages are fixed and never echo input. */
function decodeCasePackInvocation(value: unknown): CasePackInvocation {
  try {
    return parseCasePackInvocation(value);
  } catch (error) {
    if (error instanceof CasePackInputError) {
      throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, error.message, { cause: error });
    }
    throw error;
  }
}

function buildCasePack(value: unknown): MandateBoundCasePack {
  const record = asObject(value);
  const material = Object.hasOwn(record, "casePack")
    ? (() => {
        if (!hasExactKeys(record, ["casePack"])) {
          throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "CasePack build input is invalid.");
        }
        return asObject(record["casePack"]);
      })()
    : record;
  if (Object.hasOwn(material, "casePackDigest")) {
    throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "CasePack build input is already sealed.");
  }
  const candidate = createMandateBoundCasePack(
    material as unknown as Omit<MandateBoundCasePack, "casePackDigest">,
  );
  const contract = asObject(candidate.coverageContract);
  const snapshot = candidate.externalTrustSnapshot;
  const verification = verifyMandateBoundCasePack(candidate, {
    asOf: candidate.createdAt,
    coveragePolicyDigest:
      contract["policyDigest"] as CasePackVerificationAnchors["coveragePolicyDigest"],
    coverageContractDigest:
      contract["contractDigest"] as CasePackVerificationAnchors["coverageContractDigest"],
    ...(snapshot === undefined
      ? {}
      : { externalTrustSnapshotDigest: snapshot.snapshotDigest }),
  });
  if (verification.integrityStatus === "conflicting") {
    throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "CasePack build input is invalid.");
  }
  return candidate;
}

export async function runCli(
  argv: readonly string[],
  io: CliIo = {},
): Promise<number> {
  const stdin = io.stdin ?? process.stdin;
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const engine = io.engine ?? createDefaultPlatformEngine();
  let ownedStore: DecisionAppealStore | undefined;
  try {
    const args = parseArgs(argv);
    const personReading = isTerminal(stdout) && args.options["format"] === undefined;
    const bareInvocation = args.command === undefined && Object.keys(args.options).length === 0;
    if (args.command === "help" || args.options["help"] === true || (bareInvocation && personReading)) {
      if (personReading || assertOutputFormat(args, ["json", "text"]) === "text") {
        stdout.write(renderHelpText({
          releaseVersion: RELEASE_VERSION, commands: CLI_COMMANDS, exitCodes: CLI_EXIT_HELP,
        }, styleFor(stdout)));
        return bareInvocation ? CLI_EXIT.USAGE : CLI_EXIT.SUCCESS;
      }
      writeJson(stdout, {
        ok: true,
        result: {
          name: "MandateBound",
          ...VERSION_FIELDS,
          usage: CLI_USAGE,
          commands: CLI_COMMANDS,
          input: CLI_INPUT_HELP,
          scenarios: SIMULATE_SCENARIOS,
          samples: SAMPLE_NAMES,
          exitCodes: CLI_EXIT_HELP,
        },
      });
      return CLI_EXIT.SUCCESS;
    }
    if (args.command === "version" || args.options["version"] === true) {
      assertOutputFormat(args, ["json"]);
      writeJson(stdout, {
        ok: true,
        result: {
          name: "MandateBound",
          ...VERSION_FIELDS,
        },
      });
      return CLI_EXIT.SUCCESS;
    }
    switch (args.command) {
      case "verify": {
        assertOutputFormat(args, ["json"]);
        assertAllowedOptions(args, ["input"]);
        const bundle = await readInput(requireSingleInput(args), stdin) as EvidenceBundle;
        const report = await engine.verifyEvidenceBundle(bundle);
        writeJson(stdout, { ok: report.valid, result: report });
        return report.valid ? CLI_EXIT.SUCCESS : CLI_EXIT.INVALID;
      }
      case "preview": {
        assertOutputFormat(args, ["json"]);
        assertAllowedOptions(args, ["input"]);
        const input = evaluationCase(await readInput(requireSingleInput(args), stdin));
        const decision = await engine.evaluateCase(input);
        writeJson(stdout, { ok: true, result: decision });
        return CLI_EXIT.SUCCESS;
      }
      case "decide": {
        assertOutputFormat(args, ["json"]);
        assertAllowedOptions(args, ["input", "store"]);
        const input = evaluationCase(await readInput(requireSingleInput(args), stdin));
        const decision = await engine.evaluateCase(input);
        const resolved = await storeFor(args, io.store);
        if (resolved.owned) ownedStore = resolved.store;
        await resolved.store.putDecision(decision);
        writeJson(stdout, { ok: true, result: decision });
        return CLI_EXIT.SUCCESS;
      }
      case "explain": {
        assertOutputFormat(args, ["json"]);
        assertAllowedOptions(args, ["input"]);
        const decision = await readInput(requireSingleInput(args), stdin) as LiabilityDecision;
        const explanation = await engine.explainDecision(decision);
        writeJson(stdout, { ok: true, result: { explanation, legalEffect: "not-determined" } });
        return CLI_EXIT.SUCCESS;
      }
      case "appeal": {
        assertOutputFormat(args, ["json"]);
        assertAllowedOptions(args, ["input", "store"]);
        const input = await readInput(requireSingleInput(args), stdin);
        const record = asObject(input);
        let event = input as AppealEvent;
        let seedDecision: LiabilityDecision | undefined;
        // An `event` key selects the {event, decision?} envelope, and then
        // nothing else may sit beside it: a misspelled `decision` was silently
        // dropped. Any other document is the event itself.
        if (Object.hasOwn(record, "event")) {
          if (!hasExactKeys(record, ["event"], ["decision"])) {
            throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Appeal input is invalid.");
          }
          event = record["event"] as AppealEvent;
          seedDecision = record["decision"] as LiabilityDecision | undefined;
        }
        const resolved = await storeFor(args, io.store);
        if (resolved.owned) ownedStore = resolved.store;
        if (seedDecision !== undefined) await resolved.store.putDecision(seedDecision);
        const appeal = await resolved.store.appendAppeal(event);
        writeJson(stdout, { ok: true, result: appeal });
        return CLI_EXIT.SUCCESS;
      }
      case "replay": {
        assertOutputFormat(args, ["json"]);
        assertAllowedOptions(args, ["input"]);
        const input = await readInput(requireSingleInput(args), stdin);
        // Either a bare events array or exactly {events, checkpoint?}.
        const record: Record<string, unknown> = Array.isArray(input) ? { events: input }
          : typeof input === "object" && input !== null ? input as Record<string, unknown> : {};
        const events = record["events"];
        if (!Array.isArray(events) || !hasExactKeys(record, ["events"], ["checkpoint"])) {
          throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Replay input is invalid.");
        }
        const checkpoint = record["checkpoint"];
        if (checkpoint !== undefined && !isAppealCheckpoint(checkpoint)) {
          throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Replay checkpoint is invalid.");
        }
        const validatedEvents = events.map((event) => {
          const validation = validateArtifact<AppealEvent>("appeal_event", event);
          if (!validation.ok) {
            throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Replay event is invalid.");
          }
          return validation.value;
        });
        const replay = replayAppealEvents(validatedEvents, checkpoint);
        writeJson(stdout, { ok: replay.issues.length === 0, result: replay });
        return replay.issues.length === 0 ? CLI_EXIT.SUCCESS : CLI_EXIT.CONFLICT;
      }
      case "sample": {
        assertOutputFormat(args, ["json"]);
        assertAllowedOptions(args, []);
        const name = args.positionals[0];
        if (name === undefined || args.positionals.length > 1) {
          throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE,
            `Sample requires one name. Expected one of: ${SAMPLE_NAMES.join(", ")}.`);
        }
        if (!SAMPLE_NAMES.includes(name)) {
          throw new CliError("ALB_SAMPLE_UNKNOWN", CLI_EXIT.INVALID,
            `Unknown sample. Expected one of: ${SAMPLE_NAMES.join(", ")}.`);
        }
        // The document itself, not an {ok, result} envelope: it is the input
        // the other commands read, so it must work when saved or piped.
        writeJson(stdout, isSampleCaseName(name) ? encodeCasePackInvocation(buildSampleCase(name))
          : name === "batch" ? {
              cases: SAMPLE_CASES.map((item) => ({ id: item.name, ...encodeCasePackInvocation(buildSampleCase(item.name)) })),
            }
          : name === "bundle" ? buildScenario("principal").bundle : buildScenario("principal").input);
        return CLI_EXIT.SUCCESS;
      }
      case "simulate": {
        const format = assertOutputFormat(args, ["json", "text"]);
        assertAllowedOptions(args, ["scenario"]);
        if (args.positionals.length > 1) {
          throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "Simulate accepts one scenario.");
        }
        const optionScenario = args.options["scenario"];
        if (args.positionals.length === 1 && typeof optionScenario === "string") {
          throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "Simulate scenario must be provided once.");
        }
        const scenario = typeof optionScenario === "string" ? optionScenario : (args.positionals[0] ?? "all");
        if (!SIMULATE_SCENARIOS.includes(scenario)) {
          throw new CliError(
            "ALB_SCENARIO_UNKNOWN",
            CLI_EXIT.INVALID,
            `Unknown scenario. Expected one of: ${SIMULATE_SCENARIOS.join(", ")}.`,
          );
        }
        const result = await simulateScenario(scenario);
        if (format === "text") stdout.write(renderSimulationText(result, styleFor(stdout)));
        else writeJson(stdout, { ok: true, result });
        return CLI_EXIT.SUCCESS;
      }
      case "review": {
        assertOutputFormat(args, ["json"]);
        assertAllowedOptions(args, ["input"]);
        const input = await readInput(requireSingleInput(args), stdin);
        let result;
        try {
          result = reviewExternalEvidence(input);
        } catch (error) {
          if (error instanceof ReviewInputError) {
            throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, error.message, { cause: error });
          }
          throw error;
        }
        writeJson(stdout, { ok: result.verdict === "recorded", result });
        if (result.verdict === "recorded") return CLI_EXIT.SUCCESS;
        if (result.verdict === "conflicting") return CLI_EXIT.CONFLICT;
        return CLI_EXIT.INVALID;
      }
      case "desk":
      case "serve": {
        const desk = args.command === "desk";
        const format = assertOutputFormat(args, desk ? ["json", "text"] : ["json"]);
        // The desk stores nothing, so it takes no store to lock.
        assertAllowedOptions(args, desk ? ["host", "port"] : ["store", "host", "port"]);
        if (args.positionals.length !== 0) {
          throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, desk
            ? "Desk does not accept an input path. Open case files from the page."
            : "Serve does not accept an input path.");
        }
        // Validate the bind before opening, and so locking, a store.
        const host = typeof args.options["host"] === "string" ? args.options["host"] : "127.0.0.1";
        if (!isLoopbackAddress(host)) {
          throw new CliError(
            "ALB_CLI_USAGE",
            CLI_EXIT.USAGE,
            `${desk ? "Desk" : "Serve"} binds only to a loopback IP literal such as 127.0.0.1 or ::1.`,
          );
        }
        const port = parsePort(args.options["port"]);
        const resolvedStore = await storeFor(args, io.store);
        let server: ApiServer | undefined;
        try {
          server = createApiServer({
            store: resolvedStore.store,
            engine,
            host,
            port,
            desk,
          });
          io.onServer?.(server);
          if (io.signal !== undefined) {
            io.signal.addEventListener("abort", () => { void server?.close(); }, { once: true });
          }
          const address = await server.listen();
          if (desk && (personReading || format === "text")) {
            const style = styleFor(stdout);
            stdout.write(`Evidence desk: ${style.bold(`${address.url}/`)}\n${style.dim(
              "Open that address in a browser on this computer. Press Ctrl+C to stop.")}\n`);
          } else {
            writeJson(stdout, { ok: true, result: {
              status: "listening", host: address.host, port: address.port, ...(desk ? { url: `${address.url}/` } : {}),
            } });
          }
          return CLI_EXIT.SUCCESS;
        } catch (error) {
          if (server !== undefined) await server.close().catch(() => undefined);
          else if (resolvedStore.owned) await resolvedStore.store.close().catch(() => undefined);
          const code = typeof error === "object" && error !== null ? Reflect.get(error, "code") : undefined;
          if (typeof code === "string" && SERVE_UNAVAILABLE_CODES.has(code)) {
            // A busy or unbindable port is an environment condition, not an
            // internal error.
            throw new CliError(
              "ALB_SERVE_UNAVAILABLE",
              CLI_EXIT.UNAVAILABLE,
              "The requested loopback address or port is unavailable.",
              { cause: error },
            );
          }
          throw error;
        }
      }
      case "casepack": {
        assertOutputFormat(args, ["json"]);
        assertAllowedOptions(args, ["input"]);
        const invocation = requireSubcommandInput(args, CASEPACK_ACTIONS);
        const input = await readCasePackInput(invocation.path, stdin);
        if (invocation.action === "build") {
          writeJson(stdout, { ok: true, result: buildCasePack(input) });
          return CLI_EXIT.SUCCESS;
        }
        if (invocation.action === "verify") {
          const decoded = decodeCasePackInvocation(input);
          const report = verifyMandateBoundCasePack(decoded.casePack, decoded.anchors);
          writeJson(stdout, { ok: report.valid, result: report });
          return report.valid ? CLI_EXIT.SUCCESS : CLI_EXIT.INVALID;
        }
        if (invocation.action === "unpack") {
          const decoded = decodeCasePackInvocation(input);
          const report = unpackMandateBoundCasePack(decoded.casePack, decoded.anchors);
          writeJson(stdout, { ok: report.unpacked, result: report });
          return report.unpacked ? CLI_EXIT.SUCCESS : CLI_EXIT.INVALID;
        }
        const record = asObject(input);
        if (!hasExactKeys(record, ["before", "after"])) {
          throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "CasePack diff input is invalid.");
        }
        const before = decodeCasePackInvocation(record["before"]);
        const after = decodeCasePackInvocation(record["after"]);
        const report = diffMandateBoundCasePacks(
          before.casePack,
          before.anchors,
          after.casePack,
          after.anchors,
        );
        writeJson(stdout, { ok: report.comparable, result: report });
        return report.comparable ? CLI_EXIT.SUCCESS : CLI_EXIT.INVALID;
      }
      case "policy": {
        assertOutputFormat(args, ["json"]);
        assertAllowedOptions(args, ["input"]);
        const invocation = requireSubcommandInput(args, POLICY_ACTIONS);
        const input = await readInput(invocation.path, stdin);
        if (invocation.action === "validate") {
          const report = validatePolicyPack(input);
          writeJson(stdout, { ok: report.valid, result: report });
          return report.valid ? CLI_EXIT.SUCCESS : CLI_EXIT.INVALID;
        }
        if (invocation.action === "test") {
          const report = testPolicyPack(input);
          writeJson(stdout, { ok: report.valid && report.passed, result: report });
          if (!report.valid) return CLI_EXIT.INVALID;
          return report.passed ? CLI_EXIT.SUCCESS : CLI_EXIT.CONFLICT;
        }
        const report = diffRulebooks(input);
        writeJson(stdout, { ok: report.valid, result: report });
        return report.valid ? CLI_EXIT.SUCCESS : CLI_EXIT.INVALID;
      }
      case "case-report": {
        assertAllowedOptions(args, ["input", "compare"]);
        const format = assertOutputFormat(args, ["json", "text", "outstanding", "html", "markdown", "csv", "findings-csv", "envelopes-csv"]);
        const compare = args.options["compare"];
        if (compare !== undefined && (format !== "text" || compare === "-" || !compare)) {
          throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "Use --compare with a reference file and --format text.");
        }
        const input = await readCasePackInput(requireSingleInput(args), stdin);
        const decoded = decodeCasePackInvocation(input);
        const report = createCaseReport(decoded.casePack, decoded.anchors);
        if (typeof compare === "string") {
          const other = decodeCasePackInvocation(await readCasePackInput(compare, stdin));
          const reference = createCaseReport(other.casePack, other.anchors);
          stdout.write(renderCaseReportText(report, styleFor(stdout), reference));
        } else if (format === "outstanding") stdout.write(renderCaseReportText(report, styleFor(stdout), "outstanding"));
        else if (format === "text") stdout.write(renderCaseReportText(report, styleFor(stdout)));
        else if (format === "html") stdout.write(renderCaseReportHtml(report));
        else if (format === "markdown") stdout.write(renderCaseReportMarkdown(report));
        else if (format === "csv") stdout.write(renderCaseCoverageCsv(report));
        else if (format === "findings-csv") stdout.write(renderCaseFindingsCsv(report));
        else if (format === "envelopes-csv") stdout.write(renderCaseEnvelopesCsv(report));
        else writeJson(stdout, { ok: report.valid, result: report });
        return report.valid ? CLI_EXIT.SUCCESS : CLI_EXIT.INVALID;
      }
      case "ap2-dispute": {
        const invocation = requireSubcommandInput(args, AP2_DISPUTE_ACTIONS);
        const needsPackAnchor = invocation.action === "verify" ||
          invocation.action === "render" ||
          invocation.action === "reconcile" ||
          invocation.action === "packet";
        assertAllowedOptions(
          args,
          invocation.action === "packet"
            ? ["input", "expected-pack-digest", "category"]
            : needsPackAnchor ? ["input", "expected-pack-digest"] : ["input"],
        );
        const verificationOptions = needsPackAnchor
          ? { expectedPackDigest: requireExpectedPackDigest(args) }
          : null;
        const format = assertOutputFormat(
          args,
          invocation.action === "render"
            ? ["json", "html", "markdown", "csv"]
            : invocation.action === "packet" ? ["json", "markdown"] : ["json"],
        );
        const input = asObject(await readInput(invocation.path, stdin, MAX_AP2_CLI_INPUT_BYTES));
        if (invocation.action === "batch") {
          if (!hasExactKeys(input, ["packs"]) || !Array.isArray(input["packs"])) {
            throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "AP2 Pack batch input must be exactly { packs: [...] }.");
          }
          let batch;
          try {
            batch = verifyAp2DisputeEvidencePacks(input["packs"] as Ap2EvidencePackBatchInputItem[]);
          } catch (error) {
            // The library's batch messages are fixed and never echo input.
            if (error instanceof TypeError) {
              throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, `${error.message}.`, { cause: error });
            }
            throw error;
          }
          const exit = batch.summary.invalid > 0
            ? CLI_EXIT.INVALID
            : batch.summary.unresolved > 0 || batch.summary.changed > 0
              ? CLI_EXIT.CONFLICT
              : CLI_EXIT.SUCCESS;
          writeJson(stdout, { ok: exit === CLI_EXIT.SUCCESS, result: batch });
          return exit;
        }
        if (invocation.action === "resolve") {
          if (
            !hasExactKeys(input, ["transactionId", "asOf", "verificationPlan", "sources"])
            || typeof input["transactionId"] !== "string"
            || typeof input["asOf"] !== "string"
            || typeof input["verificationPlan"] !== "object"
            || input["verificationPlan"] === null
            || !Array.isArray(input["sources"])
          ) {
            throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "AP2 dispute input is invalid.");
          }
          const result = assembleAp2DisputeEvidence(
            input as unknown as AssembleAp2DisputeEvidenceInput,
          );
          writeJson(stdout, { ok: result.status === "evidence_verified", result });
          return result.status === "evidence_verified" ? CLI_EXIT.SUCCESS : CLI_EXIT.CONFLICT;
        }
        if (invocation.action === "pack") {
          if (
            !hasExactKeys(input, [
              "transactionId",
              "asOf",
              "createdAt",
              "verificationPlan",
              "sources",
              "checkoutVersions",
              "revocations",
            ])
          ) {
            throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "AP2 Evidence Pack input is invalid.");
          }
          const pack = packAp2DisputeEvidence(input as unknown as PackAp2DisputeEvidenceInput);
          writeJson(stdout, { ok: true, result: pack });
          return CLI_EXIT.SUCCESS;
        }
        if (verificationOptions === null) {
          throw new CliError("ALB_INTERNAL", CLI_EXIT.INTERNAL, "Command could not be completed.");
        }
        const packInput = hasExactKeys(input, ["ok", "result"]) && input["ok"] === true
          ? input["result"]
          : input;
        if (invocation.action === "packet") {
          const category = requirePacketCategory(args);
          const packetOptions = { ...verificationOptions, category };
          const packet = buildAp2DisputeResponsePacket(packInput, packetOptions);
          if (packet.packDigest === null) {
            if (format !== "json") {
              throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "AP2 Evidence Pack input is invalid.");
            }
            writeJson(stdout, { ok: false, result: packet });
            return CLI_EXIT.INVALID;
          }
          const exit = packet.packContribution === "supports_listed_facts" ? CLI_EXIT.SUCCESS : CLI_EXIT.CONFLICT;
          if (format === "markdown") {
            stdout.write(renderAp2DisputeResponsePacketMarkdown(
              packInput as Parameters<typeof renderAp2DisputeResponsePacketMarkdown>[0],
              packetOptions,
            ));
          } else {
            writeJson(stdout, { ok: exit === CLI_EXIT.SUCCESS, result: packet });
          }
          return exit;
        }
        if (invocation.action === "reconcile") {
          const reconciliation = reconcileAp2DisputeEvidencePack(packInput, verificationOptions);
          const exit = reconciliation.packDigest === null
            ? CLI_EXIT.INVALID
            : reconciliation.verificationStatus === "verified" && reconciliation.summary === "consistent"
              ? CLI_EXIT.SUCCESS
              : CLI_EXIT.CONFLICT;
          writeJson(stdout, { ok: exit === CLI_EXIT.SUCCESS, result: reconciliation });
          return exit;
        }
        const verification = verifyAp2DisputeEvidencePack(packInput, verificationOptions);
        if (invocation.action === "verify") {
          writeJson(stdout, { ok: verification.status === "verified", result: verification });
          if (verification.packDigest === null) return CLI_EXIT.INVALID;
          return verification.status === "verified" ? CLI_EXIT.SUCCESS : CLI_EXIT.CONFLICT;
        }
        if (format !== "json") {
          if (verification.packDigest === null) {
            throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "AP2 Evidence Pack input is invalid.");
          }
          const render = format === "html"
            ? renderAp2EvidenceTimelineHtml
            : format === "markdown" ? renderAp2EvidenceTimelineMarkdown : renderAp2EvidenceTimelineCsv;
          stdout.write(render(
            packInput as Parameters<typeof renderAp2EvidenceTimelineHtml>[0],
            verificationOptions,
          ));
        } else {
          if (verification.packDigest === null) {
            writeJson(stdout, { ok: false, result: verification });
            return CLI_EXIT.INVALID;
          }
          writeJson(stdout, {
            ok: verification.status === "verified",
            result: {
              verification,
              timeline: createAp2EvidenceTimeline(
                packInput as Parameters<typeof createAp2EvidenceTimeline>[0],
                verificationOptions,
              ),
            },
          });
        }
        return verification.status === "verified" ? CLI_EXIT.SUCCESS : CLI_EXIT.CONFLICT;
      }
      case "verifiable-intent": {
        const invocation = requireSubcommandInput(args, VERIFIABLE_INTENT_ACTIONS);
        assertAllowedOptions(args, ["input"]);
        assertOutputFormat(args, ["json"]);
        const input = asObject(await readInput(invocation.path, stdin));
        if (
          !hasExactKeys(input, ["l1", "l2", "issuerKeySnapshot", "expectedIssuerKeySourceDigest", "asOf"], VERIFIABLE_INTENT_INPUT_KEYS)
        ) {
          throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Verifiable Intent chain input is invalid.");
        }
        const report = verifyVerifiableIntentChain(input as unknown as VerifyVerifiableIntentChainInput);
        const exit = report.chainStatus === "invalid"
          ? CLI_EXIT.INVALID
          : report.chainStatus === "verified" &&
              (report.constraintsResult === "satisfied" || report.constraintsResult === "not_applicable")
            ? CLI_EXIT.SUCCESS
            : CLI_EXIT.CONFLICT;
        writeJson(stdout, { ok: exit === CLI_EXIT.SUCCESS, result: report });
        return exit;
      }
      case "conformance": {
        assertOutputFormat(args, ["json"]);
        assertAllowedOptions(args, []);
        if (args.positionals.length !== 0) {
          throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "Conformance does not accept input.");
        }
        writeJson(stdout, { ok: true, result: getConformanceStatement() });
        return CLI_EXIT.SUCCESS;
      }
      case "operator": {
        const invocation = requireSubcommandInput(args, OPERATOR_ACTIONS);
        assertAllowedOptions(args, invocation.action === "audit" || invocation.action.startsWith("custody-") ? ["input", "store"]
          : invocation.action === "dossier" ? ["input", "collection"]
          : invocation.action === "queue" ? ["input", "task-budget", "round-budgets", "finish-in"]
          : invocation.action === "bottlenecks" ? ["input", "max-searches"]
          : invocation.action === "receipt-verify" ? ["input", "expected-receipt-digest"] : ["input"]);
        const format = assertOutputFormat(args, ["queue", "bottlenecks"].includes(invocation.action) ? ["json", "csv"] : ["json"]);
        if (invocation.action === "review-choice-handoff") {
          const { maxBytes, maxNodes, maxDepth } = CLI_INPUT_LIMITS.choiceHandoffReview;
          const input = asObject(await readInput(invocation.path, stdin, maxBytes, { maxNodes, maxDepth }));
          if (!hasExactKeys(input, ["handoff", "presented", "latest"])) {
            throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Expected a frozen choice packet, a pinned presented register and current case evidence.");
          }
          const handoff = asObject(input.handoff);
          if (!hasExactKeys(handoff, ["copies", "original", "current", "record", "expectedDecisionDigest", "choiceRecord", "expectedChoiceDigest"])) {
            throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Expected the complete frozen choice verification packet.");
          }
          const result = reviewChoiceHandoff({
            original: decodeDispositionSource(handoff.original), current: decodeDispositionSource(handoff.current), copies: handoff.copies,
            record: handoff.record, expectedDecisionDigest: handoff.expectedDecisionDigest,
            choiceRecord: handoff.choiceRecord, expectedChoiceDigest: handoff.expectedChoiceDigest,
          }, input.presented, decodeDispositionSource(input.latest));
          writeJson(stdout, { ok: result.canRely, result });
          return result.canRely ? CLI_EXIT.SUCCESS : CLI_EXIT.CONFLICT;
        }
        if (["review-receipt-decision", "register-receipt-decision", "review-registered-decision",
          "choose-register-copy", "verify-register-choice"].includes(invocation.action)) {
          const { maxBytes, maxNodes, maxDepth } = CLI_INPUT_LIMITS.dispositionReview;
          const input = asObject(await readInput(invocation.path, stdin, maxBytes, { maxNodes, maxDepth }));
          if (invocation.action === "choose-register-copy" || invocation.action === "verify-register-choice") {
            const verify = invocation.action === "verify-register-choice";
            const required = ["copies", "original", "current", "record", "expectedDecisionDigest"];
            if (!hasExactKeys(input, [...required, ...(verify ? ["choiceRecord", "expectedChoiceDigest"] : ["choice"])])) {
              throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Expected two pinned copies, decision evidence and explicit choice inputs.");
            }
            const original = decodeDispositionSource(input.original);
            const current = decodeDispositionSource(input.current);
            const result = verify
              ? verifyRegisterChoice(input.copies, original, current, input.record, input.expectedDecisionDigest, input.choiceRecord, input.expectedChoiceDigest)
              : chooseRegisterCopy(input.copies, original, current, input.record, input.expectedDecisionDigest, input.choice);
            writeJson(stdout, { ok: true, result });
            return CLI_EXIT.SUCCESS;
          }
          if (invocation.action === "register-receipt-decision") {
            if (!hasExactKeys(input, ["source", "record", "expectedDecisionDigest", "register", "expectedRegisterHead", "supersedes"])) {
              throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Expected a decision source, record, pins, register and predecessor.");
            }
            const result = registerReceiptDecision(decodeDispositionSource(input.source), input.record, input.expectedDecisionDigest,
              input.register, input.expectedRegisterHead, input.supersedes);
            writeJson(stdout, { ok: true, result });
            return CLI_EXIT.SUCCESS;
          }
          if (invocation.action === "review-registered-decision") {
            if (!hasExactKeys(input, ["original", "current", "record", "expectedDecisionDigest", "register", "expectedRegisterHead"])) {
              throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Expected original and current sources, decision, register and pins.");
            }
            const result = reviewRegisteredDecision(decodeDispositionSource(input.original), decodeDispositionSource(input.current),
              input.record, input.expectedDecisionDigest, input.register, input.expectedRegisterHead);
            writeJson(stdout, { ok: result.canUse, result });
            return result.canUse ? CLI_EXIT.SUCCESS : CLI_EXIT.CONFLICT;
          }
          if (!hasExactKeys(input, ["original", "current", "record", "expectedDecisionDigest"])) {
            throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Expected original and current sources, a decision record and its pin.");
          }
          const review = reviewReceiptDisposition(decodeDispositionSource(input.original), decodeDispositionSource(input.current),
            input.record, input.expectedDecisionDigest);
          writeJson(stdout, { ok: review.canCarryForward, result: review });
          return review.canCarryForward ? CLI_EXIT.SUCCESS : CLI_EXIT.CONFLICT;
        }
        const input = asObject(await readCasePackInput(invocation.path, stdin));
        if (invocation.action === "compare-register-copies") {
          if (!hasExactKeys(input, ["copies"])) {
            throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Expected two pinned register copies.");
          }
          writeJson(stdout, { ok: true, result: compareRegisterCopies(input.copies) });
          return CLI_EXIT.SUCCESS;
        }
        if (invocation.action === "decide-receipt") {
          if (!hasExactKeys(input, ["source", "decision"])) {
            throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Expected a disposition source and owner decision.");
          }
          const record = decideReceiptDisposition(decodeDispositionSource(input.source), input.decision);
          writeJson(stdout, { ok: true, result: record });
          return CLI_EXIT.SUCCESS;
        }
        if (invocation.action === "reconcile-receipts") {
          if (!hasExactKeys(input, ["caseFile", "expectedHead", "invocation", "participants"])) {
            throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Expected a case file, independent head, invocation and participants.");
          }
          const report = reconcileCustodyReceipts(input.caseFile, input.expectedHead, decodeCasePackInvocation(input.invocation), input.participants);
          writeJson(stdout, { ok: !report.needsReview, result: report });
          return report.needsReview ? CLI_EXIT.CONFLICT : CLI_EXIT.SUCCESS;
        }
        if (invocation.action.startsWith("custody-")) {
          const directory = args.options["store"];
          if (typeof directory !== "string" || !directory) {
            throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "Local custody requires --store DIRECTORY.");
          }
          const action = invocation.action;
          if (action === "custody-backup" || action === "custody-restore" || action === "custody-advance" || action === "custody-recover-prefix") {
            const keys = ["expectedHead", "expectedImportHead", "invocation"];
            if (action === "custody-restore" || action === "custody-advance") keys.push("backup", "expectedBackupDigest");
            if (action === "custody-advance") keys.push("expectedLocalHead");
            if (!hasExactKeys(input, keys)) throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Invalid custody recovery input.");
            const evidence = decodeCasePackInvocation(input.invocation);
            let result;
            if (action === "custody-backup") result = await backupCustody(directory, input.expectedHead, input.expectedImportHead, evidence);
            else if (action === "custody-recover-prefix") {
              result = await recoverCustodyPrefix(directory, input.expectedHead, input.expectedImportHead, evidence);
            }
            else if (action === "custody-restore") {
              result = await restoreCustody(directory, input.backup, input.expectedBackupDigest, input.expectedHead, input.expectedImportHead, evidence);
            } else {
              result = await advanceCustody(directory, input.backup, input.expectedBackupDigest, input.expectedHead, input.expectedImportHead,
                input.expectedLocalHead, evidence);
            }
            writeJson(stdout, { ok: true, result });
            return CLI_EXIT.SUCCESS;
          }
          const keys = action === "custody-act" ? ["expectedHead", "event"]
            : action === "custody-refresh" ? ["expectedHead", "invocation", "actor", "at", "reason"]
            : action === "custody-init" ? ["expectedHead", "invocation", "caseFile"] : ["expectedHead", "invocation"];
          if (!hasExactKeys(input, keys)) throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Invalid local custody input.");
          const pin = input.expectedHead;
          let result;
          if (action === "custody-act") result = await transactCustody(directory, pin, { kind: "act", event: input.event });
          else {
            const evidence = decodeCasePackInvocation(input.invocation);
            if (action === "custody-init") result = await initializeCustody(directory, input.caseFile, pin, evidence);
            else if (action === "custody-refresh") result = await transactCustody(directory, pin,
              { kind: "refresh", evidence, actor: input.actor, at: input.at, reason: input.reason });
            else if (action === "custody-review") result = await reviewCustody(directory, pin, evidence);
            else result = await exportCustody(directory, pin, evidence);
          }
          writeJson(stdout, { ok: true, result });
          return CLI_EXIT.SUCCESS;
        }
        if (["case-review-changes", "case-acknowledge-changes", "case-verify-acknowledgment"].includes(invocation.action)) {
          const keys = ["caseFile", "expectedHead", "invocation"];
          if (invocation.action === "case-acknowledge-changes") keys.push("expectedReviewDigest", "actor", "at", "reason");
          if (invocation.action === "case-verify-acknowledgment") keys.push("acknowledgment", "expectedAcknowledgmentDigest");
          if (!hasExactKeys(input, keys)) throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Invalid evidence-change review input.");
          const evidence = decodeCasePackInvocation(input.invocation);
          let result;
          if (invocation.action === "case-review-changes") {
            result = reviewEvidenceChanges(input.caseFile, input.expectedHead, evidence);
          } else if (invocation.action === "case-acknowledge-changes") {
            result = acknowledgeEvidenceChanges(input.caseFile, input.expectedHead, evidence, input.expectedReviewDigest,
              input.actor, input.at, input.reason);
          } else {
            result = verifyEvidenceAcknowledgment(input.caseFile, input.expectedHead, evidence,
              input.acknowledgment, input.expectedAcknowledgmentDigest);
          }
          writeJson(stdout, { ok: true, result });
          return CLI_EXIT.SUCCESS;
        }
        if (invocation.action.startsWith("case-")) {
          const action = invocation.action;
          const keys = action === "case-open" ? ["invocation", "actor", "at"]
            : action === "case-refresh" ? ["caseFile", "expectedHead", "invocation", "actor", "at", "reason"]
            : action === "case-act" ? ["caseFile", "expectedHead", "event"] : ["caseFile", "expectedHead", "invocation"];
          if (!hasExactKeys(input, keys)) throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Invalid case workflow input.");
          let result;
          if (action === "case-act") result = actOnGovernanceCase(input.caseFile, input.expectedHead, input.event);
          else {
            const evidence = decodeCasePackInvocation(input.invocation);
            if (action === "case-open") result = openGovernanceCase(evidence, input.actor, input.at);
            else if (action === "case-refresh") {
              result = refreshGovernanceCase(input.caseFile, input.expectedHead, evidence, input.actor, input.at, input.reason);
            } else result = handoffGovernanceCase(input.caseFile, input.expectedHead, evidence);
          }
          writeJson(stdout, { ok: true, result });
          return CLI_EXIT.SUCCESS;
        }
        if (invocation.action === "receipt-verify") {
          const expected = args.options["expected-receipt-digest"];
          if (typeof expected !== "string" || !isSha256Digest(expected)) {
            throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "Receipt verification requires an independently retained --expected-receipt-digest.");
          }
          if (!hasExactKeys(input, ["invocation", "receipt"])) {
            throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Receipt verification requires invocation and receipt.");
          }
          const result = verifyAssessmentReceipt(decodeCasePackInvocation(input["invocation"]), input["receipt"], expected);
          writeJson(stdout, { ok: result.matches && result.valid, result });
          return !result.anchored || !result.valid ? CLI_EXIT.INVALID : result.matches ? CLI_EXIT.SUCCESS : CLI_EXIT.CONFLICT;
        }
        if (invocation.action === "audit") {
          if (!hasExactKeys(input, [], ["checkpoint"]) || typeof args.options["store"] !== "string") {
            throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Audit requires --store and an optional checkpoint object.");
          }
          const result = await auditJsonlStore(args.options["store"], input["checkpoint"] as StoreCheckpoint | undefined);
          writeJson(stdout, { ok: result.valid, result });
          return result.valid ? CLI_EXIT.SUCCESS : CLI_EXIT.INVALID;
        }
        if (invocation.action === "batch-diff") {
          if (!hasExactKeys(input, ["before", "after"])) {
            throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Batch comparison requires before and after case arrays.");
          }
          const result = compareCaseBatches(
            decodeNamedCases(input["before"], "before"),
            decodeNamedCases(input["after"], "after"),
          );
          writeJson(stdout, { ok: !result.needsReview, result });
          return !result.comparable ? CLI_EXIT.INVALID : result.hasRegression || result.hasContextDrift ? CLI_EXIT.CONFLICT
            : !result.valid ? CLI_EXIT.INVALID : CLI_EXIT.SUCCESS;
        }
        if (["batch", "queue", "bottlenecks", "findings", "dossier"].includes(invocation.action)) {
          if (!hasExactKeys(input, ["cases"])) {
            throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Batch requires cases.");
          }
          const cases = decodeNamedCases(input["cases"], "cases");
          if (invocation.action === "queue") {
            const rounds = reviewRounds(args, format);
            const budget = args.options["task-budget"];
            if (budget !== undefined && (format !== "json" || typeof budget !== "string" || !/^(0|[1-9][0-9]*)$/.test(budget)
              || !Number.isSafeInteger(Number(budget)))) {
              throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "Use --task-budget with a nonnegative integer and JSON output.");
            }
            const queue = createCaseReviewQueue(cases);
            if (format === "csv") stdout.write(renderCaseReviewQueueCsv(queue));
            else if (rounds !== undefined) {
              writeJson(stdout, { ok: queue.valid, result: { ...queue, roundPlan: planReviewRounds(queue, rounds) } });
            } else writeJson(stdout, { ok: queue.valid, result: budget === undefined ? queue
              : { ...queue, taskBudget: budgetCaseReviews(queue, Number(budget)) } });
            return queue.valid ? CLI_EXIT.SUCCESS : CLI_EXIT.INVALID;
          }
          if (invocation.action === "dossier") {
            const result = createCrossCaseDossier(cases, args.options["collection"] === true);
            writeJson(stdout, { ok: result.valid && !result.needsReview, result });
            return !result.valid ? CLI_EXIT.INVALID : result.needsReview ? CLI_EXIT.CONFLICT : CLI_EXIT.SUCCESS;
          }
          if (invocation.action === "bottlenecks") {
            const max = args.options["max-searches"];
            if (max !== undefined && (format !== "json" || typeof max !== "string" || !/^(0|[1-9][0-9]*)$/.test(max)
              || !Number.isSafeInteger(Number(max)))) {
              throw new CliError("ALB_CLI_USAGE", CLI_EXIT.USAGE, "Use --max-searches with a nonnegative integer and JSON output.");
            }
            const report = findBatchCollectionBottlenecks(cases);
            if (format === "csv") stdout.write(renderCollectionBottlenecksCsv(report));
            else writeJson(stdout, { ok: report.valid, result: max === undefined ? report
              : { ...report, searchBudget: budgetCollectionSearches(report, Number(max)) } });
            return report.valid ? CLI_EXIT.SUCCESS : CLI_EXIT.INVALID;
          }
          const result = invocation.action === "findings" ? summarizeBatchFindings(cases) : assessCases(cases);
          writeJson(stdout, { ok: result.valid, result });
          return result.valid ? CLI_EXIT.SUCCESS : CLI_EXIT.INVALID;
        }
        if (["compare", "coverage-diff", "envelope-diff", "finding-diff", "anchor-diff"].includes(invocation.action)) {
          if (!hasExactKeys(input, ["before", "after"])) {
            throw new CliError("ALB_CLI_INPUT", CLI_EXIT.INVALID, "Comparison requires before and after invocations.");
          }
          if (invocation.action === "anchor-diff") {
            const result = compareCaseAnchorContext(decodeCasePackInvocation(input["before"]), decodeCasePackInvocation(input["after"]));
            writeJson(stdout, { ok: result.sameCase && result.valid && !result.changed, result });
            return !result.sameCase || !result.valid ? CLI_EXIT.INVALID : result.changed ? CLI_EXIT.CONFLICT : CLI_EXIT.SUCCESS;
          }
          const compare = invocation.action === "coverage-diff" ? compareCaseCoverage
            : invocation.action === "envelope-diff" ? compareCaseEnvelopes
            : invocation.action === "finding-diff" ? compareCaseFindings : compareCaseAssessments;
          const result = compare(decodeCasePackInvocation(input["before"]), decodeCasePackInvocation(input["after"]));
          // The detail comparisons report `afterValid`; the assessment
          // comparison nests the same fact as `after.valid`. Reading only the
          // first spelling let `compare` pass an invalid current case.
          const currentInvalid = "afterValid" in result ? !result.afterValid : !result.after.valid;
          writeJson(stdout, { ok: result.comparable && !result.hasRegression && !currentInvalid, result });
          return !result.comparable ? CLI_EXIT.INVALID : result.hasRegression ? CLI_EXIT.CONFLICT
            : currentInvalid ? CLI_EXIT.INVALID : CLI_EXIT.SUCCESS;
        }
        const decoded = decodeCasePackInvocation(input);
        const result = invocation.action === "collect" ? planCaseCollection(decoded)
          : invocation.action === "sources" ? summarizeCaseSources(decoded)
          : invocation.action === "timeline" ? createCaseCaptureTimeline(decoded)
          : invocation.action === "lineage" ? traceCaseMappings(decoded)
          : invocation.action === "checkpoints" ? inspectCaseCheckpoints(decoded)
          : invocation.action === "windows" ? inspectCaseValidityWindows(decoded)
          : invocation.action === "reuse" ? findCaseContentReuse(decoded)
          : invocation.action === "receipt" ? createAssessmentReceipt(decoded)
          : invocation.action === "inventory" ? inventoryCaseEvidence(decoded)
          : invocation.action === "triage" ? triageCase(decoded) : createEvidenceChecklist(decoded);
        writeJson(stdout, { ok: result.valid, result });
        return result.valid ? CLI_EXIT.SUCCESS : CLI_EXIT.INVALID;
      }
      default:
        throw new CliError(
          "ALB_CLI_USAGE",
          CLI_EXIT.USAGE,
          args.command === undefined
            ? `Command is required. Expected one of: ${CLI_COMMAND_NAMES.join(", ")}. Run mandatebound --help.`
            : `Command is not supported. Expected one of: ${CLI_COMMAND_NAMES.join(", ")}. Run mandatebound --help.`,
        );
    }
  } catch (error) {
    const mapped = mappedCliError(error);
    const diagnostic = { code: mapped.code, message: mapped.message, ...diagnosticFields(mapped) };
    writeJson(stdout, { ok: false, error: diagnostic });
    writeJson(stderr, { level: "error", ...diagnostic });
    return mapped.exitCode;
  } finally {
    await ownedStore?.close().catch(() => undefined);
  }
}

function isCliEntrypoint(entry: string | undefined): boolean {
  if (entry === undefined) return false;
  try {
    // npm bin links and --preserve-symlinks-main can expose either spelling.
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    // Importing the SDK must remain inert even if the caller's argv path is absent.
    return false;
  }
}

/** Conventional exit codes for a process stopped by SIGINT (128 + 2) or SIGTERM (128 + 15). */
export const SIGNAL_EXIT = Object.freeze({ SIGINT: 130, SIGTERM: 143 } as const);

/**
 * Stop a foreground `serve` cleanly on SIGINT or SIGTERM. Closing the server
 * closes an owned JsonlStore, which removes its writer lock; without this,
 * Ctrl+C left a stale lock that blocked every later writer. Handlers are added
 * only once a server exists, so every other command keeps Node's default
 * signal behavior, and each is registered once, so a second signal falls back
 * to the default termination.
 */
export function closeServerOnSignals(
  server: Pick<ApiServer, "close">,
  signals: Pick<NodeJS.Process, "once"> = process,
  setExitCode: (code: number) => void = (code) => { process.exitCode = code; },
): void {
  for (const signal of ["SIGINT", "SIGTERM"] as const) {
    signals.once(signal, () => {
      setExitCode(SIGNAL_EXIT[signal]);
      server.close().catch(() => setExitCode(CLI_EXIT.INTERNAL));
    });
  }
}

if (isCliEntrypoint(process.argv[1])) {
  // A reader such as `head` may close the pipe early. That ends the output,
  // and is not a failure to report with a stack trace.
  for (const stream of [process.stdout, process.stderr]) {
    stream.on("error", (error: NodeJS.ErrnoException) => {
      if (error.code !== "EPIPE") throw error;
    });
  }
  // A signal that lands while serve is still starting must not be overwritten
  // by the command's own success code when runCli settles afterwards.
  let stoppedWith: number | undefined;
  const recordExit = (code: number): void => {
    stoppedWith = code;
    process.exitCode = code;
  };
  runCli(process.argv.slice(2), {
    onServer: (server) => closeServerOnSignals(server, process, recordExit),
  }).then((code) => {
    process.exitCode = stoppedWith ?? code;
  }).catch(() => {
    process.exitCode = CLI_EXIT.INTERNAL;
  });
}
