import { Buffer } from "node:buffer";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import { isIP, type AddressInfo } from "node:net";
import type { Duplex } from "node:stream";
import { TextDecoder } from "node:util";
import type {
  AppealEvent,
  BundleVerificationReport,
  EvidenceBundle,
  EvaluationInput,
  LiabilityDecision,
} from "./domain.js";
import { CASEPACK_INPUT_LIMITS, CasePackInputError, parseCasePackInvocation, type CasePackInvocation } from "./casepack-input.js";
import { createCaseDeskView } from "./desk.js";
import { isDeskPath, loadDeskAsset, loadDeskSamples } from "./desk-assets.js";
import { assertEvaluationInput, EvaluationInputError } from "./evaluation-input.js";
import { DEFAULT_STRICT_JSON_LIMITS, parseStrictJson, StrictJsonError } from "./strict-json.js";
import { createCaseReport, renderCaseReportHtml } from "./report.js";
import type { DecisionAppealStore } from "./store.js";
import { MemoryStore, StoreError } from "./store.js";
import { validateArtifact } from "./validation.js";

type MaybePromise<T> = T | Promise<T>;

export interface PlatformEngine {
  readonly verifyEvidenceBundle: (bundle: EvidenceBundle) => MaybePromise<BundleVerificationReport>;
  readonly evaluateCase: (input: EvaluationInput) => MaybePromise<LiabilityDecision>;
  readonly explainDecision: (decision: LiabilityDecision) => MaybePromise<string>;
}

async function resolveExport<T extends (...args: never[]) => unknown>(
  modules: readonly Record<string, unknown>[],
  names: readonly string[],
): Promise<T> {
  for (const module of modules) {
    for (const name of names) {
      const value = Reflect.get(module, name) as unknown;
      if (typeof value === "function") return value as T;
    }
  }
  throw new PlatformError("ALB_ENGINE_UNAVAILABLE", 503, "Evaluation engine is unavailable.");
}

export function createDefaultPlatformEngine(): PlatformEngine {
  return {
    async verifyEvidenceBundle(bundle) {
      const modules = [await import("./bundle.js"), await import("./engine.js")];
      const fn = await resolveExport<(value: EvidenceBundle) => MaybePromise<BundleVerificationReport>>(
        modules,
        ["verifyEvidenceBundle", "verifyBundle"],
      );
      return fn(bundle);
    },
    async evaluateCase(input) {
      const modules = [await import("./engine.js")];
      const fn = await resolveExport<(value: EvaluationInput) => MaybePromise<LiabilityDecision>>(
        modules,
        ["evaluateCase", "evaluateLiability", "evaluate"],
      );
      return fn(input);
    },
    async explainDecision(decision) {
      const modules = [await import("./engine.js")];
      const fn = await resolveExport<(value: LiabilityDecision) => MaybePromise<string>>(
        modules,
        ["explainDecision", "explain"],
      );
      return fn(decision);
    },
  };
}

export interface ApiLimits {
  readonly maxBodyBytes: number;
  /** Cap for the CasePack routes, whose documents carry the raw evidence. */
  readonly maxCasePackBodyBytes: number;
  readonly maxCasePackJsonDepth: number;
  readonly maxCasePackJsonNodes: number;
  readonly maxCasePackJsonStringBytes: number;
  readonly maxConcurrentRequests: number;
  readonly maxJsonDepth: number;
  readonly maxJsonNodes: number;
  readonly maxJsonObjectKeys: number;
  readonly maxJsonArrayLength: number;
  readonly maxJsonStringBytes: number;
  readonly bodyTimeoutMs: number;
  readonly requestTimeoutMs: number;
  readonly headersTimeoutMs: number;
  readonly keepAliveTimeoutMs: number;
}

export const DEFAULT_API_LIMITS: ApiLimits = Object.freeze({
  maxBodyBytes: DEFAULT_STRICT_JSON_LIMITS.maxBytes,
  maxCasePackBodyBytes: CASEPACK_INPUT_LIMITS.maxBytes,
  maxCasePackJsonDepth: CASEPACK_INPUT_LIMITS.maxDepth,
  maxCasePackJsonNodes: CASEPACK_INPUT_LIMITS.maxNodes,
  maxCasePackJsonStringBytes: CASEPACK_INPUT_LIMITS.maxBytes,
  maxConcurrentRequests: 16,
  maxJsonDepth: DEFAULT_STRICT_JSON_LIMITS.maxDepth,
  maxJsonNodes: DEFAULT_STRICT_JSON_LIMITS.maxNodes,
  maxJsonObjectKeys: DEFAULT_STRICT_JSON_LIMITS.maxObjectKeys,
  maxJsonArrayLength: DEFAULT_STRICT_JSON_LIMITS.maxArrayLength,
  maxJsonStringBytes: DEFAULT_STRICT_JSON_LIMITS.maxBytes,
  bodyTimeoutMs: 5_000,
  requestTimeoutMs: 10_000,
  headersTimeoutMs: 5_000,
  keepAliveTimeoutMs: 5_000,
});

export interface ApiLoggerEvent {
  readonly level: "info" | "warn" | "error";
  readonly code: string;
  readonly requestId: string;
  readonly status: number;
  readonly detail?: string;
  readonly offset?: number;
}

export interface CreateApiServerOptions {
  readonly store?: DecisionAppealStore;
  readonly engine?: PlatformEngine;
  readonly host?: string;
  readonly port?: number;
  /** Also serve the evidence desk page and its synthetic samples. Off by default. */
  readonly desk?: boolean;
  readonly limits?: Partial<ApiLimits>;
  readonly logger?: (event: ApiLoggerEvent) => void;
}

export interface ApiAddress {
  readonly host: string;
  readonly port: number;
  readonly url: string;
}

export interface ApiServer {
  readonly server: Server;
  readonly store: DecisionAppealStore;
  listen(): Promise<ApiAddress>;
  address(): ApiAddress | undefined;
  close(): Promise<void>;
}

export interface ProblemDetails {
  readonly type: string;
  readonly title: string;
  readonly status: number;
  readonly detail: string;
  readonly code: string;
  readonly requestId: string;
  readonly offset?: number;
}

class PlatformError extends Error {
  public readonly code: string;
  public readonly status: number;
  public readonly offset?: number;

  public constructor(
    code: string,
    status: number,
    message: string,
    options: { cause?: unknown; offset?: number } = {},
  ) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = "PlatformError";
    this.code = code;
    this.status = status;
    if (options.offset !== undefined) this.offset = options.offset;
  }
}

function locationFrom(error: unknown): { readonly offset?: number } {
  if (typeof error !== "object" || error === null) return {};
  const offset = (error as { readonly offset?: unknown }).offset;
  return typeof offset === "number" && Number.isSafeInteger(offset) && offset >= 0 ? { offset } : {};
}

function loggerEvent(
  level: ApiLoggerEvent["level"],
  code: string,
  requestId: string,
  status: number,
  extras: { detail?: string; offset?: number } = {},
): ApiLoggerEvent {
  return {
    level,
    code,
    requestId,
    status,
    ...(extras.detail === undefined ? {} : { detail: extras.detail }),
    ...(extras.offset === undefined ? {} : { offset: extras.offset }),
  };
}

function resolveLimits(overrides: Partial<ApiLimits> | undefined): ApiLimits {
  if (overrides !== undefined) {
    for (const name of Object.keys(overrides)) {
      if (!Object.hasOwn(DEFAULT_API_LIMITS, name)) {
        throw new TypeError(`Unknown API limit: ${name}`);
      }
    }
  }
  // A host that set a general cap keeps it on the CasePack routes unless it
  // names a CasePack cap as well.
  const merged = {
    ...DEFAULT_API_LIMITS,
    ...(overrides?.maxBodyBytes === undefined ? {} : { maxCasePackBodyBytes: overrides.maxBodyBytes }),
    ...(overrides?.maxJsonDepth === undefined ? {} : { maxCasePackJsonDepth: overrides.maxJsonDepth }),
    ...(overrides?.maxJsonNodes === undefined ? {} : { maxCasePackJsonNodes: overrides.maxJsonNodes }),
    ...overrides,
  };
  const limits: ApiLimits = {
    ...merged,
    maxJsonStringBytes: Math.min(
      overrides?.maxJsonStringBytes ?? merged.maxBodyBytes,
      merged.maxBodyBytes,
    ),
    maxCasePackJsonStringBytes: Math.min(
      overrides?.maxCasePackJsonStringBytes ?? overrides?.maxJsonStringBytes ?? merged.maxCasePackBodyBytes,
      merged.maxCasePackBodyBytes,
    ),
  };
  for (const [name, value] of Object.entries(limits)) {
    if (!Number.isSafeInteger(value) || value < 1) {
      throw new TypeError(`Invalid API limit: ${name}`);
    }
  }
  if (limits.headersTimeoutMs > limits.requestTimeoutMs) {
    throw new TypeError("Header timeout cannot exceed request timeout.");
  }
  if (limits.bodyTimeoutMs > limits.requestTimeoutMs) {
    throw new TypeError("Body timeout cannot exceed request timeout.");
  }
  return limits;
}

function isIpv4Loopback(host: string): boolean {
  const octets = host.split(".");
  return octets.length === 4 && octets.every((octet) => /^\d{1,3}$/.test(octet) && Number(octet) <= 255)
    && Number(octets[0]) === 127;
}

function isZeroHextet(value: string): boolean {
  return /^0{1,4}$/i.test(value);
}

function mappedIpv4(host: string): string | undefined {
  // RFC 4291 IPv4-mapped form is ::ffff:0:0/96. A later ffff hextet in a
  // public prefix is a different address and must not inherit loopback.
  const dotted = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(host);
  if (dotted !== null) {
    const octets = dotted[1]?.split(".") ?? [];
    if (octets.length === 4 && octets.every((octet) => /^\d{1,3}$/.test(octet) && Number(octet) <= 255)) {
      return octets.map((octet) => String(Number(octet))).join(".");
    }
    return undefined;
  }
  const groups = host.includes("::")
    ? (() => {
      const [left, right] = host.split("::");
      const leftGroups = left === "" ? [] : (left ?? "").split(":");
      const rightGroups = right === "" ? [] : (right ?? "").split(":");
      if (leftGroups.length + rightGroups.length > 7) return [];
      return [...leftGroups, ...Array.from({ length: 8 - leftGroups.length - rightGroups.length }, () => "0"), ...rightGroups];
    })()
    : host.split(":");
  if (groups.length !== 8 || groups[5]?.toLowerCase() !== "ffff") return undefined;
  if (groups.slice(0, 5).some((group) => !isZeroHextet(group ?? ""))) return undefined;
  const high = Number.parseInt(groups[6] ?? "", 16);
  const low = Number.parseInt(groups[7] ?? "", 16);
  if (
    !Number.isInteger(high) ||
    !Number.isInteger(low) ||
    high < 0 ||
    low < 0 ||
    high > 0xffff ||
    low > 0xffff
  ) {
    return undefined;
  }
  return `${high >> 8}.${high & 0xff}.${low >> 8}.${low & 0xff}`;
}

export function isLoopbackAddress(host: string): boolean {
  const normalized = host.trim().toLowerCase();
  if (isIP(normalized) === 4) return isIpv4Loopback(normalized);
  if (isIP(normalized) !== 6) return false;
  let canonical: string;
  try {
    canonical = new URL(`http://[${normalized}]`).hostname.slice(1, -1);
  } catch {
    return false;
  }
  if (canonical === "::1") return true;
  const mapped = mappedIpv4(canonical);
  return mapped !== undefined && isIpv4Loopback(mapped);
}

export function hostHeaderFor(host: string, port: number): string {
  const displayHost = isIP(host) === 6 ? `[${host}]` : host;
  // Clients send the URL form: no default port, and one spelling of each IPv6 address.
  return new URL(`http://${displayHost}:${port}`).host;
}

export interface LocalRequestBoundaryFailure {
  readonly code: "ALB_PEER_FORBIDDEN" | "ALB_HOST_FORBIDDEN" | "ALB_ORIGIN_FORBIDDEN";
  readonly status: 403;
  readonly detail: string;
}

export function validateLocalRequest(
  request: Pick<IncomingMessage, "headers" | "rawHeaders" | "socket">,
  expectedHostHeader: string,
  expectedOrigin: string,
): LocalRequestBoundaryFailure | undefined {
  const peer = request.socket.remoteAddress;
  if (typeof peer !== "string" || !isLoopbackAddress(peer)) {
    return { code: "ALB_PEER_FORBIDDEN", status: 403, detail: "Requests must originate from a loopback peer." };
  }
  const hostHeaderCount = request.rawHeaders === undefined
    ? undefined
    : request.rawHeaders.filter((value, index) => index % 2 === 0 && value.toLowerCase() === "host").length;
  const host = request.headers.host;
  if (hostHeaderCount !== undefined && hostHeaderCount !== 1) {
    return { code: "ALB_HOST_FORBIDDEN", status: 403, detail: "The Host header must identify this loopback service exactly." };
  }
  if (typeof host !== "string" || host.toLowerCase() !== expectedHostHeader.toLowerCase()) {
    return { code: "ALB_HOST_FORBIDDEN", status: 403, detail: "The Host header must identify this loopback service exactly." };
  }
  const origin = request.headers.origin;
  if (origin !== undefined && (typeof origin !== "string" || origin !== expectedOrigin)) {
    return { code: "ALB_ORIGIN_FORBIDDEN", status: 403, detail: "The Origin header is not allowed for this loopback service." };
  }
  return undefined;
}

function setCommonHeaders(response: ServerResponse): void {
  response.setHeader("cache-control", "no-store");
  response.setHeader("x-content-type-options", "nosniff");
  response.setHeader("content-security-policy", "default-src 'none'; frame-ancestors 'none'");
}

/** The desk page loads its own script and style and talks only to this origin. */
const DESK_POLICY = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
  + "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

function sendText(response: ServerResponse, contentType: string, body: string, policy?: string): void {
  setCommonHeaders(response);
  if (policy !== undefined) response.setHeader("content-security-policy", policy);
  response.setHeader("referrer-policy", "no-referrer");
  response.statusCode = 200;
  response.setHeader("content-type", contentType);
  response.setHeader("content-length", Buffer.byteLength(body));
  response.end(body);
}

function sendJson(response: ServerResponse, status: number, value: unknown): void {
  setCommonHeaders(response);
  const body = JSON.stringify(value);
  response.statusCode = status;
  response.setHeader("content-type", "application/json; charset=utf-8");
  response.setHeader("content-length", Buffer.byteLength(body));
  response.end(body);
}

function titleFor(status: number): string {
  switch (status) {
    case 400: return "Invalid request";
    case 404: return "Resource not found";
    case 405: return "Method not allowed";
    case 408: return "Request timeout";
    case 409: return "State conflict";
    case 413: return "Request body too large";
    case 415: return "Unsupported media type";
    case 422: return "Unprocessable content";
    case 429: return "Too many requests";
    case 403: return "Forbidden";
    case 503: return "Service unavailable";
    default: return "Internal server error";
  }
}

function safeCode(value: string): string {
  return /^[A-Z0-9_]{3,80}$/.test(value) ? value : "ALB_INTERNAL";
}

function sendProblem(
  response: ServerResponse,
  status: number,
  codeValue: string,
  detail: string,
  requestId: string,
  extras: { offset?: number } = {},
): void {
  setCommonHeaders(response);
  const code = safeCode(codeValue);
  const problem: ProblemDetails = {
    type: `urn:mandatebound:problem:${code.toLowerCase()}`,
    title: titleFor(status),
    status,
    detail,
    code,
    requestId,
    ...(extras.offset === undefined ? {} : { offset: extras.offset }),
  };
  const body = JSON.stringify(problem);
  response.statusCode = status;
  response.setHeader("content-type", "application/problem+json; charset=utf-8");
  response.setHeader("content-length", Buffer.byteLength(body));
  response.end(body);
}

function contentTypeIsJson(value: string | undefined): boolean {
  if (value === undefined) return false;
  const mediaType = value.split(";", 1)[0]?.trim().toLowerCase();
  return mediaType === "application/json" || mediaType?.endsWith("+json") === true;
}

async function readJsonBody(
  request: IncomingMessage,
  limits: ApiLimits,
): Promise<unknown> {
  if (!contentTypeIsJson(request.headers["content-type"])) {
    request.resume();
    throw new PlatformError("ALB_MEDIA_TYPE", 415, "A JSON request body is required.");
  }
  const encoding = request.headers["content-encoding"];
  if (encoding !== undefined && encoding.toLowerCase() !== "identity") {
    request.resume();
    throw new PlatformError("ALB_CONTENT_ENCODING", 415, "Compressed request bodies are not accepted.");
  }
  const lengthHeader = request.headers["content-length"];
  if (lengthHeader !== undefined) {
    if (!/^[0-9]+$/.test(lengthHeader)) {
      request.resume();
      throw new PlatformError("ALB_CONTENT_LENGTH", 400, "Content length is invalid.");
    }
    if (Number(lengthHeader) > limits.maxBodyBytes) {
      request.resume();
      throw new PlatformError("ALB_BODY_LIMIT", 413, "Request body exceeds the configured limit.");
    }
  }

  const body = await new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    const cleanup = (): void => {
      clearTimeout(timeout);
      request.off("data", onData);
      request.off("end", onEnd);
      request.off("error", onError);
      request.off("aborted", onAborted);
    };
    const fail = (error: PlatformError): void => {
      if (settled) return;
      settled = true;
      cleanup();
      request.resume();
      reject(error);
    };
    const onData = (chunkValue: Buffer | Uint8Array | string): void => {
      const chunk = Buffer.isBuffer(chunkValue) ? chunkValue : Buffer.from(chunkValue);
      total += chunk.length;
      if (total > limits.maxBodyBytes) {
        fail(new PlatformError("ALB_BODY_LIMIT", 413, "Request body exceeds the configured limit."));
        return;
      }
      chunks.push(chunk);
    };
    const onEnd = (): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(Buffer.concat(chunks, total));
    };
    const onError = (): void => fail(new PlatformError("ALB_BODY_READ", 400, "Request body could not be read."));
    const onAborted = (): void => fail(new PlatformError("ALB_BODY_ABORTED", 400, "Request body was aborted."));
    const timeout = setTimeout(
      () => fail(new PlatformError("ALB_BODY_TIMEOUT", 408, "Request body timed out.")),
      limits.bodyTimeoutMs,
    );
    timeout.unref();
    request.on("data", onData);
    request.once("end", onEnd);
    request.once("error", onError);
    request.once("aborted", onAborted);
  });
  const total = body.length;
  if (total === 0) throw new PlatformError("ALB_JSON_INVALID", 400, "Request body is empty.");
  let raw: string;
  try {
    raw = new TextDecoder("utf-8", { fatal: true }).decode(body);
  } catch {
    throw new PlatformError("ALB_JSON_INVALID", 400, "JSON body is invalid.");
  }
  try {
    return parseStrictJson(raw, {
      maxBytes: limits.maxBodyBytes,
      maxDepth: limits.maxJsonDepth,
      maxNodes: limits.maxJsonNodes,
      maxObjectKeys: limits.maxJsonObjectKeys,
      maxArrayLength: limits.maxJsonArrayLength,
      maxStringBytes: limits.maxJsonStringBytes,
    });
  } catch (error) {
    if (error instanceof StrictJsonError) {
      throw new PlatformError(
        error.code,
        error.code === "ALB_JSON_LIMIT" ? 413 : 400,
        error.message,
        { cause: error, offset: error.offset },
      );
    }
    throw error;
  }
}

function objectValue(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new PlatformError("ALB_BODY_SHAPE", 422, "Request body has an invalid shape.");
  }
  return value as Record<string, unknown>;
}

function evaluationInput(value: Record<string, unknown>): EvaluationInput {
  try {
    return assertEvaluationInput(value);
  } catch (error) {
    // Rethrow with the gate's own message: the generic coded mapping would
    // otherwise answer "Artifact validation failed." for these 422s.
    if (error instanceof EvaluationInputError) throw new PlatformError(error.code, 422, error.message);
    throw error;
  }
}

async function readCasePack(request: IncomingMessage, limits: ApiLimits): Promise<CasePackInvocation> {
  const value = await readJsonBody(request, {
    ...limits,
    maxBodyBytes: limits.maxCasePackBodyBytes,
    maxJsonStringBytes: limits.maxCasePackJsonStringBytes,
    maxJsonDepth: limits.maxCasePackJsonDepth,
    maxJsonNodes: limits.maxCasePackJsonNodes,
  });
  try {
    return parseCasePackInvocation(value);
  } catch (error) {
    if (error instanceof CasePackInputError) throw new PlatformError(error.code, 422, error.message, { cause: error });
    throw error;
  }
}

function appealEvent(value: unknown): AppealEvent {
  const result = validateArtifact<AppealEvent>("appeal_event", value);
  if (!result.ok) {
    throw new PlatformError("ALB_SCHEMA_INVALID", 422, "Appeal event is invalid.");
  }
  return result.value;
}

function safePathIdentifier(encoded: string): string {
  let value: string;
  try {
    value = decodeURIComponent(encoded);
  } catch {
    throw new PlatformError("ALB_PATH_INVALID", 400, "Request path is invalid.");
  }
  if (!/^[A-Za-z0-9._:@+-]{1,160}$/.test(value)) {
    throw new PlatformError("ALB_PATH_INVALID", 400, "Request path is invalid.");
  }
  return value;
}

function errorMapping(error: unknown): PlatformError {
  const location = locationFrom(error);
  if (error instanceof PlatformError) return error;
  if (error instanceof StoreError) {
    const options = { cause: error, ...location };
    if (error.code.endsWith("NOT_FOUND")) return new PlatformError(error.code, 404, "Requested resource was not found.", options);
    if (/CONFLICT|FORK|DUPLICATE|SEQUENCE|TERMINAL|SUPERSESSION|EVENT_CAP/.test(error.code)) {
      return new PlatformError(error.code, 409, "Requested state transition conflicts with current state.", options);
    }
    if (/LIMIT/.test(error.code)) return new PlatformError(error.code, 413, "Configured storage limit was exceeded.", options);
    if (/LOCKED|CLOSED|WRITE|OPEN/.test(error.code)) {
      return new PlatformError(error.code, 503, "Storage service is unavailable.", options);
    }
    return new PlatformError(error.code, 422, "Stored artifact is invalid.", options);
  }
  const hasCode = typeof error === "object" && error !== null && "code" in error;
  const code = hasCode ? String(Reflect.get(error, "code")) : "ALB_INTERNAL";
  if (hasCode && /^ALB_[A-Z0-9_]{1,76}$/.test(code)) {
    return new PlatformError(code, 422, "Artifact validation failed.", { cause: error, ...location });
  }
  if (error instanceof TypeError || error instanceof RangeError) {
    return new PlatformError("ALB_ARTIFACT_INVALID", 422, "Protocol artifact is invalid.", { cause: error, ...location });
  }
  return new PlatformError("ALB_INTERNAL", 500, "The request could not be completed.", { cause: error });
}

let cachedOpenApi: unknown;

async function loadOpenApi(): Promise<unknown> {
  if (cachedOpenApi !== undefined) return cachedOpenApi;
  const url = new URL("../openapi/openapi.json", import.meta.url);
  try {
    cachedOpenApi = JSON.parse(await readFile(url, "utf8")) as unknown;
    return cachedOpenApi;
  } catch {
    throw new PlatformError("ALB_OPENAPI_UNAVAILABLE", 503, "OpenAPI document is unavailable.");
  }
}

export function createApiServer(options: CreateApiServerOptions = {}): ApiServer {
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 0;
  if (!isLoopbackAddress(host)) {
    throw new TypeError("API server must bind to a loopback address.");
  }
  if (!Number.isSafeInteger(port) || port < 0 || port > 65_535) {
    throw new TypeError("Invalid API port.");
  }
  const limits = resolveLimits(options.limits);
  const store = options.store ?? new MemoryStore();
  const engine = options.engine ?? createDefaultPlatformEngine();
  let activeRequests = 0;
  let expectedHostHeader: string | undefined;
  let expectedOrigin: string | undefined;

  // Browsers open spare connections. Node ends idle ones that served a request,
  // but one that never sent anything would hold close() until the client left.
  const unused = new Set<Duplex>();
  const server = createServer(async (request, response) => {
    unused.delete(request.socket);
    const requestId = randomUUID();
    if (expectedHostHeader === undefined || expectedOrigin === undefined) {
      sendProblem(response, 503, "ALB_BOUNDARY_UNAVAILABLE", "The loopback request boundary is unavailable.", requestId);
      options.logger?.(loggerEvent("error", "ALB_BOUNDARY_UNAVAILABLE", requestId, 503, {
        detail: "The loopback request boundary is unavailable.",
      }));
      return;
    }
    const boundaryFailure = validateLocalRequest(request, expectedHostHeader, expectedOrigin);
    if (boundaryFailure !== undefined) {
      sendProblem(response, boundaryFailure.status, boundaryFailure.code, boundaryFailure.detail, requestId);
      options.logger?.(loggerEvent("warn", boundaryFailure.code, requestId, boundaryFailure.status, {
        detail: boundaryFailure.detail,
      }));
      return;
    }
    if (activeRequests >= limits.maxConcurrentRequests) {
      sendProblem(response, 503, "ALB_CONCURRENCY_LIMIT", "Service concurrency limit was reached.", requestId);
      options.logger?.(loggerEvent("warn", "ALB_CONCURRENCY_LIMIT", requestId, 503, {
        detail: "Service concurrency limit was reached.",
      }));
      return;
    }
    activeRequests += 1;
    try {
      const method = request.method ?? "";
      const parsedUrl = new URL(request.url ?? "/", "http://localhost");
      if (parsedUrl.search !== "") throw new PlatformError("ALB_QUERY_UNSUPPORTED", 400, "Query parameters are not supported.");
      const path = parsedUrl.pathname;

      if (method === "GET" && path === "/healthz") {
        sendJson(response, 200, { status: "ok" });
        return;
      }
      if (method === "GET" && path === "/readyz") {
        const verification = await store.verifyChain();
        if (!verification.valid) {
          sendJson(response, 503, { status: "not_ready" });
          return;
        }
        sendJson(response, 200, { status: "ready" });
        return;
      }
      if (method === "GET" && path === "/openapi.json") {
        sendJson(response, 200, await loadOpenApi());
        return;
      }
      if (method === "POST" && path === "/v1/verify") {
        const bundle = await readJsonBody(request, limits) as EvidenceBundle;
        const report = await engine.verifyEvidenceBundle(bundle);
        sendJson(response, 200, report);
        return;
      }
      if (method === "POST" && path === "/v1/casepacks/assess") {
        sendJson(response, 200, createCaseDeskView(await readCasePack(request, limits)));
        return;
      }
      if (method === "POST" && path === "/v1/casepacks/report") {
        const { casePack, anchors } = await readCasePack(request, limits);
        const html = renderCaseReportHtml(createCaseReport(casePack, anchors));
        sendText(response, "text/html; charset=utf-8", html,
          "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; sandbox");
        return;
      }
      if (options.desk === true && method === "GET") {
        const asset = await loadDeskAsset(path);
        if (asset !== undefined) {
          sendText(response, asset.contentType, asset.body, DESK_POLICY);
          return;
        }
        if (path === "/desk/samples.json") {
          sendJson(response, 200, loadDeskSamples());
          return;
        }
      }
      if (method === "POST" && path === "/v1/evaluations") {
        const rawInput = objectValue(await readJsonBody(request, limits));
        const input = evaluationInput(rawInput);
        const decision = await engine.evaluateCase(input);
        await store.putDecision(decision);
        sendJson(response, 201, decision);
        return;
      }
      const decisionMatch = /^\/v1\/decisions\/([^/]+)$/.exec(path);
      if (method === "GET" && decisionMatch !== null) {
        const id = safePathIdentifier(decisionMatch[1] ?? "");
        const decision = await store.getDecision(id);
        if (decision === undefined) throw new PlatformError("ALB_DECISION_NOT_FOUND", 404, "Requested resource was not found.");
        sendJson(response, 200, decision);
        return;
      }
      if (method === "POST" && path === "/v1/appeals") {
        const event = appealEvent(await readJsonBody(request, limits));
        const appeal = await store.appendAppeal(event);
        sendJson(response, 201, appeal);
        return;
      }
      const appealEventsMatch = /^\/v1\/appeals\/([^/]+)\/events$/.exec(path);
      if (method === "POST" && appealEventsMatch !== null) {
        const id = safePathIdentifier(appealEventsMatch[1] ?? "");
        const event = appealEvent(await readJsonBody(request, limits));
        if (event.appealId !== id) throw new PlatformError("ALB_APPEAL_BINDING", 422, "Appeal event binding is invalid.");
        const appeal = await store.appendAppeal(event);
        sendJson(response, 201, appeal);
        return;
      }
      const appealMatch = /^\/v1\/appeals\/([^/]+)$/.exec(path);
      if (method === "GET" && appealMatch !== null) {
        const id = safePathIdentifier(appealMatch[1] ?? "");
        const appeal = await store.getAppeal(id);
        if (appeal === undefined) throw new PlatformError("ALB_APPEAL_NOT_FOUND", 404, "Requested resource was not found.");
        sendJson(response, 200, appeal);
        return;
      }
      if (method === "POST" && path === "/v1/simulations") {
        const body = objectValue(await readJsonBody(request, limits));
        if (Object.keys(body).some((key) => key !== "scenario")) {
          throw new PlatformError("ALB_SCENARIO_INVALID", 422, "Simulation request is invalid.");
        }
        const scenario = body["scenario"];
        if (typeof scenario !== "string") throw new PlatformError("ALB_SCENARIO_INVALID", 422, "Simulation scenario is invalid.");
        const { simulateScenario } = await import("./simulator.js");
        sendJson(response, 200, await simulateScenario(scenario));
        return;
      }

      const allowedMethods = path === "/v1/verify"
        || path === "/v1/evaluations"
        || path === "/v1/appeals"
        || path === "/v1/simulations"
        || path === "/v1/casepacks/assess"
        || path === "/v1/casepacks/report"
        || appealEventsMatch !== null
        ? "POST"
        : path === "/healthz"
          || path === "/readyz"
          || path === "/openapi.json"
          || (options.desk === true && isDeskPath(path))
          || decisionMatch !== null
          || appealMatch !== null
          ? "GET"
          : undefined;
      if (allowedMethods !== undefined) {
        response.setHeader("allow", allowedMethods);
        throw new PlatformError("ALB_METHOD_NOT_ALLOWED", 405, "HTTP method is not allowed.");
      }
      throw new PlatformError("ALB_ROUTE_NOT_FOUND", 404, "Requested resource was not found.");
    } catch (error) {
      const mapped = errorMapping(error);
      const location = locationFrom(mapped);
      if (!response.headersSent) {
        sendProblem(response, mapped.status, mapped.code, mapped.message, requestId, location);
      }
      options.logger?.(loggerEvent(
        mapped.status >= 500 ? "error" : "warn",
        mapped.code,
        requestId,
        mapped.status,
        { detail: mapped.message, ...location },
      ));
    } finally {
      activeRequests -= 1;
    }
  });

  server.maxHeadersCount = 64;
  server.requestTimeout = limits.requestTimeoutMs;
  server.headersTimeout = limits.headersTimeoutMs;
  server.keepAliveTimeout = limits.keepAliveTimeoutMs;

  function currentAddress(): ApiAddress | undefined {
    const value = server.address();
    if (value === null || typeof value === "string") return undefined;
    const address = value as AddressInfo;
    return { host: address.address, port: address.port, url: `http://${hostHeaderFor(address.address, address.port)}` };
  }

  function setBoundary(address: ApiAddress): void {
    expectedHostHeader = hostHeaderFor(address.host, address.port);
    expectedOrigin = `http://${expectedHostHeader}`;
  }

  server.on("connection", (socket) => {
    unused.add(socket);
    socket.once("close", () => unused.delete(socket));
  });

  return {
    server,
    store,
    async listen() {
      if (server.listening) {
        const existing = currentAddress();
        if (existing === undefined) throw new Error("API server address is unavailable.");
        setBoundary(existing);
        return existing;
      }
      await new Promise<void>((resolve, reject) => {
        const onError = (error: Error): void => reject(error);
        server.once("error", onError);
        server.listen(port, host, () => {
          server.off("error", onError);
          resolve();
        });
      });
      const address = currentAddress();
      if (address === undefined) throw new Error("API server address is unavailable.");
      setBoundary(address);
      return address;
    },
    address: currentAddress,
    async close() {
      if (server.listening) {
        await new Promise<void>((resolve, reject) => {
          server.close((error) => error === undefined ? resolve() : reject(error));
          for (const socket of unused) socket.destroy();
        });
      }
      await store.close();
    },
  };
}
