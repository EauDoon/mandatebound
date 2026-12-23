import { Buffer } from "node:buffer";
import { createEvidenceBundle } from "./bundle.js";
import { sha256Bytes, sha256Digest } from "./canonical.js";
import {
  createMandateBoundCasePack,
  sealDelegationContext,
  sealDeterministicMappingTrace,
  sealEvidenceCoverageContract,
  sealProtocolEvidenceEnvelope,
  type CasePackVerificationAnchors,
  type MandateBoundCasePack,
} from "./casepack.js";
import type { EvidenceBundle } from "./domain.js";
import { buildScenario } from "./simulator.js";

/**
 * Synthetic $25 purchase, sealed with keys that exist only in memory. Each
 * variant changes one thing, so its verification result has one cause.
 */
export const SAMPLE_CASES = Object.freeze([
  { name: "complete", title: "Complete purchase record",
    summary: "All four records arrived in their windows and match their recorded digests." },
  { name: "missing-receipt", title: "No payment receipt",
    summary: "The case requires a payment receipt, and none was supplied." },
  { name: "altered-checkout", title: "Checkout changed after capture",
    summary: "The supplied checkout says $250. The sealed record says $25." },
  { name: "late-receipt", title: "Receipt captured too late",
    summary: "The payment receipt was captured after its collection window closed." },
  { name: "bytes-not-supplied", title: "Agent log not supplied",
    summary: "The case names the agent's run log, but the file itself was not supplied." },
  { name: "expired-delegation", title: "Agent authority expired",
    summary: "The records match, but the agent's delegation had ended by the review date." },
] as const);

export type SampleCaseName = (typeof SAMPLE_CASES)[number]["name"];

export interface SampleCaseInvocation {
  readonly casePack: MandateBoundCasePack;
  readonly anchors: CasePackVerificationAnchors;
}

interface SampleRecord {
  readonly key: string;
  readonly sourceId: string;
  readonly eventClass: string;
  readonly capturedAt: string;
  readonly window: readonly [string, string];
  readonly nativePath: string;
  readonly body: Readonly<Record<string, string | number>>;
}

const DAY = "2026-07-22";
const AS_OF = "2026-07-23T00:00:00.000Z";
const AFTER_DELEGATION = "2026-08-23T00:00:00.000Z";

const at = (time: string): string => `${DAY}T${time}:00.000Z`;

const RECORDS: readonly SampleRecord[] = [
  { key: "mandate", sourceId: "wallet.mandates", eventClass: "mandate_signed",
    capturedAt: at("09:12"), window: [at("08:00"), at("12:00")], nativePath: "evidence/mandate.json",
    body: { mandate: "mandate-synthetic-1", action: "purchase", currency: "USD", maxMinorUnits: 10_000, maxExecutions: 1 } },
  { key: "checkout", sourceId: "merchant.checkout", eventClass: "checkout_presented",
    capturedAt: at("14:02"), window: [at("12:00"), at("16:00")], nativePath: "evidence/execution-receipt.json",
    body: { order: "TW-20418", merchant: "Tidewater Cycles", item: "Front light, USB-C", quantity: 1, currency: "USD", totalMinorUnits: 2_500 } },
  { key: "agent-log", sourceId: "agent.runtime", eventClass: "purchase_executed",
    capturedAt: at("14:04"), window: [at("13:00"), at("17:00")], nativePath: "evidence/runtime-events/000004.json",
    body: { execution: "execution-synthetic-1", order: "TW-20418", controlsPassed: 4, status: "completed" } },
  { key: "receipt", sourceId: "network.receipts", eventClass: "payment_captured",
    capturedAt: at("15:31"), window: [at("14:00"), at("20:00")], nativePath: "evidence/execution-receipt.json",
    body: { receipt: "receipt-synthetic-1", order: "TW-20418", currency: "USD", capturedMinorUnits: 2_500, status: "captured" } },
];

const encode = (body: SampleRecord["body"]): Buffer => Buffer.from(JSON.stringify(body, null, 2), "utf8");

function sealRecord(bundle: EvidenceBundle, record: SampleRecord) {
  const bytes = encode(record.body);
  const digest = sha256Bytes(bytes);
  const output = bundle.manifest.entries.find((entry) => entry.path === record.nativePath);
  if (output === undefined) throw new TypeError("Synthetic bundle entry is missing.");
  return sealProtocolEvidenceEnvelope({
    format: "MandateBoundProtocolEvidenceEnvelope/v1",
    envelopeId: `envelope.${record.key}`,
    sourceId: record.sourceId,
    eventClass: record.eventClass,
    capturedAt: record.capturedAt,
    mediaType: "application/json",
    rawEvidence: {
      digest,
      byteLength: bytes.byteLength,
      reference: {
        referenceId: `raw.${record.key}`,
        kind: "content_addressed",
        value: `urn:sha256:${digest.slice("sha256:".length)}`,
      },
    },
    upstreamValid: true,
    mapping: sealDeterministicMappingTrace({
      mapperId: "mandatebound.synthetic-sample",
      mapperVersion: "1.0.0",
      mappingPolicyDigest: sha256Digest({ mapper: "synthetic-sample/v1" }),
      inputDigest: digest,
      outputArtifacts: [{ path: output.path, digest: output.digest }],
      steps: [{ index: 0, ruleId: "sample.raw-to-native", inputPointer: "", outputPointer: "", status: "satisfied" }],
    }),
  });
}

export function isSampleCaseName(value: unknown): value is SampleCaseName {
  return SAMPLE_CASES.some((item) => item.name === value);
}

/** Build one synthetic `{casePack, anchors}`. Signing keys, and so digests, differ on every call. */
export function buildSampleCase(name: SampleCaseName): SampleCaseInvocation {
  if (!isSampleCaseName(name)) {
    throw Object.assign(new TypeError("Unknown sample case."), { code: "ALB_SAMPLE_UNKNOWN" });
  }
  const { evidenceBundle: _embedded, ...native } = buildScenario("principal").input;
  const bundle = createEvidenceBundle(native);
  const records = RECORDS
    .filter((item) => !(name === "missing-receipt" && item.key === "receipt"))
    .map((item) => name === "late-receipt" && item.key === "receipt" ? { ...item, capturedAt: at("21:47") } : item);
  const policyDigest = sha256Digest({ coveragePolicy: "synthetic-sample/v1" });
  const coverageContract = sealEvidenceCoverageContract({
    format: "MandateBoundEvidenceCoverageContract/v1",
    contractId: "coverage.sample-purchase",
    issuedAt: at("00:00"),
    validFrom: at("00:00"),
    validUntil: "2027-07-22T00:00:00.000Z",
    coverageScope: "declared_sources_and_windows_only",
    policyDigest,
    nativeBundleRootDigest: bundle.rootDigest,
    requirements: RECORDS.map((item) => ({
      requirementId: `requirement.${item.key}`,
      sourceId: item.sourceId,
      eventClass: item.eventClass,
      mediaTypes: ["application/json"],
      windowStart: item.window[0],
      windowEnd: item.window[1],
      minEnvelopes: 1,
      checkpointRequirement: "not_applicable" as const,
    })),
  });
  const casePack = createMandateBoundCasePack({
    format: "MandateBoundCasePack/v1",
    casePackId: `sample.${name}`,
    createdAt: AS_OF,
    nativeEvidenceBundle: bundle,
    protocolEvidence: records.map((item) => sealRecord(bundle, item)),
    delegationContext: sealDelegationContext({
      format: "MandateBoundDelegationContext/v1",
      delegationId: "delegation.sample-agent",
      principalId: "principal.sample-buyer",
      delegateId: "agent.sample-shopper",
      mandateDigest: sha256Digest({ mandate: bundle.rootDigest }),
      scopeDigest: sha256Digest({ scope: "one-purchase-up-to-100-usd" }),
      validFrom: at("00:00"),
      validUntil: "2026-08-22T00:00:00.000Z",
      evidenceReferences: [],
      legalEffect: "not-determined",
    }),
    coverageContract,
    sourceCheckpoints: [],
  });
  return {
    casePack,
    anchors: {
      asOf: name === "expired-delegation" ? AFTER_DELEGATION : AS_OF,
      coveragePolicyDigest: policyDigest,
      coverageContractDigest: coverageContract.contractDigest,
      rawEvidence: records
        .filter((item) => !(name === "bytes-not-supplied" && item.key === "agent-log"))
        .map((item) => ({
          referenceId: `raw.${item.key}`,
          bytes: encode(name === "altered-checkout" && item.key === "checkout"
            ? { ...item.body, totalMinorUnits: 25_000 }
            : item.body),
        })),
    },
  };
}

/** The JSON document the CLI, the API and the desk read. */
export function encodeCasePackInvocation(input: SampleCaseInvocation) {
  const { rawEvidence, ...anchors } = input.anchors;
  return {
    casePack: input.casePack,
    anchors: {
      ...anchors,
      ...(rawEvidence === undefined ? {} : {
        rawEvidence: rawEvidence.map((item) => ({
          referenceId: item.referenceId, bytesBase64: Buffer.from(item.bytes).toString("base64"),
        })),
      }),
    },
  };
}
