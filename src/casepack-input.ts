import { Buffer } from "node:buffer";
import type { CasePackVerificationAnchors } from "./casepack.js";
import { MAX_RAW_EVIDENCE_REFERENCES } from "./casepack/primitives.js";

/** JSON budget for one document holding a CasePack and its anchors. */
export const CASEPACK_INPUT_LIMITS = Object.freeze({
  maxBytes: 17 * 1024 * 1024,
  maxDepth: 48,
  maxNodes: 250_000,
});

const MAX_ENCODED_EVIDENCE_CHARACTERS = 8 * 1024 * 1024;

export interface CasePackInvocation {
  readonly casePack: unknown;
  readonly anchors: CasePackVerificationAnchors;
}

/** Fixed messages only: a rejected document is never echoed. */
export class CasePackInputError extends Error {
  readonly code = "ALB_CASEPACK_INPUT";
  constructor(message: string) {
    super(message);
    this.name = "CasePackInputError";
  }
}

function asRecord(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new CasePackInputError("Input has an invalid shape.");
  }
  return value as Record<string, unknown>;
}

function hasExactKeys(
  value: Record<string, unknown>,
  required: readonly string[],
  optional: readonly string[] = [],
): boolean {
  return required.every((key) => Object.hasOwn(value, key))
    && Object.keys(value).every((key) => required.includes(key) || optional.includes(key));
}

function decodeEvidenceBytes(value: unknown): Uint8Array {
  if (
    typeof value !== "string"
    || value.length === 0
    || value.length > MAX_ENCODED_EVIDENCE_CHARACTERS
  ) {
    throw new CasePackInputError("Encoded evidence bytes are invalid.");
  }
  // Re-encoding rejects every character and padding the decoder would skip. A
  // regular expression over the whole string overflows the stack near 4 MiB.
  const bytes = Buffer.from(value, "base64");
  if (bytes.toString("base64") !== value) {
    throw new CasePackInputError("Encoded evidence bytes are invalid.");
  }
  return bytes;
}

function parseAnchors(value: unknown): CasePackVerificationAnchors {
  const record = asRecord(value);
  const { asOf, coveragePolicyDigest, coverageContractDigest, externalTrustSnapshotDigest, rawEvidence } = record;
  if (
    !hasExactKeys(
      record,
      ["asOf", "coveragePolicyDigest", "coverageContractDigest"],
      ["externalTrustSnapshotDigest", "rawEvidence"],
    )
    || typeof asOf !== "string"
    || typeof coveragePolicyDigest !== "string"
    || typeof coverageContractDigest !== "string"
    || (externalTrustSnapshotDigest !== undefined && typeof externalTrustSnapshotDigest !== "string")
  ) {
    throw new CasePackInputError("CasePack anchors are invalid.");
  }
  if (rawEvidence !== undefined
    && (!Array.isArray(rawEvidence) || rawEvidence.length > MAX_RAW_EVIDENCE_REFERENCES)) {
    throw new CasePackInputError("CasePack raw evidence is invalid.");
  }
  // The verifier checks each digest's form and reports a malformed one as a finding.
  type Anchors = CasePackVerificationAnchors;
  return {
    asOf,
    coveragePolicyDigest: coveragePolicyDigest as Anchors["coveragePolicyDigest"],
    coverageContractDigest: coverageContractDigest as Anchors["coverageContractDigest"],
    ...(externalTrustSnapshotDigest === undefined ? {} : {
      externalTrustSnapshotDigest: externalTrustSnapshotDigest as NonNullable<Anchors["externalTrustSnapshotDigest"]>,
    }),
    ...(rawEvidence === undefined ? {} : {
      rawEvidence: rawEvidence.map((item: unknown) => {
        const entry = asRecord(item);
        if (!hasExactKeys(entry, ["referenceId", "bytesBase64"]) || typeof entry["referenceId"] !== "string") {
          throw new CasePackInputError("CasePack raw evidence is invalid.");
        }
        return { referenceId: entry["referenceId"], bytes: decodeEvidenceBytes(entry["bytesBase64"]) };
      }),
    }),
  };
}

/** Decode exactly `{casePack, anchors}`, with raw evidence as canonical base64. */
export function parseCasePackInvocation(value: unknown): CasePackInvocation {
  const record = asRecord(value);
  if (!hasExactKeys(record, ["casePack", "anchors"])) {
    throw new CasePackInputError("CasePack command input is invalid.");
  }
  return { casePack: record["casePack"], anchors: parseAnchors(record["anchors"]) };
}
