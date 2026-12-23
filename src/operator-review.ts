import type { CasePackVerificationAnchors, MandateBoundCasePack } from "./casepack.js";
import { canonicalBytes, isSha256Digest, sha256Bytes, sha256Digest } from "./canonical.js";
import { assessCases, assessmentCompatibility, OperatorInputError, type CaseAssessmentInput, type NamedCaseAssessment } from "./operator.js";
import { createCaseReport, type MandateBoundCaseReport } from "./report.js";
import {
  CASEPACK_CANONICAL_LIMITS,
  MAX_RAW_EVIDENCE_BYTES,
  MAX_RAW_EVIDENCE_REFERENCES,
  MAX_TOTAL_RAW_EVIDENCE_BYTES,
} from "./casepack/primitives.js";
import { ENGINE_VERSION, PROTOCOL_VERSION, RELEASE_VERSION } from "./version.js";

export function rawSnapshots(anchors: CasePackVerificationAnchors) {
  const values = anchors.rawEvidence ?? [];
  if (!Array.isArray(values) || values.length > MAX_RAW_EVIDENCE_REFERENCES) throw new OperatorInputError("Raw evidence count is invalid.");
  const ids = new Set<string>();
  let bytes = 0;
  return values.map((item) => {
    if (item === null || typeof item !== "object" || typeof item.referenceId !== "string"
      || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(item.referenceId) || ids.has(item.referenceId)
      || !(item.bytes instanceof Uint8Array) || item.bytes.byteLength > MAX_RAW_EVIDENCE_BYTES
      || Object.keys(item).some((key) => !["referenceId", "bytes"].includes(key))) {
      throw new OperatorInputError("Raw evidence metadata is invalid.");
    }
    ids.add(item.referenceId);
    bytes += item.bytes.byteLength;
    if (bytes > MAX_TOTAL_RAW_EVIDENCE_BYTES) throw new OperatorInputError("Raw evidence total exceeds the limit.");
    return { referenceId: item.referenceId, byteLength: item.bytes.byteLength, digest: sha256Bytes(item.bytes) };
  }).sort((left, right) => left.referenceId < right.referenceId ? -1 : left.referenceId > right.referenceId ? 1 : 0);
}

function anchorContext(anchors: CasePackVerificationAnchors) {
  if (typeof anchors.asOf !== "string" || !isSha256Digest(anchors.coveragePolicyDigest)
    || !isSha256Digest(anchors.coverageContractDigest)
    || (anchors.externalTrustSnapshotDigest !== undefined && !isSha256Digest(anchors.externalTrustSnapshotDigest))) {
    throw new OperatorInputError("Assessment anchor metadata is invalid.");
  }
  return { asOf: anchors.asOf, coveragePolicyDigest: anchors.coveragePolicyDigest,
    coverageContractDigest: anchors.coverageContractDigest,
    externalTrustSnapshotDigest: anchors.externalTrustSnapshotDigest ?? null, rawEvidence: rawSnapshots(anchors) };
}

/** Project the descriptors in an assessed pack against the same supplied evidence. */
export function collectionRequests(pack: MandateBoundCasePack | undefined, snapshots: ReturnType<typeof rawSnapshots>) {
  const supplied = new Map(snapshots.map((item) => [item.referenceId, item]));
  const descriptors = [
    ...(pack?.protocolEvidence ?? []).map((item) => ({ kind: "protocol", id: item.envelopeId, ...item.rawEvidence })),
    ...(pack?.externalTrustSnapshot?.discoveryMaterials ?? []).map((item) => ({ kind: "discovery", id: item.materialId, ...item.rawEvidence })),
    ...(pack?.delegationContext.evidenceReferences ?? []).map((item, index) => ({ kind: "delegation", id: String(index), byteLength: null, ...item })),
  ];
  const groups = new Map<string, typeof descriptors>();
  for (const item of descriptors) addToGroup(groups, item.reference.referenceId, item);
  return ordered(groups).map(([referenceId, records]) => {
    const digests = [...new Set(records.map((item) => item.digest))].sort();
    const byteLengths = [...new Set(records.flatMap((item) => item.byteLength === null ? [] : [item.byteLength]))].sort((a, b) => a - b);
    const actual = supplied.get(referenceId);
    const status = digests.length !== 1 || byteLengths.length > 1 ? "conflicting" as const
      : actual === undefined ? "missing" as const
      : actual.digest !== digests[0] || (byteLengths.length === 1 && actual.byteLength !== byteLengths[0]) ? "mismatched" as const
      : "supplied" as const;
    return { referenceId, expectedDigests: digests, expectedByteLengths: byteLengths, status,
      consumers: records.map(({ kind, id }) => ({ kind, id })).sort((a, b) => `${a.kind}:${a.id}` < `${b.kind}:${b.id}` ? -1 : 1) };
  });
}

/** Metadata inventory only; referenced evidence is never retrieved. */
export function inventoryCaseEvidence(input: CaseAssessmentInput) {
  return inventoryFromReport(input, createCaseReport(input.casePack, input.anchors));
}

export function inventoryFromReport(input: CaseAssessmentInput, report: MandateBoundCaseReport) {
  const supplied = rawSnapshots(input.anchors);
  const byId = new Map(supplied.map((item) => [item.referenceId, item]));
  // The verifier exposes a digest only after the entire CasePack shape is accepted.
  const envelopes = report.casePackDigest === undefined ? [] : (input.casePack as MandateBoundCasePack).protocolEvidence;
  const references = new Set(envelopes.map((item) => item.rawEvidence.reference.referenceId));
  return {
    format: "MandateBoundEvidenceInventory/v1" as const,
    valid: report.valid, legalEffect: "not-determined" as const, sourceTruth: "unknown" as const,
    casePackDigest: report.casePackDigest ?? null,
    records: envelopes.map((item) => {
      const raw = item.rawEvidence;
      const actual = byId.get(raw.reference.referenceId);
      return { envelopeId: item.envelopeId, sourceId: item.sourceId,
        referenceId: raw.reference.referenceId, expectedDigest: raw.digest, expectedBytes: raw.byteLength,
        supplied: actual !== undefined,
        matches: actual !== undefined && actual.digest === raw.digest && actual.byteLength === raw.byteLength };
    }).sort((left, right) => left.envelopeId < right.envelopeId ? -1 : left.envelopeId > right.envelopeId ? 1 : 0),
    otherSuppliedReferences: supplied.filter((item) => !references.has(item.referenceId)).map((item) => item.referenceId),
    findings: report.findings,
  };
}

function comparisonContext(before: CaseAssessmentInput, after: CaseAssessmentInput) {
  const left = createCaseReport(before.casePack, before.anchors);
  const right = createCaseReport(after.casePack, after.anchors);
  const compatibility = assessmentCompatibility(left, before.anchors, right, after.anchors);
  return { left, right, compatibility };
}

/** Reuse the same requirement comparison for already verified, comparable batch rows. */
export function coverageChanges(left: MandateBoundCaseReport, right: MandateBoundCaseReport) {
  const old = new Map(left.coverage.map((item) => [item.requirementId, item]));
  const current = new Map(right.coverage.map((item) => [item.requirementId, item]));
  return [...new Set([...old.keys(), ...current.keys()])].sort().flatMap((id) => {
    const previous = old.get(id) ?? null;
    const next = current.get(id) ?? null;
    const unchanged = previous?.status === next?.status && previous?.matchedEnvelopes === next?.matchedEnvelopes;
    return unchanged ? [] : [{ requirementId: id, before: previous, after: next,
      regression: previous?.status === "satisfied" && next?.status !== "satisfied" }];
  });
}

/** Same-case, same-coverage-anchor changes, not a confidence score. */
export function compareCaseCoverage(before: CaseAssessmentInput, after: CaseAssessmentInput) {
  const { left, right, compatibility } = comparisonContext(before, after);
  const changes = compatibility.comparable ? coverageChanges(left, right) : [];
  return { format: "MandateBoundCoverageComparison/v1" as const, ...compatibility,
    legalEffect: "not-determined" as const, beforeAssessedAt: left.assessedAt, afterAssessedAt: right.assessedAt,
    beforeValid: left.valid, afterValid: right.valid, changes, hasRegression: changes.some((item) => item.regression) };
}

/** Compare already assessed envelopes only after checking case and coverage compatibility. */
export function envelopeChanges(left: MandateBoundCaseReport, right: MandateBoundCaseReport) {
  const old = new Map(left.envelopes.map((item) => [item.envelopeId, item]));
  const current = new Map(right.envelopes.map((item) => [item.envelopeId, item]));
  return [...new Set([...old.keys(), ...current.keys()])].sort().flatMap((id) => {
    const previous = old.get(id) ?? null;
    const next = current.get(id) ?? null;
    const unchanged = previous?.integrityStatus === next?.integrityStatus
      && previous?.coverageStatus === next?.coverageStatus
      && previous?.sourceTruthStatus === next?.sourceTruthStatus
      && previous?.upstreamValid === next?.upstreamValid
      && previous?.evidenceEligible === next?.evidenceEligible;
    return unchanged ? [] : [{ envelopeId: id, before: previous, after: next,
      regression: (previous?.evidenceEligible === true && next?.evidenceEligible !== true)
        || (previous?.integrityStatus === "satisfied" && next?.integrityStatus !== "satisfied") }];
  });
}

/** Show eligibility transitions even when aggregate assurance is unchanged. */
export function compareCaseEnvelopes(before: CaseAssessmentInput, after: CaseAssessmentInput) {
  const { left, right, compatibility } = comparisonContext(before, after);
  const changes = compatibility.comparable ? envelopeChanges(left, right) : [];
  return { format: "MandateBoundEnvelopeComparison/v1" as const, ...compatibility,
    legalEffect: "not-determined" as const, beforeAssessedAt: left.assessedAt, afterAssessedAt: right.assessedAt,
    beforeValid: left.valid, afterValid: right.valid, changes, hasRegression: changes.some((item) => item.regression) };
}

/** Compare verifier issue identities and multiplicities, never raw exception text. */
export function findingChanges(left: MandateBoundCaseReport, right: MandateBoundCaseReport) {
  const counts = (report: typeof left) => {
    const entries = new Map<string, { code: string; path: string; count: number }>();
    for (const item of report.findings) {
      const key = JSON.stringify([item.code, item.path]);
      entries.set(key, { code: item.code, path: item.path, count: (entries.get(key)?.count ?? 0) + 1 });
    }
    return entries;
  };
  const old = counts(left);
  const current = counts(right);
  return [...new Set([...old.keys(), ...current.keys()])].sort().flatMap((key) => {
    const previous = old.get(key);
    const next = current.get(key);
    const identity = next ?? previous;
    if (identity === undefined || previous?.count === next?.count) return [];
    return [{ code: identity.code, path: identity.path, beforeCount: previous?.count ?? 0, afterCount: next?.count ?? 0 }];
  });
}

export function compareCaseFindings(before: CaseAssessmentInput, after: CaseAssessmentInput) {
  const { left, right, compatibility } = comparisonContext(before, after);
  const changes = compatibility.comparable ? findingChanges(left, right) : [];
  return { format: "MandateBoundFindingComparison/v1" as const, ...compatibility,
    beforeAssessedAt: left.assessedAt, afterAssessedAt: right.assessedAt,
    legalEffect: "not-determined" as const, beforeValid: left.valid, afterValid: right.valid,
    changes, hasRegression: changes.some((item) => item.afterCount > item.beforeCount),
    note: "New occurrences require review; disappearing findings do not establish source truth or closure." };
}

/** Context drift is shown explicitly and never silently treated as evidence improvement. */
export function compareCaseAnchorContext(before: CaseAssessmentInput, after: CaseAssessmentInput) {
  const { left, right } = comparisonContext(before, after);
  const { old, current, changes } = compareAnchorMetadata(before.anchors, after.anchors);
  return { format: "MandateBoundAnchorComparison/v1" as const,
    sameCase: left.casePackId !== undefined && left.casePackId === right.casePackId,
    beforeValid: left.valid, afterValid: right.valid,
    valid: left.valid && right.valid, legalEffect: "not-determined" as const,
    changed: changes.length > 0, changes, before: old, after: current,
    note: "Context changes require review. Supplied anchors are not authenticated by this comparison." };
}

/** Compare supplied anchors independently of case report generation. */
export function compareAnchorMetadata(before: CasePackVerificationAnchors, after: CasePackVerificationAnchors) {
  const old = anchorContext(before);
  const current = anchorContext(after);
  const changes = (Object.keys(old) as (keyof typeof old)[]).filter((key) => {
    if (key !== "rawEvidence") return old[key] !== current[key];
    // rawSnapshots orders both lists by unique reference ID.
    return old.rawEvidence.length !== current.rawEvidence.length || old.rawEvidence.some((row, index) => {
      const next = current.rawEvidence[index];
      return next === undefined || row.referenceId !== next.referenceId
        || row.byteLength !== next.byteLength || row.digest !== next.digest;
    });
  });
  return { old, current, changes };
}

/** Preserve reproducible assessment metadata without including evidence bodies. */
export function createAssessmentReceipt(input: CaseAssessmentInput) {
  return receiptFromReport(input, createCaseReport(input.casePack, input.anchors)).receipt;
}

export function receiptFromReport(input: CaseAssessmentInput, report: MandateBoundCaseReport) {
  const context = anchorContext(input.anchors);
  const material = {
    format: "MandateBoundAssessmentReceipt/v1" as const,
    releaseVersion: RELEASE_VERSION, engineVersion: ENGINE_VERSION, protocolVersion: PROTOCOL_VERSION,
    caseInputDigest: sha256Bytes(canonicalBytes(input.casePack, CASEPACK_CANONICAL_LIMITS)),
    anchorDigest: sha256Digest(context), reportDigest: sha256Digest(report),
    valid: report.valid, legalEffect: "not-determined" as const,
    sourceTruth: "unknown" as const, globalCompleteness: "not-established" as const,
  };
  return { receipt: { ...material, receiptDigest: sha256Digest(material) }, snapshots: context.rawEvidence };
}

/** The expected digest must come from a record retained independently of this receipt. */
export function verifyAssessmentReceipt(input: CaseAssessmentInput, receipt: unknown, expectedReceiptDigest: string) {
  if (!isSha256Digest(expectedReceiptDigest) || receipt === null || typeof receipt !== "object" || Array.isArray(receipt)) {
    throw new OperatorInputError("Receipt and independently retained digest are required.");
  }
  const current = createAssessmentReceipt(input);
  const record = receipt as Record<string, unknown>;
  if (Object.keys(record).length !== Object.keys(current).length
    || Object.keys(current).some((key) => !Object.hasOwn(record, key))
    || record["format"] !== current.format || typeof record["valid"] !== "boolean"
    || ["releaseVersion", "engineVersion", "protocolVersion"].some((key) => typeof record[key] !== "string")
    || ["caseInputDigest", "anchorDigest", "reportDigest", "receiptDigest"].some((key) => !isSha256Digest(record[key]))
    || record["legalEffect"] !== "not-determined" || record["sourceTruth"] !== "unknown"
    || record["globalCompleteness"] !== "not-established") {
    throw new OperatorInputError("Assessment receipt is invalid.");
  }
  const { receiptDigest, ...material } = record;
  const anchored = receiptDigest === expectedReceiptDigest && sha256Digest(material) === expectedReceiptDigest;
  const differences = anchored ? (Object.keys(current) as (keyof typeof current)[])
    .filter((key) => key !== "receiptDigest" && record[key] !== current[key]) : ["receipt_anchor"];
  return { format: "MandateBoundAssessmentReceiptVerification/v1" as const,
    anchored, matches: differences.length === 0, valid: current.valid, differences,
    legalEffect: "not-determined" as const, sourceTruth: "unknown" as const,
    note: "A matching anchored receipt establishes assessment consistency, not evidence truth or independent review." };
}

type Occurrence = { caseId: string; envelopeId: string; referenceId: string; expectedDigest: string };
const ascending = (a: string, b: string): number => a < b ? -1 : a > b ? 1 : 0;
function addToGroup<T>(groups: Map<string, T[]>, key: string, value: T): void {
  const group = groups.get(key);
  if (group === undefined) groups.set(key, [value]);
  else group.push(value);
}
function ordered<T>(groups: Map<string, T[]>): [string, T[]][] {
  return [...groups.entries()].sort(([a], [b]) => ascending(a, b));
}

/** Reconcile declared evidence metadata across separately evaluated inputs. Never retrieves bytes. */
export function createCrossCaseDossier(inputs: readonly NamedCaseAssessment[], includeCollection = false) {
  const batch = assessCases(inputs); // Every source is assessed once, against its own anchors.
  const reports = new Map(batch.cases.map(({ id, report }) => [id, report]));
  const packs = new Map<string, string[]>();
  const logicalCases = new Map<string, { caseId: string; packDigest: string }[]>();
  const cohorts = new Map<string, string[]>();
  const byReference = new Map<string, Occurrence[]>();
  const byContent = new Map<string, Occurrence[]>();
  const requests = new Map<string, {
    expectedDigest: string; expectedBytes: number;
    missing: Occurrence[]; mismatched: Occurrence[]; matching: Occurrence[];
  }>();
  const missing: Occurrence[] = [], mismatched: Occurrence[] = [];
  const extra: {caseId: string; referenceId: string}[] = [];
  const unavailable: string[] = [], invalid: string[] = [];
  const snapshots: { caseId: string; packDigest: string | null; anchorContextDigest: string; valid: boolean }[] = [];
  let recordCount = 0;
  for (const input of [...inputs].sort((a, b) => ascending(a.id, b.id))) {
    const report = reports.get(input.id)!;
    const inventory = inventoryFromReport(input, report);
    recordCount += inventory.records.length + inventory.otherSuppliedReferences.length;
    if (recordCount > 2048) throw new OperatorInputError("A dossier supports at most 2048 evidence rows including extra supplied references.");
    const contextDigest = sha256Digest({ asOf: input.anchors.asOf, policy: input.anchors.coveragePolicyDigest,
      contract: input.anchors.coverageContractDigest, trust: input.anchors.externalTrustSnapshotDigest ?? null });
    addToGroup(cohorts, contextDigest, input.id);
    snapshots.push({ caseId: input.id, packDigest: inventory.casePackDigest, anchorContextDigest: contextDigest, valid: report.valid });
    if (!report.valid) invalid.push(input.id);
    if (!inventory.casePackDigest) {
      // Supplied rows still count toward the input limit, but there is no inventory to compare them with.
      unavailable.push(input.id);
      continue;
    }
    addToGroup(packs, inventory.casePackDigest, input.id);
    if (report.casePackId !== undefined) addToGroup(logicalCases, report.casePackId, { caseId: input.id, packDigest: inventory.casePackDigest });
    for (const row of inventory.records) {
      const occurrence = { caseId: input.id, envelopeId: row.envelopeId, referenceId: row.referenceId, expectedDigest: row.expectedDigest };
      addToGroup(byContent, row.expectedDigest, occurrence);
      addToGroup(byReference, row.referenceId, occurrence);
      if (includeCollection) {
        const key = JSON.stringify([row.expectedDigest, row.expectedBytes]);
        let request = requests.get(key);
        if (!request) {
          request = { expectedDigest: row.expectedDigest, expectedBytes: row.expectedBytes,
            missing: [], mismatched: [], matching: [] };
          requests.set(key, request);
        }
        if (!row.supplied) request.missing.push(occurrence);
        else if (!row.matches) request.mismatched.push(occurrence);
        else request.matching.push(occurrence);
      }
      if (!row.supplied) missing.push(occurrence);
      else if (!row.matches) mismatched.push(occurrence);
    }
    for (const referenceId of inventory.otherSuppliedReferences) extra.push({ caseId: input.id, referenceId });
  }
  const referenceCollisions = ordered(byReference)
    .filter(([, rows]) => new Set(rows.map(r => r.caseId)).size > 1 && new Set(rows.map(r => r.expectedDigest)).size > 1)
    .map(([referenceId, occurrences]) => ({ referenceId, occurrences }));
  const divergentPacks = ordered(logicalCases).filter(([, rows]) => new Set(rows.map(r => r.packDigest)).size > 1)
    .map(([casePackId, members]) => ({ casePackId, members }));
  const material = { format: "MandateBoundCrossCaseDossier/v1" as const, valid: batch.valid,
    needsReview: !batch.valid || !!(missing.length || mismatched.length || referenceCollisions.length || divergentPacks.length || extra.length),
    legalEffect: "not-determined" as const, sourceTruth: "unknown" as const, globalCompleteness: "not-established" as const,
    snapshots, invalidCases: invalid, inventoryUnavailable: unavailable,
    identicalPacks: ordered(packs).filter(([, cases]) => cases.length > 1).map(([packDigest, caseIds]) => ({ packDigest, caseIds })),
    divergentPacks, anchorCohorts: ordered(cohorts).map(([contextDigest, caseIds]) => ({ contextDigest, caseIds })),
    sharedDeclaredContent: ordered(byContent).filter(([, rows]) => new Set(rows.map(r => r.caseId)).size > 1)
      .map(([digest, occurrences]) => ({ digest, occurrences })),
    referenceCollisions, missing, mismatched, extra };
  // Metadata (including IDs and digests) can still be sensitive. Not a signature or an evidence pin.
  const dossierDigest = sha256Bytes(canonicalBytes(material, CASEPACK_CANONICAL_LIMITS));
  // This optional worksheet is separate from the original dossier digest.
  const collection = [...requests.values()].filter(item => item.missing.length || item.mismatched.length);
  return { ...material, dossierDigest, ...(includeCollection ? { collection } : {}) };
}
