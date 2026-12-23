import type { MandateBoundCasePack } from "./casepack.js";
import { assessCases, compareAssessmentReports, type CaseAssessmentInput, type NamedCaseAssessment } from "./operator.js";
import { collectionRequests, compareAnchorMetadata, coverageChanges, envelopeChanges, findingChanges, inventoryFromReport, rawSnapshots } from "./operator-review.js";
import { createCaseReport, csvCell } from "./report.js";

function evidenceContext(input: CaseAssessmentInput) {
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

/** Group requests by reference ID without retrieving or exposing evidence bodies or locations. */
export function planCaseCollection(input: CaseAssessmentInput) {
  const supplied = rawSnapshots(input.anchors);
  const { pack, boundary } = evidenceContext(input);
  const requests = collectionRequests(pack, supplied);
  return { format: "MandateBoundCollectionPlan/v1" as const, ...boundary, requests,
    needsCollection: requests.some((item) => item.status !== "supplied"),
    note: "Collection metadata is not a retrieval instruction or proof of provenance. Conflicting descriptors require review." };
}

/** Include declared-but-absent sources so collection gaps cannot disappear in a rollup. */
export function summarizeCaseSources(input: CaseAssessmentInput) {
  const { pack, report, boundary } = evidenceContext(input);
  const requirements = pack?.coverageContract.requirements ?? [];
  const envelopes = pack?.protocolEvidence ?? [];
  const coverage = new Map(report.coverage.map((item) => [item.requirementId, item]));
  const verified = new Map(report.envelopes.map((item) => [item.envelopeId, item]));
  const groups = new Map<string, {
    envelopes: number;
    eligibleEnvelopes: number;
    requirements: (typeof requirements)[number][];
  }>();
  function sourceBucket(sourceId: string) {
    let group = groups.get(sourceId);
    if (!group) {
      group = { envelopes: 0, eligibleEnvelopes: 0, requirements: [] };
      groups.set(sourceId, group);
    }
    return group;
  }
  for (const item of requirements) sourceBucket(item.sourceId).requirements.push(item);
  for (const item of envelopes) {
    const group = sourceBucket(item.sourceId);
    group.envelopes++;
    if (verified.get(item.envelopeId)?.evidenceEligible === true) group.eligibleEnvelopes++;
  }
  const sources = [...groups.keys()].sort().map((sourceId) => {
    const group = groups.get(sourceId)!;
    return { sourceId, envelopes: group.envelopes, eligibleEnvelopes: group.eligibleEnvelopes,
      requirements: group.requirements.map((item) => ({
        requirementId: item.requirementId, eventClass: item.eventClass,
        status: coverage.get(item.requirementId)?.status ?? "unknown",
        matchedEnvelopes: coverage.get(item.requirementId)?.matchedEnvelopes ?? 0,
        minEnvelopes: item.minEnvelopes,
      })).sort((a, b) => a.requirementId < b.requirementId ? -1 : 1) };
  });
  return { format: "MandateBoundSourceSummary/v1" as const, ...boundary, sources };
}

/** Capture time is a supplied assertion, not proof of event order or settlement. */
export function createCaseCaptureTimeline(input: CaseAssessmentInput) {
  const { pack, report, boundary, assessmentMillis } = evidenceContext(input);
  const verified = new Map(report.envelopes.map((item) => [item.envelopeId, item]));
  // Coverage contracts declare at most one requirement for each source and event class.
  const requirements = new Map(pack?.coverageContract.requirements.map((row) => [`${row.sourceId}\0${row.eventClass}`, row]));
  const events = (pack?.protocolEvidence ?? []).map((item) => {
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
  return { format: "MandateBoundCaptureTimeline/v1" as const, ...boundary, events,
    findings: report.findings.map(({ code, path }) => ({ code, path })),
    note: "Times are supplied capture metadata; ordering does not establish causation or actual event time." };
}

/** Trace declared mapping edges; a matching hash is not proof the transformation is truthful. */
export function traceCaseMappings(input: CaseAssessmentInput) {
  const { pack, report, boundary } = evidenceContext(input);
  const entries = new Map((pack?.nativeEvidenceBundle.manifest.entries ?? []).map((item) => [item.path, item.digest]));
  const verified = new Map(report.envelopes.map((item) => [item.envelopeId, item]));
  const links = (pack?.protocolEvidence ?? []).flatMap((item) => item.mapping.outputArtifacts.map((output) => ({
    envelopeId: item.envelopeId, sourceId: item.sourceId, mapperId: item.mapping.mapperId,
    mapperVersion: item.mapping.mapperVersion, mappingPolicyDigest: item.mapping.mappingPolicyDigest,
    traceDigest: item.mapping.traceDigest, path: output.path, expectedDigest: output.digest,
    actualDigest: entries.get(output.path) ?? null, digestMatches: entries.get(output.path) === output.digest,
    evidenceEligible: verified.get(item.envelopeId)?.evidenceEligible === true,
  }))).sort((a, b) => a.envelopeId < b.envelopeId ? -1 : a.envelopeId > b.envelopeId ? 1 : a.path < b.path ? -1 : 1);
  const referenced = new Set(links.map((item) => item.path));
  return { format: "MandateBoundMappingLineage/v1" as const, ...boundary, links,
    unreferencedPaths: [...entries.keys()].filter((path) => !referenced.has(path)).sort(),
    note: "Unreferenced native entries may be legitimate. Mapping links do not establish source truth or transformation correctness." };
}

/** Declared checkpoint contents and references are distinct from proof verification. */
export function inspectCaseCheckpoints(input: CaseAssessmentInput) {
  const { pack, boundary } = evidenceContext(input);
  const inclusions = (pack?.protocolEvidence ?? []).flatMap((item) => item.checkpointInclusion === undefined ? [] : [{
    envelopeId: item.envelopeId, sourceId: item.sourceId, checkpointId: item.checkpointInclusion.checkpointId,
    sequence: item.checkpointInclusion.sequence, leafIndex: item.checkpointInclusion.leafIndex,
  }]).sort((a, b) => a.envelopeId < b.envelopeId ? -1 : 1);
  const checkpoints = (pack?.sourceCheckpoints ?? []).map((item) => ({
    checkpointId: item.checkpointId, sourceId: item.sourceId, epoch: item.epoch, checkpointDigest: item.checkpointDigest,
    issuedAt: item.issuedAt, windowStart: item.windowStart, windowEnd: item.windowEnd,
    firstSequence: item.firstSequence, lastSequence: item.lastSequence, eventCount: item.eventCount,
    declaredGaps: item.declaredGaps.map((gap) => ({ ...gap })).sort((a, b) => a.fromSequence - b.fromSequence),
    proofCount: item.proofs.length, previousCheckpointDigest: item.previousCheckpointDigest ?? null,
    inclusions: [] as typeof inclusions,
  })).sort((a, b) => a.checkpointId < b.checkpointId ? -1 : 1);
  const byId = new Map(checkpoints.map((item) => [item.checkpointId, item.inclusions]));
  const missingCheckpointReferences: typeof inclusions = [];
  // The envelope order above applies to both matched and missing references.
  inclusions.forEach((item) => {
    (byId.get(item.checkpointId) ?? missingCheckpointReferences).push(item);
  });
  return { format: "MandateBoundCheckpointInventory/v1" as const, ...boundary, checkpoints,
    missingCheckpointReferences,
    note: "Proof counts and supplied inclusion references do not establish authenticated inclusion or global completeness." };
}

/** Time-window membership is separate from cryptographic validity and authority. */
export function inspectCaseValidityWindows(input: CaseAssessmentInput) {
  const { pack, report, boundary, assessmentMillis } = evidenceContext(input);
  const snapshot = pack?.externalTrustSnapshot;
  const declared = pack === undefined ? [] : [
    { kind: "coverage", id: pack.coverageContract.contractId, from: pack.coverageContract.validFrom, until: pack.coverageContract.validUntil },
    { kind: "delegation", id: pack.delegationContext.delegationId, from: pack.delegationContext.validFrom, until: pack.delegationContext.validUntil },
    ...(snapshot === undefined ? [] : [
      { kind: "discovery", id: snapshot.snapshotId, from: snapshot.issuedAt, until: snapshot.expiresAt },
      ...snapshot.keys.map((key) => ({ kind: "checkpoint_key", id: key.keyId, from: key.validFrom, until: key.validUntil })),
    ]),
  ];
  const windows = declared.map((item) => {
    if (assessmentMillis === null) return { ...item, state: "unknown", remainingSeconds: null };
    const end = Date.parse(item.until);
    const state = assessmentMillis < Date.parse(item.from) ? "not_yet_valid"
      : assessmentMillis >= end ? "expired" : "within_window";
    // Round down to whole seconds so the report never overstates remaining validity.
    return { ...item, state, remainingSeconds: Math.max(0, Math.floor((end - assessmentMillis) / 1_000)) };
  }).sort((a, b) => {
    // Validated timestamps are fixed-width UTC strings with milliseconds.
    if (a.until !== b.until) return a.until < b.until ? -1 : 1;
    const left = `${a.kind}:${a.id}`, right = `${b.kind}:${b.id}`;
    return left < right ? -1 : left > right ? 1 : 0;
  });
  return { format: "MandateBoundValidityWindows/v1" as const, ...boundary, windows,
    findings: report.findings.map(({ code, path }) => ({ code, path })),
    note: "Windows include their start and exclude their end. Membership grants no legal authority or trust promotion." };
}

/** Repeated declared content is visible even when supplied bytes fail verification. */
export function findCaseContentReuse(input: CaseAssessmentInput) {
  const { report, boundary } = evidenceContext(input);
  const inventory = inventoryFromReport(input, report);
  const byDigest = new Map<string, typeof inventory.records>();
  for (const record of inventory.records) {
    const group = byDigest.get(record.expectedDigest) ?? [];
    group.push(record);
    byDigest.set(record.expectedDigest, group);
  }
  const groups = [...byDigest.entries()].filter(([, records]) => records.length > 1).map(([digest, records]) => ({
    digest, sourceIds: [...new Set(records.map((item) => item.sourceId))].sort(),
    allSuppliedMatch: records.every((item) => item.matches), records,
  })).sort((a, b) => a.digest < b.digest ? -1 : 1);
  return { format: "MandateBoundContentReuse/v1" as const, ...boundary, groups,
    note: "Shared declared hashes identify content reuse, not independent corroboration, fraud, or source truth." };
}

/** Coordinate collection across cases without treating their coverage policies as interchangeable. */
export function findBatchCollectionBottlenecks(inputs: readonly NamedCaseAssessment[]) {
  const batch = assessCases(inputs);
  const byId = new Map(inputs.map((item) => [item.id, item]));
  // Each assessed contract has at most one requirement per source and
  // event class. Visiting unique case IDs in order also orders every group.
  const ordered = [...batch.cases].sort((a, b) => a.id < b.id ? -1 : 1);
  const rows = ordered.flatMap(({ id, report }) => {
    if (report.casePackDigest === undefined) return [];
    const pack = byId.get(id)?.casePack as MandateBoundCasePack;
    const status = new Map(report.coverage.map((item) => [item.requirementId, item]));
    return pack.coverageContract.requirements.flatMap((item) => {
      const requirement = status.get(item.requirementId);
      return requirement?.status === "satisfied" || requirement?.status === "not_applicable" ? [] : [{
        caseId: id, sourceId: item.sourceId, eventClass: item.eventClass, requirementId: item.requirementId,
        status: requirement?.status ?? "unknown", matchedEnvelopes: requirement?.matchedEnvelopes ?? 0,
        windowStart: item.windowStart, windowEnd: item.windowEnd, mediaTypes: [...item.mediaTypes],
        minEnvelopes: item.minEnvelopes, coverageContractDigest: pack.coverageContract.contractDigest,
      }];
    });
  });
  const grouped = new Map<string, typeof rows>();
  for (const row of rows) {
    const key = JSON.stringify([row.sourceId, row.eventClass]);
    const group = grouped.get(key) ?? [];
    group.push(row);
    grouped.set(key, group);
  }
  function commonCapture(requirements: typeof rows) {
    // Nonempty group. Validated UTC timestamps sort chronologically and endpoints are inclusive.
    let { windowStart: start, windowEnd: end, mediaTypes } = requirements[0]!;
    for (const row of requirements) {
      if (row.windowStart > start) start = row.windowStart;
      if (row.windowEnd < end) end = row.windowEnd;
      mediaTypes = mediaTypes.filter(type => row.mediaTypes.includes(type));
    }
    return { window: start <= end ? { start, end } : null, mediaTypes,
      requiresSeparateSearches: start > end || mediaTypes.length === 0 };
  }
  // Every nonempty intersection includes its latest start. At each such
  // instant count cases by format. Earliest start then lexical format break ties.
  function largestSharedSearch(requirements: typeof rows) {
    let best: typeof rows = [];
    let mediaType = "";
    for (const start of [...new Set(requirements.map(row => row.windowStart))].sort()) {
      const byFormat = new Map<string, typeof rows>();
      for (const row of requirements) {
        if (row.windowStart > start || row.windowEnd < start) continue;
        for (const type of new Set(row.mediaTypes)) {
          const matches = byFormat.get(type) ?? [];
          matches.push(row);
          byFormat.set(type, matches);
        }
      }
      for (const type of [...byFormat.keys()].sort()) {
        const matches = byFormat.get(type)!;
        if (matches.length > best.length) {
          best = matches;
          mediaType = type;
        }
      }
    }
    if (best.length < 2) return null;
    const caseIds = best.map(row => row.caseId);
    return { window: commonCapture(best).window, mediaType, caseIds,
      remainingCaseIds: requirements.map(row => row.caseId).filter(id => !caseIds.includes(id)) };
  }
  // Reuse the first search, then repeat on unassigned cases only. Once
  // no pair shares filters, preserve each remaining case as a separate task.
  function searchPlan(requirements: typeof rows, first: ReturnType<typeof largestSharedSearch>) {
    function task(items: typeof rows) {
      const { window, mediaTypes } = commonCapture(items);
      return { caseIds: items.map(item => item.caseId), window, mediaTypes };
    }
    const plan = [];
    let remaining = requirements;
    let search = first;
    while (search) {
      const ids = new Set(search.caseIds);
      plan.push(task(remaining.filter(item => ids.has(item.caseId))));
      remaining = remaining.filter(item => !ids.has(item.caseId));
      search = largestSharedSearch(remaining);
    }
    return [...plan, ...remaining.map(item => task([item]))];
  }
  // With a common format, any search covering the earliest-ending interval
  // can move to its end without losing another interval it already covers.
  // Remove every interval at that instant and repeat on the untouched cases.
  function minimumSearchPlan(requirements: typeof rows) {
    const tasks = [];
    let remaining = requirements;
    while (remaining.length) {
      const end = remaining.reduce((first, row) => row.windowEnd < first ? row.windowEnd : first, remaining[0]!.windowEnd);
      const together = remaining.filter(row => row.windowStart <= end);
      const { window, mediaTypes } = commonCapture(together);
      tasks.push({ caseIds: together.map(row => row.caseId), window, mediaTypes });
      remaining = remaining.filter(row => row.windowStart > end);
    }
    return tasks;
  }
  const bottlenecks = [...grouped.entries()].sort(([a], [b]) => a < b ? -1 : 1).map(([, requirements]) => {
    const shared = commonCapture(requirements);
    const first = shared.requiresSeparateSearches ? largestSharedSearch(requirements) : null;
    const caseIds = requirements.map(item => item.caseId);
    return { sourceId: requirements[0]?.sourceId, eventClass: requirements[0]?.eventClass,
      caseIds, requirements, commonCapture: shared, largestSharedSearch: first,
      minimumSearchPlan: shared.mediaTypes.length ? minimumSearchPlan(requirements) : null,
      searchPlan: shared.requiresSeparateSearches ? searchPlan(requirements, first)
        : [{ caseIds, window: shared.window, mediaTypes: shared.mediaTypes }] };
  });
  return { format: "MandateBoundCollectionBottlenecks/v1" as const, valid: batch.valid,
    legalEffect: "not-determined" as const, globalCompleteness: "not-established" as const,
    bottlenecks, unassessableCaseIds: ordered.filter(({ report }) => report.casePackDigest === undefined).map(({ id }) => id),
    cases: ordered.map(({ id, report }) => ({ id, valid: report.valid, casePackDigest: report.casePackDigest ?? null,
      assessedAt: report.assessedAt })),
    note: "Groups coordinate collection only. Each requirement keeps its case and coverage contract; source IDs are caller-scoped." };
}

/** Prioritize the largest disjoint requirement groups within the existing search plans. */
export function budgetCollectionSearches(report: ReturnType<typeof findBatchCollectionBottlenecks>, limit: number) {
  if (!Number.isSafeInteger(limit) || limit < 0) throw new RangeError("Expected a nonnegative search limit.");
  const searches = report.bottlenecks.flatMap(group =>
    (group.minimumSearchPlan ?? group.searchPlan).map(task => ({
      sourceId: group.sourceId, eventClass: group.eventClass, ...task,
    })));
  // Stable ties retain source, event and plan order. Every listed requirement
  // occurs once, so addition counts requirements even for cases in multiple groups.
  searches.sort((a, b) => b.caseIds.length - a.caseIds.length);
  const selected = searches.slice(0, limit);
  const pending = new Set(searches.slice(limit).flatMap(task => task.caseIds));
  const covered = new Set(selected.flatMap(task => task.caseIds));
  return { limit, selected, remainingSearches: searches.length - selected.length,
    plannedRequirements: selected.reduce((sum, task) => sum + task.caseIds.length, 0),
    allListedRequirementsPlanned: [...covered].filter(id => !pending.has(id)).sort(),
    remainingCaseIds: [...pending].sort() };
}

/** Keep collection windows attached to individual requirements even when source labels coincide. */
export function renderCollectionBottlenecksCsv(report: ReturnType<typeof findBatchCollectionBottlenecks>): string {
  const cases = new Map(report.cases.map((item) => [item.id, item]));
  const rows: (string | number)[][] = [[
    "caseId", "casePackDigest", "assessedAt", "verification", "kind", "sourceId", "eventClass",
    "requirementId", "status", "matchedEnvelopes", "minEnvelopes", "windowStart", "windowEnd",
    "mediaTypes", "coverageContractDigest", "legalEffect", "globalCompleteness",
  ]];
  const listed = new Set<string>();
  const metadata = (item: typeof report.cases[number]) => [
    item.id, item.casePackDigest ?? "unavailable", item.assessedAt, item.valid ? "valid" : "not valid",
  ];
  for (const group of report.bottlenecks) {
    for (const task of group.requirements) {
      listed.add(task.caseId);
      rows.push([...metadata(cases.get(task.caseId)!), "requirement", task.sourceId, task.eventClass,
        task.requirementId, task.status, task.matchedEnvelopes, task.minEnvelopes, task.windowStart, task.windowEnd,
        JSON.stringify(task.mediaTypes), task.coverageContractDigest, report.legalEffect, report.globalCompleteness]);
    }
  }
  for (const item of report.cases) {
    if (listed.has(item.id)) continue;
    rows.push([...metadata(item), item.casePackDigest === null ? "unassessable" : "no_unmet_requirement_reported",
      "", "", "", "", "", "", "", "", "", "", report.legalEffect, report.globalCompleteness]);
  }
  return `${rows.map((row) => row.map(csvCell).join(",")).join("\r\n")}\r\n`;
}

/** Group verifier identities, not diagnostic text, for recurring issue investigation. */
export function summarizeBatchFindings(inputs: readonly NamedCaseAssessment[]) {
  const batch = assessCases(inputs);
  // A case may contribute more than once. Visiting cases in ID order keeps
  // every group's count map in report order, even when an entry is updated.
  const ordered = [...batch.cases].sort((a, b) => a.id < b.id ? -1 : 1);
  const groups = new Map<string, { code: string; path: string; occurrences: number; counts: Map<string, number> }>();
  for (const { id, report } of ordered) {
    for (const { code, path } of report.findings) {
      const key = JSON.stringify([code, path]);
      const group = groups.get(key) ?? { code, path, occurrences: 0, counts: new Map<string, number>() };
      group.occurrences++;
      group.counts.set(id, (group.counts.get(id) ?? 0) + 1);
      groups.set(key, group);
    }
  }
  const findings = [...groups.entries()].sort(([keyA, a], [keyB, b]) =>
    b.counts.size - a.counts.size || b.occurrences - a.occurrences || (keyA < keyB ? -1 : 1)
  ).map(([, { code, path, counts, occurrences }]) => ({ code, path, caseCount: counts.size, occurrences,
    cases: [...counts.entries()].map(([id, count]) => ({ id, count })),
  }));
  return { format: "MandateBoundBatchFindings/v1" as const, valid: batch.valid,
    legalEffect: "not-determined" as const, sourceTruth: "unknown" as const, findings,
    cases: ordered.map(({ id, report }) => ({ id, valid: report.valid, assessedAt: report.assessedAt,
      casePackDigest: report.casePackDigest ?? null, findingCount: report.findings.length })),
    note: "Frequency prioritizes investigation only. Matching issue identities do not establish a common cause." };
}

function rawEvidenceChanges(context: ReturnType<typeof compareAnchorMetadata>) {
  const before = new Map(context.old.rawEvidence.map(row => [row.referenceId, row]));
  const after = new Map(context.current.rawEvidence.map(row => [row.referenceId, row]));
  return [...new Set([...before.keys(), ...after.keys()])].sort().flatMap(referenceId => {
    const previous = before.get(referenceId);
    const next = after.get(referenceId);
    if (previous && next && previous.digest === next.digest && previous.byteLength === next.byteLength) return [];
    return [{ referenceId, change: !previous ? "added" as const : !next ? "removed" as const : "replaced" as const,
      before: previous ? { digest: previous.digest, byteLength: previous.byteLength } : null,
      after: next ? { digest: next.digest, byteLength: next.byteLength } : null }];
  });
}

/** Match caller-owned case IDs and preserve omissions instead of treating them as resolved. */
export function compareCaseBatches(before: readonly NamedCaseAssessment[], after: readonly NamedCaseAssessment[]) {
  const left = assessCases(before);
  const right = assessCases(after);
  // assessCases preserves input order. Reuse only this invocation's verified
  // reports; two cases with the same bytes may have different anchors.
  const old = new Map(left.cases.map(({ id, report }, i) => [id, { report, anchors: before[i]!.anchors }]));
  const current = new Map(right.cases.map(({ id, report }, i) => [id, { report, anchors: after[i]!.anchors }]));
  const cases = [...new Set([...old.keys(), ...current.keys()])].sort().map((id) => {
    const previous = old.get(id);
    const next = current.get(id);
    const assessment = previous && next
      ? compareAssessmentReports(previous.report, previous.anchors, next.report, next.anchors) : null;
    const context = previous && next ? compareAnchorMetadata(previous.anchors, next.anchors) : null;
    // Retained cases already carry both snapshots in their comparison.
    const single = previous && next ? undefined : (previous ?? next)?.report;
    return { id, change: previous === undefined ? "added" : next === undefined ? "removed" : "retained",
      beforeValid: previous?.report.valid ?? null,
      afterValid: next?.report.valid ?? null,
      comparable: assessment?.comparable ?? null, regression: next === undefined || assessment?.hasRegression === true,
      ...(single ? { snapshot: { assessedAt: single.assessedAt, casePackDigest: single.casePackDigest ?? null } } : {}),
      coverageChanges: previous && next && assessment?.comparable
        ? coverageChanges(previous.report, next.report) : null,
      envelopeChanges: previous && next && assessment?.comparable
        ? envelopeChanges(previous.report, next.report) : null,
      findingChanges: previous && next && assessment?.comparable
        ? findingChanges(previous.report, next.report) : null,
      rawEvidenceChanges: context && assessment?.comparable ? rawEvidenceChanges(context) : null,
      contextChanges: context?.changes ?? [], assessment };
  });
  const hasRegression = cases.some((item) => item.regression);
  const hasCoverageRegression = cases.some((item) => item.coverageChanges?.some((change) => change.regression));
  const hasEnvelopeRegression = cases.some((item) => item.envelopeChanges?.some((change) => change.regression));
  const hasContextDrift = cases.some((item) => item.contextChanges.length > 0);
  const comparable = cases.some((item) => item.change === "retained")
    && cases.every((item) => item.comparable !== false);
  return { format: "MandateBoundBatchComparison/v1" as const, valid: right.valid, beforeValid: left.valid,
    legalEffect: "not-determined" as const, sourceTruth: "unknown" as const,
    comparable, hasRegression, hasCoverageRegression, hasEnvelopeRegression, hasContextDrift,
    needsReview: !right.valid || !comparable || hasRegression || hasContextDrift, cases,
    note: "Removed cases require review, not closure. Comparisons use aggregate assurance; targeted evidence diffs remain available." };
}
