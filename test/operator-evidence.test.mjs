import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { Readable, Writable } from "node:stream";
import test from "node:test";
import { runCli } from "../dist/cli.js";
import { operatorFixture } from "./fixtures/operator-fixture.mjs";
import * as sdk from "../dist/index.js";

function input(fixture = operatorFixture()) {
  return { casePack: fixture.pack, anchors: fixture.anchors };
}

function repack(value, changes) {
  const { casePackDigest: _ignored, ...material } = value.casePack;
  return { ...value, casePack: sdk.createMandateBoundCasePack({ ...material, ...changes }) };
}

function envelope(item, changes) {
  const { envelopeDigest: _ignored, ...material } = item;
  return sdk.sealProtocolEvidenceEnvelope({ ...material, ...changes });
}

function jsonInput(value) {
  return JSON.parse(JSON.stringify(value, (_key, item) => item instanceof Uint8Array ? { data: [...item] } : item),
    (_key, item) => item?.referenceId && item.bytes?.data
      ? { referenceId: item.referenceId, bytesBase64: Buffer.from(item.bytes.data).toString("base64") } : item);
}

async function cli(action, value, ...options) {
  let output = "";
  const code = await runCli(["operator", action, ...options], { stdin: Readable.from([JSON.stringify(jsonInput(value))]),
    stdout: new Writable({ write(chunk, _encoding, next) { output += chunk; next(); } }),
    stderr: new Writable({ write(_chunk, _encoding, next) { next(); } }) });
  return { code, body: JSON.parse(output) };
}

test("collection plan requests missing bytes once and rejects conflicting descriptors", async () => {
  const value = input();
  assert.equal(typeof sdk.planCaseCollection, "function");
  const ready = sdk.planCaseCollection(value);
  assert.equal(ready.requests.length, 2);
  assert.ok(ready.requests.every((item) => item.status === "supplied"));
  assert.equal(ready.needsCollection, false);
  const missing = { ...value, anchors: { ...value.anchors, rawEvidence: [] } };
  assert.ok(sdk.planCaseCollection(missing).requests.every((item) => item.status === "missing"));
  assert.equal((await cli("collect", missing)).code, 3);
  assert.equal((await cli("collect", value)).code, 0);
  assert.deepEqual(sdk.planCaseCollection({ ...value, casePack: null }).requests, []);
  const wrong = { ...value, anchors: { ...value.anchors, rawEvidence: [{ referenceId: "raw.alpha", bytes: new Uint8Array([0]) }] } };
  assert.equal(sdk.planCaseCollection(wrong).requests[0].status, "mismatched");
  assert.throws(() => sdk.planCaseCollection({ ...value, anchors: { ...value.anchors, rawEvidence: [value.anchors.rawEvidence[0], value.anchors.rawEvidence[0]] } }));
  const { contextDigest: _ignored, ...delegation } = value.casePack.delegationContext;
  const descriptor = value.casePack.protocolEvidence[0].rawEvidence;
  const shared = repack(value, { delegationContext: sdk.sealDelegationContext({ ...delegation,
    evidenceReferences: [{ digest: descriptor.digest, reference: descriptor.reference }] }) });
  assert.equal(sdk.planCaseCollection(shared).requests[0].consumers.length, 2);
  const conflicting = repack(value, { delegationContext: sdk.sealDelegationContext({ ...delegation,
    evidenceReferences: [{ digest: "sha256:" + "0".repeat(64), reference: { ...descriptor.reference, value: "urn:sha256:" + "0".repeat(64) } }] }) });
  assert.equal(sdk.planCaseCollection(conflicting).requests[0].status, "conflicting");
  const discovery = sdk.sealExternalTrustSnapshot({ format: "MandateBoundExternalTrustSnapshot/v1",
    snapshotId: "snapshot.one", issuedAt: value.anchors.asOf, expiresAt: "2027-07-23T00:00:00.000Z",
    trustEffect: "discovery_only", nativeTrustPromotion: "forbidden", keys: [],
    discoveryMaterials: [{ materialId: "discovery.one", mediaType: "application/json", rawEvidence: descriptor }] });
  const discovered = repack(value, { externalTrustSnapshot: discovery });
  assert.equal(sdk.planCaseCollection(discovered).requests[0].consumers.some((item) => item.kind === "discovery"), true);
});

test("collection groups shared references once and orders consumers independently of envelope order", async () => {
  const value = input();
  const [alpha, beta] = value.casePack.protocolEvidence;
  const items = Array.from({ length: 32 }, (_, i) => ({
    materialId: "item." + i, mediaType: "application/json", rawEvidence: alpha.rawEvidence,
  }));
  function collect(protocolEvidence, discoveryMaterials) {
    const snapshot = sdk.sealExternalTrustSnapshot({ format: "MandateBoundExternalTrustSnapshot/v1",
      snapshotId: "snapshot.shared", issuedAt: value.anchors.asOf, expiresAt: "2027-07-23T00:00:00.000Z",
      trustEffect: "discovery_only", nativeTrustPromotion: "forbidden", keys: [], discoveryMaterials });
    const packed = repack(value, { protocolEvidence, externalTrustSnapshot: snapshot });
    return cli("collect", { ...packed, anchors: { ...packed.anchors, externalTrustSnapshotDigest: snapshot.snapshotDigest } });
  }
  const forward = await collect([alpha, beta], items);
  const reverse = await collect([beta, alpha], [...items].reverse());
  assert.equal(forward.code, 0);
  assert.equal(reverse.code, 0);
  const requests = forward.body.result.requests;
  assert.deepEqual(requests, reverse.body.result.requests);
  assert.deepEqual(requests.map(item => item.referenceId), ["raw.alpha", "raw.beta"]);
  assert.deepEqual(requests[0].consumers, [
    ...items.map(item => item.materialId).sort().map(id => ({ kind: "discovery", id })),
    { kind: "protocol", id: alpha.envelopeId },
  ]);
  assert.deepEqual(requests[1].consumers, [{ kind: "protocol", id: beta.envelopeId }]);
  assert.ok(requests.every(item => item.status === "supplied"));
});

test("source rollup retains missing declared sources and never counts invalid envelopes as eligible", async () => {
  const value = input();
  assert.equal(typeof sdk.summarizeCaseSources, "function");
  const missing = repack(value, { protocolEvidence: value.casePack.protocolEvidence.slice(1) });
  const report = sdk.summarizeCaseSources(missing);
  assert.equal(report.sources[0].sourceId, "source.alpha");
  assert.equal(report.sources[0].envelopes, 0);
  assert.equal(report.sources[0].requirements[0].status, "missing");
  const invalid = sdk.summarizeCaseSources({ ...value, anchors: { ...value.anchors, rawEvidence: [] } });
  assert.ok(invalid.sources.every((item) => item.eligibleEnvelopes === 0));
  assert.deepEqual(sdk.summarizeCaseSources({ ...value, casePack: null }).sources, []);
  assert.equal((await cli("sources", value)).code, 0);
  assert.equal((await cli("sources", missing)).code, 3);
});

test("source rollup groups multiple requirements and keeps undeclared evidence in source order", async () => {
  const value = input();
  const { contractDigest: _ignored, ...contract } = value.casePack.coverageContract;
  const [alpha, beta] = value.casePack.protocolEvidence;
  const coverageContract = sdk.sealEvidenceCoverageContract({ ...contract,
    requirements: contract.requirements.map(item => ({ ...item, sourceId: alpha.sourceId })).reverse(),
  });
  const changed = repack(value, { coverageContract, protocolEvidence: [beta, alpha] });
  const result = await cli("sources", { ...changed, anchors: {
    ...changed.anchors, coverageContractDigest: coverageContract.contractDigest,
  } });
  assert.equal(result.code, 3);
  const rows = result.body.result.sources;
  assert.deepEqual(rows.map(row => [row.sourceId, row.envelopes, row.eligibleEnvelopes]), [
    ["source.alpha", 1, 1], ["source.beta", 1, 0],
  ]);
  assert.deepEqual(rows[0].requirements.map(item => [item.requirementId, item.status, item.matchedEnvelopes]),
    [["requirement.alpha", "satisfied", 1], ["requirement.beta", "missing", 0]]);
  assert.deepEqual(rows[1].requirements, []);
});

test("capture timeline orders instants, preserves ties, and flags future captures", async () => {
  const value = input();
  assert.equal(typeof sdk.createCaseCaptureTimeline, "function");
  const changed = repack(value, { protocolEvidence: [
    envelope(value.casePack.protocolEvidence[0], { capturedAt: "2026-07-24T00:00:00.000Z" }),
    value.casePack.protocolEvidence[1],
  ] });
  const report = sdk.createCaseCaptureTimeline(changed);
  assert.deepEqual(report.events.map((item) => item.envelopeId), ["envelope.beta", "envelope.alpha"]);
  assert.equal(report.events[1].afterAssessment, true);
  assert.equal(report.events[1].evidenceEligible, false);
  assert.equal(report.events[0].afterAssessment, false);
  const reverse = repack(value, { protocolEvidence: [...value.casePack.protocolEvidence].reverse() });
  assert.deepEqual(sdk.createCaseCaptureTimeline(value).events, sdk.createCaseCaptureTimeline(reverse).events);
  assert.deepEqual(sdk.createCaseCaptureTimeline({ ...value, casePack: null }).events, []);
  assert.equal((await cli("timeline", value)).code, 0);
  assert.equal((await cli("timeline", changed)).code, 3);
});

test("timeline explains capture filters separately from eligibility and assessment time", async () => {
  const value = input();
  const [alpha, beta] = value.casePack.protocolEvidence;
  const match = { requirementId: "requirement.alpha", timing: "within_window",
    outsideByMilliseconds: 0, mediaTypeAccepted: true };
  for (const [changes, expected, code] of [
    [{ capturedAt: "2026-07-22T00:00:00.000Z" }, match, 0],
    [{ capturedAt: "2026-07-22T23:59:59.999Z" }, match, 0],
    [{ capturedAt: value.anchors.asOf }, { ...match, timing: "after_window", outsideByMilliseconds: 1 }, 3],
    [{ capturedAt: "2026-07-21T23:59:58.750Z", mediaType: "text/plain" },
      { ...match, timing: "before_window", outsideByMilliseconds: 1250, mediaTypeAccepted: false }, 3],
    [{ mediaType: "text/plain" }, { ...match, mediaTypeAccepted: false }, 3],
    [{ eventClass: beta.eventClass }, null, 3],
    [{ upstreamValid: false }, match, 3],
  ]) {
    const item = envelope(alpha, changes);
    const result = await cli("timeline", repack(value, { protocolEvidence: [beta, item] }));
    const row = result.body.result.events.find((event) => event.envelopeId === alpha.envelopeId);
    assert.equal(result.code, code);
    assert.deepEqual(row.coverageFilter, expected);
    assert.equal(row.mediaType, item.mediaType);
    assert.equal(row.afterAssessment, false);
    assert.equal(row.evidenceEligible, code === 0);
  }
});

test("timeline orders adjacent milliseconds across midnight and breaks ties by envelope ID", async () => {
  const value = input();
  const [alpha, beta] = value.casePack.protocolEvidence;
  const midnight = "2026-07-23T00:00:00.000Z";
  for (const [instant, expected] of [
    ["2026-07-22T23:59:59.999Z", [["envelope.beta", false], ["envelope.alpha", false]]],
    [midnight, [["envelope.alpha", false], ["envelope.beta", false]]],
    ["2026-07-23T00:00:00.001Z", [["envelope.alpha", false], ["envelope.beta", true]]],
  ]) {
    const first = envelope(alpha, { capturedAt: midnight });
    const second = envelope(beta, { capturedAt: instant });
    for (const protocolEvidence of [[first, second], [second, first]]) {
      const { body } = await cli("timeline", repack(value, { protocolEvidence }));
      assert.deepEqual(body.result.events.map(({ envelopeId, afterAssessment }) => [envelopeId, afterAssessment]), expected);
    }
  }
});

test("mapping lineage locates native artifacts, broken digests and unreferenced entries", async () => {
  const value = input();
  assert.equal(typeof sdk.traceCaseMappings, "function");
  const report = sdk.traceCaseMappings(value);
  assert.ok(report.links.every((item) => item.digestMatches));
  assert.ok(report.unreferencedPaths.length > 0);
  assert.ok(report.links.every((item) => item.mapperId === "mandatebound.test-mapper"));
  const original = value.casePack.protocolEvidence[0];
  const { traceDigest: _ignored, ...mapping } = original.mapping;
  const changed = repack(value, { protocolEvidence: [envelope(original, { mapping: sdk.sealDeterministicMappingTrace({
    ...mapping, outputArtifacts: [{ ...mapping.outputArtifacts[0], digest: "sha256:" + "0".repeat(64) }],
  }) }), value.casePack.protocolEvidence[1]] });
  assert.equal(sdk.traceCaseMappings(changed).links[0].digestMatches, false);
  assert.equal(sdk.traceCaseMappings(changed).valid, false);
  assert.deepEqual(sdk.traceCaseMappings({ ...value, casePack: null }).links, []);
  assert.equal((await cli("lineage", value)).code, 0);
  assert.equal((await cli("lineage", changed)).code, 3);
});

test("checkpoint inventory exposes declared gaps and dangling inclusion references without implying verification", async () => {
  const value = input();
  assert.equal(typeof sdk.inspectCaseCheckpoints, "function");
  const checkpoint = sdk.sealSourceCheckpoint({ format: "MandateBoundSourceCheckpoint/v1",
    checkpointId: "checkpoint.one", sourceId: "source.alpha", epoch: "epoch.one",
    issuedAt: "2026-07-22T12:01:00.000Z", windowStart: "2026-07-22T12:00:00.000Z",
    windowEnd: "2026-07-22T12:00:00.000Z", firstSequence: 0, lastSequence: 2,
    eventCount: 3, merkleRoot: sdk.computeSourceEvidenceLeaf(value.casePack.protocolEvidence[0], 0),
    declaredGaps: [{ fromSequence: 1, toSequence: 1, reasonCode: "capture.missed" }] });
  const inclusion = { checkpointId: checkpoint.checkpointId, sequence: 0, leafIndex: 0, treeSize: 3, auditPath: [] };
  const changed = repack(value, { sourceCheckpoints: [checkpoint], protocolEvidence: [
    envelope(value.casePack.protocolEvidence[0], { checkpointInclusion: inclusion }), value.casePack.protocolEvidence[1],
  ] });
  const report = sdk.inspectCaseCheckpoints(changed);
  assert.equal(report.checkpoints.length, 1, JSON.stringify(sdk.createCaseReport(changed.casePack, changed.anchors).findings));
  assert.equal(report.checkpoints[0].declaredGaps[0].reasonCode, "capture.missed");
  assert.equal(report.checkpoints[0].proofCount, 0);
  assert.equal(report.checkpoints[0].inclusions[0].envelopeId, "envelope.alpha");
  const [alpha, beta] = value.casePack.protocolEvidence;
  const shared = repack(changed, { protocolEvidence: [
    envelope(beta, { checkpointInclusion: { ...inclusion, sequence: 2, leafIndex: 2 } }),
    envelope(alpha, { checkpointInclusion: inclusion }),
  ] });
  const grouped = sdk.inspectCaseCheckpoints(shared);
  assert.deepEqual(grouped.checkpoints[0].inclusions.map(item => item.envelopeId),
    [alpha.envelopeId, beta.envelopeId]);
  assert.deepEqual(grouped.missingCheckpointReferences, []);
  const absent = sdk.inspectCaseCheckpoints(repack(shared, { sourceCheckpoints: [] }));
  assert.deepEqual(absent.missingCheckpointReferences, grouped.checkpoints[0].inclusions);
  const empty = repack(changed, { protocolEvidence: value.casePack.protocolEvidence });
  assert.deepEqual(sdk.inspectCaseCheckpoints(empty).checkpoints[0].inclusions, []);
  const dangling = repack(changed, { sourceCheckpoints: [] });
  assert.equal(sdk.inspectCaseCheckpoints(dangling).missingCheckpointReferences[0].checkpointId, "checkpoint.one");
  assert.equal(report.globalCompleteness, "not-established");
  assert.deepEqual(sdk.inspectCaseCheckpoints({ ...value, casePack: null }).checkpoints, []);
  assert.equal((await cli("checkpoints", value)).code, 0);
  assert.equal((await cli("checkpoints", dangling)).code, 0); // This fixture does not require checkpoints.
  assert.equal((await cli("checkpoints", { ...value, casePack: null })).code, 3);
});

test("validity windows use explicit time and exclusive expiry without granting authority", async () => {
  const value = input();
  assert.equal(typeof sdk.inspectCaseValidityWindows, "function");
  const current = sdk.inspectCaseValidityWindows(value);
  assert.ok(current.windows.every((item) => item.state === "within_window"));
  const atEnd = { ...value, anchors: { ...value.anchors, asOf: value.casePack.coverageContract.validUntil } };
  assert.ok(sdk.inspectCaseValidityWindows(atEnd).windows.every((item) => item.state === "expired" && item.remainingSeconds === 0));
  const early = { ...value, anchors: { ...value.anchors, asOf: "2026-07-21T00:00:00.000Z" } };
  assert.ok(sdk.inspectCaseValidityWindows(early).windows.every((item) => item.state === "not_yet_valid"));
  const start = { ...value, anchors: { ...value.anchors, asOf: value.casePack.coverageContract.validFrom } };
  assert.ok(sdk.inspectCaseValidityWindows(start).windows.every((item) => item.state === "within_window"));
  assert.deepEqual(sdk.inspectCaseValidityWindows({ ...value, casePack: null }).windows, []);
  assert.equal((await cli("windows", value)).code, 0);
  assert.equal((await cli("windows", atEnd)).code, 3);
});

test("content reuse groups repeated bytes across distinct references without claiming corroboration", async () => {
  const value = input();
  assert.equal(typeof sdk.findCaseContentReuse, "function");
  assert.deepEqual(sdk.findCaseContentReuse(value).groups, []);
  const first = value.casePack.protocolEvidence[0];
  const second = envelope(first, { envelopeId: "envelope.beta", sourceId: "source.beta", eventClass: "execution",
    rawEvidence: { ...first.rawEvidence, reference: { ...first.rawEvidence.reference, referenceId: "raw.shared" } } });
  const reused = repack(value, { protocolEvidence: [first, second] });
  const report = sdk.findCaseContentReuse(reused);
  assert.equal(report.groups.length, 1);
  assert.deepEqual(report.groups[0].sourceIds, ["source.alpha", "source.beta"]);
  assert.equal(report.groups[0].records.length, 2);
  assert.equal(report.groups[0].allSuppliedMatch, false);
  assert.equal(report.sourceTruth, "unknown");
  assert.deepEqual((await cli("reuse", reused)).body.result, report);
  const absent = { ...reused, anchors: { ...reused.anchors, rawEvidence: [] } };
  const missing = await cli("reuse", absent);
  assert.equal(missing.code, 3);
  assert.equal(missing.body.result.valid, false);
  assert.equal(missing.body.result.casePackDigest, report.casePackDigest);
  assert.ok(missing.body.result.groups[0].records.every(item => !item.supplied && !item.matches));
  assert.equal((await cli("reuse", value)).code, 0);
  assert.deepEqual(sdk.findCaseContentReuse({ ...value, casePack: null }).groups, []);
});

test("batch bottlenecks group unmet source requirements and preserve unassessable cases", async () => {
  const value = input();
  assert.equal(typeof sdk.findBatchCollectionBottlenecks, "function");
  const missing = repack(value, { protocolEvidence: value.casePack.protocolEvidence.slice(1) });
  const cases = [{ id: "two", ...missing }, { id: "one", ...missing }, { id: "ready", ...value }, { id: "invalid", ...value, casePack: null }];
  const report = sdk.findBatchCollectionBottlenecks(cases);
  assert.equal(report.bottlenecks.length, 1);
  assert.deepEqual(report.bottlenecks[0].caseIds, ["one", "two"]);
  assert.deepEqual(report.unassessableCaseIds, ["invalid"]);
  assert.equal(report.cases.length, 4);
  assert.deepEqual(report, sdk.findBatchCollectionBottlenecks([...cases].reverse()));
  assert.throws(() => sdk.findBatchCollectionBottlenecks([]));
  assert.throws(() => sdk.findBatchCollectionBottlenecks([cases[0], cases[0]]));
  assert.equal((await cli("bottlenecks", { cases })).code, 3);
  assert.equal((await cli("bottlenecks", { cases: [{ id: "ready", ...value }] })).code, 0);
});

test("bottleneck rows follow case order across selectors and preserve caller order", async () => {
  const value = input();
  const { contractDigest: _ignored, ...contract } = value.casePack.coverageContract;
  const requirements = ["source.z", "source.a", "source.a"].map((sourceId, index) => ({
    ...contract.requirements[0], requirementId: "task." + index, sourceId, eventClass: index === 2 ? "b" : "a",
  }));
  const coverageContract = sdk.sealEvidenceCoverageContract({ ...contract, requirements });
  const missing = repack(value, { coverageContract });
  const ids = ["case:2", "case", "case.1", "case:10"];
  const cases = ids.map(id => ({ id, ...missing,
    anchors: { ...value.anchors, coverageContractDigest: coverageContract.contractDigest } }));
  const report = sdk.findBatchCollectionBottlenecks(cases);
  const expected = ["case", "case.1", "case:10", "case:2"];
  assert.deepEqual(cases.map(item => item.id), ids);
  assert.deepEqual(report.cases.map(item => item.id), expected);
  assert.deepEqual(report.bottlenecks.map(item => [item.sourceId, item.eventClass]),
    [["source.a", "a"], ["source.a", "b"], ["source.z", "a"]]);
  for (const group of report.bottlenecks) {
    assert.deepEqual(group.caseIds, expected);
    assert.deepEqual(group.requirements.map(item => item.caseId), expected);
  }
  const reverse = await cli("bottlenecks", { cases: [...cases].reverse() });
  assert.equal(reverse.code, 3);
  assert.deepEqual(reverse.body.result, report);
});

test("batch findings aggregate bounded identities and retain cases without findings", async () => {
  const value = input();
  assert.equal(typeof sdk.summarizeBatchFindings, "function");
  const cases = [{ id: "two", ...value, casePack: null }, { id: "one", ...value, casePack: null }, { id: "ready", ...value }];
  const report = sdk.summarizeBatchFindings(cases);
  assert.ok(report.findings.length > 0);
  assert.deepEqual(report.findings[0].cases.map((item) => item.id), ["one", "two"]);
  assert.equal(report.findings[0].caseCount, 2);
  assert.ok(report.findings.every((item) => item.occurrences === item.cases.reduce((sum, row) => sum + row.count, 0)));
  assert.equal(report.cases.length, 3);
  assert.equal(JSON.stringify(report).includes('"message"'), false);
  assert.deepEqual(report, sdk.summarizeBatchFindings([...cases].reverse()));
  assert.throws(() => sdk.summarizeBatchFindings([]));
  assert.throws(() => sdk.summarizeBatchFindings([cases[0], cases[0]]));
  assert.equal((await cli("findings", { cases })).code, 3);
  assert.deepEqual((await cli("findings", { cases: [{ id: "ready", ...value }] })).body.result.findings, []);
});

test("batch findings break frequency ties by identity and order case counts without changing the input", async () => {
  const value = input();
  const ids = ["case:2", "case", "case.1", "case:10"];
  const cases = ids.map((id, index) => {
    const item = structuredClone(value);
    const requirements = item.casePack.coverageContract.requirements;
    requirements.push({ ...requirements[0], sourceId: "source.extra", requirementId: "task.extra" });
    delete requirements[2].windowStart;
    delete requirements[index % 2].windowStart;
    return { id, ...item };
  });
  const report = sdk.summarizeBatchFindings(cases);
  assert.deepEqual(cases.map(item => item.id), ids);
  const ordered = ["case", "case.1", "case:10", "case:2"];
  assert.deepEqual(report.cases.map(item => item.id), ordered);
  const group = (index, members) => ({
    code: "MBCP_COVERAGE_INVALID", path: "$.coverageContract.requirements[" + index + "]",
    caseCount: members.length, occurrences: members.length, cases: members.map(id => ({ id, count: 1 })),
  });
  assert.deepEqual(report.findings, [group(2, ordered), group(0, ["case.1", "case:2"]), group(1, ["case", "case:10"])]);
  const reverse = await cli("findings", { cases: [...cases].reverse() });
  assert.equal(reverse.code, 3);
  assert.deepEqual(reverse.body.result, report);
});

test("anchor comparisons identify the invalid side even when supplied anchors match", async () => {
  const value = input();
  const missing = { ...value, casePack: null };
  const other = repack(value, { casePackId: "casepack.case-002" });
  for (const [before, after, beforeValid, afterValid, sameCase] of [
    [value, value, true, true, true],
    [value, missing, true, false, false],
    [missing, value, false, true, false],
    [missing, missing, false, false, false],
    [value, other, true, true, false],
  ]) {
    const response = await cli("anchor-diff", { before, after });
    assert.equal(response.code, sameCase ? 0 : 3);
    const report = response.body.result;
    assert.equal(report.beforeValid, beforeValid);
    assert.equal(report.afterValid, afterValid);
    assert.equal(report.valid, beforeValid && afterValid);
    assert.equal(report.sameCase, sameCase);
    assert.equal(report.changed, false);
    assert.deepEqual(report.changes, []);
    assert.deepEqual(report.before, report.after);
  }
});

test("single and batch comparisons explain which inputs prevent comparison", async () => {
  const value = input();
  const other = repack(value, { casePackId: "casepack.case-002" });
  const missing = { ...value, casePack: null };
  const pinned = (changes) => ({ ...value, anchors: { ...value.anchors, ...changes } });
  const policy = { coveragePolicyDigest: "sha256:" + "a".repeat(64) };
  const contract = { coverageContractDigest: "sha256:" + "b".repeat(64) };
  for (const [before, after, reason] of [
    [value, other, "Case identifiers differ."],
    [missing, value, "Before case identifier unavailable."],
    [value, missing, "After case identifier unavailable."],
    [missing, missing, "Before case identifier unavailable. After case identifier unavailable."],
    [value, pinned(policy), "Coverage policy digests differ."],
    [value, pinned(contract), "Coverage contract digests differ."],
    [value, pinned({ ...policy, ...contract }), "Coverage policy digests differ. Coverage contract digests differ."],
  ]) {
    const single = await cli("compare", { before, after });
    const batch = await cli("batch-diff", { before: [{ id: "desk", ...before }], after: [{ id: "desk", ...after }] });
    assert.equal(single.code, 3);
    assert.equal(batch.code, 3);
    const result = single.body.result;
    assert.equal(result.reason, reason);
    assert.equal(result.comparable, false);
    assert.equal(result.hasRegression, false);
    assert.deepEqual(result.changes, []);
    assert.deepEqual(batch.body.result.cases[0].assessment, result);
    for (const command of ["coverage-diff", "envelope-diff", "finding-diff"]) {
      const detail = await cli(command, { before, after });
      assert.equal(detail.code, 3);
      assert.equal(detail.body.result.comparable, false);
      assert.equal(detail.body.result.reason, reason);
      assert.equal(detail.body.result.hasRegression, false);
      assert.deepEqual(detail.body.result.changes, []);
    }
  }
  const later = repack(value, { createdAt: "2026-07-23T00:01:00.000Z" });
  const compatible = sdk.compareCaseAssessments(value, later);
  assert.equal(compatible.comparable, true);
  assert.equal(compatible.reason, "Same case identifier and coverage anchors.");
  for (const compare of [sdk.compareCaseCoverage, sdk.compareCaseEnvelopes, sdk.compareCaseFindings]) {
    const detail = compare(value, later);
    assert.equal(detail.comparable, true);
    assert.equal("reason" in detail, false);
  }
});

test("batch revision comparison retains additions, removals, invalid cases and anchor drift", async () => {
  const value = input();
  assert.equal(typeof sdk.compareCaseBatches, "function");
  const before = [{ id: "same", ...value }, { id: "removed", ...value }];
  const after = [{ id: "same", ...value }, { id: "added", ...value }];
  const report = sdk.compareCaseBatches(before, after);
  assert.deepEqual(report.cases.map((item) => [item.id, item.change]), [["added", "added"], ["removed", "removed"], ["same", "retained"]]);
  assert.equal(report.hasRegression, true);
  assert.deepEqual(report, sdk.compareCaseBatches([...before].reverse(), [...after].reverse()));
  const unchanged = [{ id: "same", ...value }];
  assert.equal(sdk.compareCaseBatches(unchanged, unchanged).needsReview, false);
  const unrelated = [{ id: "unrelated", ...value }];
  assert.equal(sdk.compareCaseBatches(unchanged, unrelated).comparable, false);
  assert.equal((await cli("batch-diff", { before: unchanged, after: unrelated })).code, 3);
  const later = [{ id: "same", ...value, anchors: { ...value.anchors, asOf: "2026-07-24T00:00:00.000Z" } }];
  assert.equal(sdk.compareCaseBatches(unchanged, later).hasContextDrift, true);
  const invalid = [{ id: "same", ...value, casePack: null }];
  assert.equal(sdk.compareCaseBatches(invalid, invalid).needsReview, true);
  const missing = [{ id: "same", ...value, anchors: { ...value.anchors, rawEvidence: [] } }];
  assert.equal(sdk.compareCaseBatches(unchanged, missing).hasRegression, true);
  assert.throws(() => sdk.compareCaseBatches([], after));
  assert.throws(() => sdk.compareCaseBatches(before, [after[0], after[0]]));
  assert.equal((await cli("batch-diff", { before, after })).code, 5);
  assert.equal((await cli("batch-diff", { before: unchanged, after: unchanged })).code, 0);
  assert.equal((await cli("batch-diff", { before: unchanged, after: later })).code, 5);
  assert.equal((await cli("batch-diff", { before: invalid, after: invalid })).code, 3);
  assert.equal((await cli("batch-diff", { before, after, extra: true })).code, 3);
});

test("batch comparisons identify replaced gaps even when aggregate assurance is unchanged", async () => {
  const value = input();
  const [alpha, beta] = value.casePack.protocolEvidence;
  const first = repack(value, { protocolEvidence: [alpha] });
  const second = repack(value, { protocolEvidence: [beta] });
  const before = [{ id: "east", ...first }, { id: "west", ...second }, { id: "steady", ...value }];
  const after = [{ id: "steady", ...value }, { id: "west", ...first }, { id: "east", ...second }];
  const { code, body } = await cli("batch-diff", { before, after });
  assert.equal(code, 3);
  assert.equal(body.result.hasRegression, false);
  assert.equal(body.result.hasCoverageRegression, true);
  const [east, steady, west] = body.result.cases;
  assert.deepEqual(east.assessment.changes, []);
  assert.deepEqual(east.coverageChanges.map(row => [row.requirementId, row.regression]),
    [["requirement.alpha", true], ["requirement.beta", false]]);
  assert.deepEqual(steady.coverageChanges, []);
  assert.deepEqual(west.coverageChanges, sdk.compareCaseCoverage(second, first).changes);
  assert.equal(sdk.compareCaseBatches(before, before).hasCoverageRegression, false);
  const unrelated = [{ id: "east", ...value, casePack: null }, { id: "new", ...value }];
  const noPairs = sdk.compareCaseBatches(before, unrelated);
  assert.equal(noPairs.hasCoverageRegression, false);
  assert.ok(noPairs.cases.every(row => row.coverageChanges === null));
});

test("added and removed cases identify the single snapshot available for review", async () => {
  const original = input();
  const updated = repack(original, { createdAt: "2026-07-22T23:59:59.000Z" });
  const retained = { id: "both", ...original };
  const removed = { id: "earlier", ...original };
  const added = { id: "later", ...updated, anchors: { ...updated.anchors, asOf: "2026-07-24T00:00:00.000Z" } };
  const before = [retained, removed], after = [added, retained];
  const { body, code } = await cli("batch-diff", { before, after });
  assert.equal(code, 5);
  assert.deepEqual(body.result, sdk.compareCaseBatches(before, after));
  const [both, earlier, later] = body.result.cases;
  assert.equal(both.snapshot, undefined);
  for (const [row, source] of [[earlier, removed], [later, added]]) {
    assert.equal(row.assessment, null);
    assert.deepEqual(row.snapshot, { assessedAt: source.anchors.asOf, casePackDigest: source.casePack.casePackDigest });
  }
  const invalid = await cli("batch-diff", { before: [retained], after: [retained, { ...added, casePack: null }] });
  assert.equal(invalid.code, 3);
  assert.deepEqual(invalid.body.result.cases[1].snapshot, { assessedAt: added.anchors.asOf, casePackDigest: null });
});

test("batch comparisons retain each case's own evidence context when pack bytes are shared", async () => {
  const ready = input();
  const missing = { ...ready, anchors: { ...ready.anchors, rawEvidence: [] } };
  const before = [{ id: "north", ...ready }, { id: "south", ...missing }];
  const after = [{ id: "south", ...ready }, { id: "north", ...missing }];
  const { code, body } = await cli("batch-diff", { before, after });
  assert.equal(code, 5);
  for (const row of body.result.cases) {
    const previous = before.find(item => item.id === row.id);
    const next = after.find(item => item.id === row.id);
    assert.deepEqual(row.assessment, sdk.compareCaseAssessments(previous, next));
    assert.deepEqual(row.contextChanges, sdk.compareCaseAnchorContext(previous, next).changes);
    assert.equal(row.afterValid, row.id === "south");
  }
});

test("discovery and checkpoint-key windows expose expiry without promoting trust", () => {
  const value = input();
  const publicJwk = generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" });
  const snapshot = sdk.sealExternalTrustSnapshot({ format: "MandateBoundExternalTrustSnapshot/v1",
    snapshotId: "snapshot.windows", issuedAt: "2026-07-22T00:00:00.000Z", expiresAt: "2026-07-25T00:00:00.000Z",
    trustEffect: "discovery_only", nativeTrustPromotion: "forbidden", discoveryMaterials: [],
    keys: [{ keyId: "key.one", sourceId: "source.alpha", publicJwk, purposes: ["source_checkpoint"],
      validFrom: "2026-07-22T00:00:00.000Z", validUntil: value.anchors.asOf }] });
  const changed = repack(value, { externalTrustSnapshot: snapshot });
  const report = sdk.inspectCaseValidityWindows(changed);
  assert.equal(report.windows[0].kind, "checkpoint_key");
  assert.equal(report.windows[0].state, "expired");
  assert.equal(report.windows[1].kind, "discovery");
  assert.equal(report.windows[1].state, "within_window");
  assert.equal(report.legalEffect, "not-determined");
});

test("window order preserves tied IDs and separates expiry from a subsecond remainder", async () => {
  const value = input();
  const publicJwk = generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" });
  const keys = [1, 0, 1, -1].map((offset, index) => ({
    keyId: "key." + index, sourceId: "source.alpha", publicJwk, purposes: ["source_checkpoint"],
    validFrom: "2026-07-22T00:00:00.000Z",
    validUntil: new Date(Date.parse(value.anchors.asOf) + offset).toISOString(),
  }));
  const snapshot = sdk.sealExternalTrustSnapshot({ format: "MandateBoundExternalTrustSnapshot/v1",
    snapshotId: "snapshot.windows", issuedAt: "2026-07-22T00:00:00.000Z", expiresAt: "2026-07-25T00:00:00.000Z",
    trustEffect: "discovery_only", nativeTrustPromotion: "forbidden", discoveryMaterials: [], keys });
  const changed = repack(value, { externalTrustSnapshot: snapshot });
  const anchors = { ...changed.anchors, externalTrustSnapshotDigest: snapshot.snapshotDigest };
  const { code, body } = await cli("windows", { ...changed, anchors });
  assert.equal(code, 0);
  const rows = body.result.windows.filter(item => item.kind === "checkpoint_key");
  assert.deepEqual(rows.map(item => [item.id, item.state, item.remainingSeconds]), [
    ["key.3", "expired", 0], ["key.1", "expired", 0], ["key.0", "within_window", 0], ["key.2", "within_window", 0],
  ]);
  const invalid = await cli("windows", { ...changed, anchors: { ...anchors, asOf: "unknown" } });
  assert.equal(invalid.code, 3);
  const unknown = invalid.body.result.windows;
  assert.deepEqual(unknown.map(item => item.id), body.result.windows.map(item => item.id));
  assert.ok(unknown.every(item => item.state === "unknown" && item.remainingSeconds === null));
});

test("batch row ordering cannot collide through punctuation inside caller IDs", () => {
  const value = input();
  const withRequirement = (id, requirementId) => {
    const { contractDigest: _ignored, ...contract } = value.casePack.coverageContract;
    const coverageContract = sdk.sealEvidenceCoverageContract({ ...contract, requirements: [
      { ...contract.requirements[0], requirementId }, contract.requirements[1],
    ] });
    const changed = repack(value, { coverageContract, protocolEvidence: value.casePack.protocolEvidence.slice(1) });
    return { id, ...changed, anchors: { ...value.anchors, coverageContractDigest: coverageContract.contractDigest } };
  };
  const cases = [withRequirement("a:b", "c"), withRequirement("a", "b:c")];
  assert.deepEqual(sdk.findBatchCollectionBottlenecks(cases), sdk.findBatchCollectionBottlenecks([...cases].reverse()));
});

test("evidence commands reject extra input fields and preserve all source bytes", async () => {
  const value = input();
  const snapshot = JSON.stringify(value);
  for (const action of ["collect", "sources", "timeline", "lineage", "checkpoints", "windows", "reuse"]) {
    assert.equal((await cli(action, { ...value, extra: true })).code, 3);
    const result = await cli(action, value);
    assert.equal(result.code, 0);
    assert.equal(JSON.stringify(result.body).includes('"bytesBase64"'), false);
    assert.equal(JSON.stringify(result.body).includes('"action":"authorize"'), false);
  }
  assert.equal(JSON.stringify(value), snapshot);
});

test("SDK timing views leave invalid assessment instants unavailable and retain verifier findings", () => {
  const value = input();
  for (const asOf of ["invalid", "July 23, 2026", "2026-02-30T00:00:00.000Z", "+010000-01-01T00:00:00.000Z"]) {
    const changed = { ...value, anchors: { ...value.anchors, asOf } };
    const timeline = sdk.createCaseCaptureTimeline(changed);
    assert.equal(timeline.valid, false);
    assert.equal(timeline.events.length, 2);
    assert.ok(timeline.events.every((item) => item.afterAssessment === null), JSON.stringify(timeline.events));
    assert.ok(timeline.findings.some((item) => item.code === "MBCP_ANCHOR_INVALID"));
    const windows = sdk.inspectCaseValidityWindows(changed);
    assert.equal(windows.valid, false);
    assert.ok(windows.windows.every((item) => item.state === "unknown" && item.remainingSeconds === null));
    assert.deepEqual(windows.findings, timeline.findings);
  }
});

test("CLI timing views return invalid with unavailable comparisons for malformed assessment time", async () => {
  const value = input();
  for (const asOf of ["invalid", "July 23, 2026", "2026-02-30T00:00:00.000Z", "+010000-01-01T00:00:00.000Z"]) {
    const changed = { ...value, anchors: { ...value.anchors, asOf } };
    const timeline = await cli("timeline", changed);
    assert.equal(timeline.code, 3);
    assert.equal(timeline.body.ok, false);
    assert.ok(timeline.body.result.events.every((item) => item.afterAssessment === null), JSON.stringify(timeline.body.result.events));
    assert.ok(timeline.body.result.findings.some((item) => item.code === "MBCP_ANCHOR_INVALID"));
    const windows = await cli("windows", changed);
    assert.equal(windows.code, 3);
    assert.ok(windows.body.result.windows.every((item) => item.state === "unknown" && item.remainingSeconds === null));
    assert.deepEqual(windows.body.result.findings, timeline.body.result.findings);
    assert.equal(JSON.stringify(timeline.body).includes('"bytesBase64"'), false);
  }
});

test("SDK timing views never coerce nonstring JSON instants and CLI rejects them", async () => {
  const value = input();
  const nonstrings = [{ toString: null }, null, {}, [], [1], [value.anchors.asOf], 0, 1, -1, true, false,
    { toString: "invalid" }, { toString: null, valueOf: null }, [{ toString: null }]];
  for (const asOf of nonstrings) {
    const changed = { ...value, anchors: { ...value.anchors, asOf } };
    const original = JSON.stringify(changed);
    for (const [action, inspect] of [["timeline", sdk.createCaseCaptureTimeline], ["windows", sdk.inspectCaseValidityWindows]]) {
      const report = inspect(changed);
      assert.equal(report.valid, false);
      assert.equal(report.assessedAt, null);
      assert.ok(report.findings.some((item) => item.code === "MBCP_ANCHOR_INVALID"));
      if (action === "timeline") assert.ok(report.events.every((item) => item.afterAssessment === null));
      else assert.ok(report.windows.every((item) => item.state === "unknown" && item.remainingSeconds === null));
      const result = await cli(action, changed);
      assert.equal(result.code, 3);
      assert.equal(result.body.error.code, "ALB_CLI_INPUT");
    }
    assert.equal(JSON.stringify(changed), original);
  }
});

test("assessment receipts digest CasePacks inside the format canonical budget", () => {
  const value = input();
  let nested = { end: true };
  for (let depth = 0; depth < 40; depth += 1) nested = { child: nested };
  const bulky = {
    ...value,
    casePack: {
      ...value.casePack,
      padding: "x".repeat(5 * 1024 * 1024),
      nested,
    },
  };
  const receipt = sdk.createAssessmentReceipt(bulky);
  assert.equal(receipt.format, "MandateBoundAssessmentReceipt/v1");
  assert.equal(receipt.valid, false);
  assert.match(receipt.receiptDigest, /^sha256:[a-f0-9]{64}$/);
});

test("validity windows report whole remaining seconds that the strict JSON reader accepts", async () => {
  const value = input();
  // 500 ms into a second: every window end is on a whole second, so the
  // remaining time is not a whole number of seconds.
  const midSecond = { ...value, anchors: { ...value.anchors, asOf: "2026-07-23T00:00:00.500Z" } };
  const report = sdk.inspectCaseValidityWindows(midSecond);
  assert.ok(report.windows.length > 0);
  for (const item of report.windows) {
    assert.equal(item.state, "within_window");
    assert.ok(Number.isSafeInteger(item.remainingSeconds), `${item.kind} ${String(item.remainingSeconds)}`);
    // Rounded down, never up: the report must not overstate remaining validity.
    assert.equal(
      item.remainingSeconds,
      Math.floor((Date.parse(item.until) - Date.parse(midSecond.anchors.asOf)) / 1_000),
    );
  }
  assert.doesNotThrow(() => sdk.canonicalize(report));
  const printed = await cli("windows", midSecond);
  assert.equal(printed.code, 0);
  assert.doesNotThrow(() => sdk.parseStrictJson(JSON.stringify(printed.body)));
});

test("batch review locates lost eligible envelopes despite identical coverage counts", async () => {
  const value = input();
  const [alpha, beta] = value.casePack.protocolEvidence;
  const replacement = envelope(alpha, { envelopeId: "envelope.gamma" });
  const revised = repack(value, { protocolEvidence: [beta, replacement] });
  const reordered = repack(value, { protocolEvidence: [beta, alpha] });
  const before = [{ id: "a", ...value }, { id: "b", ...value }];
  const after = [{ id: "b", ...reordered }, { id: "a", ...revised }];
  const { code, body: { result } } = await cli("batch-diff", { before, after });
  assert.equal(code, 0);
  assert.equal(result.hasRegression, false);
  assert.equal(result.hasCoverageRegression, false);
  assert.equal(result.hasEnvelopeRegression, true);
  assert.deepEqual(result.cases[0].coverageChanges, []);
  assert.deepEqual(result.cases[0].envelopeChanges.map(row => [row.envelopeId, row.regression]),
    [["envelope.alpha", true], ["envelope.gamma", false]]);
  assert.deepEqual(result.cases[0].envelopeChanges, sdk.compareCaseEnvelopes(value, revised).changes);
  assert.deepEqual(result.cases[1].envelopeChanges, []);
  const unrelated = sdk.compareCaseBatches(before, [{ id: "b", ...value, casePack: null }, { id: "c", ...value }]);
  assert.equal(unrelated.hasEnvelopeRegression, false);
  assert.ok(unrelated.cases.every(row => row.envelopeChanges === null));
});

test("collection filters intersect inclusive windows and all formats across cases", async () => {
  const value = input();
  const { contractDigest, ...contract } = value.casePack.coverageContract;
  const instant = time => "2026-07-22T" + time + "Z";
  function missing(id, from, until, mediaTypes) {
    const coverageContract = sdk.sealEvidenceCoverageContract({ ...contract, requirements: [
      { ...contract.requirements[0], windowStart: instant(from), windowEnd: instant(until), mediaTypes },
    ] });
    return { ...repack(value, { coverageContract, protocolEvidence: value.casePack.protocolEvidence.slice(1) }),
      id, anchors: { ...value.anchors, coverageContractDigest: coverageContract.contractDigest } };
  }
  const early = missing("a", "09:00:00.000", "12:00:00.000", ["application/json", "text/plain"]);
  const late = missing("b", "12:00:00.000", "14:00:00.000", ["text/csv", "text/plain"]);
  const { code, body } = await cli("bottlenecks", { cases: [late, early] });
  assert.equal(code, 3);
  const window = { start: instant("12:00:00.000"), end: instant("12:00:00.000") };
  assert.deepEqual(body.result.bottlenecks[0].commonCapture,
    { window, mediaTypes: ["text/plain"], requiresSeparateSearches: false });
  const filters = cases => sdk.findBatchCollectionBottlenecks(cases).bottlenecks[0].commonCapture;
  // Every pair shares a format, but none is common to all three.
  const other = missing("c", "09:00:00.000", "14:00:00.000", ["application/json", "text/csv"]);
  assert.deepEqual(filters([early, other, late]), { window, mediaTypes: [], requiresSeparateSearches: true });
  const gap = missing("d", "12:00:00.001", "14:00:00.000", ["text/plain"]);
  assert.deepEqual(filters([early, gap]), { window: null, mediaTypes: ["text/plain"], requiresSeparateSearches: true });
});

test("separate searches retain the largest group sharing a format at one instant", async () => {
  const value = input();
  const { contractDigest, ...contract } = value.casePack.coverageContract;
  const instant = time => "2026-07-22T" + time + "Z";
  function missing(id, from, until, mediaTypes) {
    const coverageContract = sdk.sealEvidenceCoverageContract({ ...contract, requirements: [
      { ...contract.requirements[0], windowStart: instant(from), windowEnd: instant(until), mediaTypes },
    ] });
    return { ...repack(value, { coverageContract, protocolEvidence: value.casePack.protocolEvidence.slice(1) }),
      id, anchors: { ...value.anchors, coverageContractDigest: coverageContract.contractDigest } };
  }
  const early = missing("a", "09:00:00.000", "12:00:00.000", ["application/json", "text/plain"]);
  const late = missing("b", "12:00:00.000", "14:00:00.000", ["text/csv", "text/plain"]);
  const middle = missing("c", "11:00:00.000", "13:00:00.000", ["text/plain"]);
  const gap = missing("d", "12:00:00.001", "15:00:00.000", ["text/plain"]);
  const cases = [gap, early, middle, late];
  const { code, body } = await cli("bottlenecks", { cases });
  assert.equal(code, 3);
  const group = body.result.bottlenecks[0];
  assert.equal(group.commonCapture.requiresSeparateSearches, true);
  assert.deepEqual(group.largestSharedSearch, {
    window: { start: instant("12:00:00.000"), end: instant("12:00:00.000") },
    mediaType: "text/plain", caseIds: ["a", "b", "c"], remainingCaseIds: ["d"],
  });
  const search = batch => sdk.findBatchCollectionBottlenecks(batch).bottlenecks[0].largestSharedSearch;
  assert.deepEqual(search([...cases].reverse()), group.largestSharedSearch);
  assert.equal(search([early, gap]), null);
  assert.equal(search([early, late]), null);
  const other = missing("e", "11:00:00.000", "13:00:00.000", ["application/json", "text/csv"]);
  assert.deepEqual(search([early, late, other]).caseIds, ["a", "e"]);
});

test("collection search plan assigns every case once across disjoint groups and singletons", async () => {
  const value = input();
  const { contractDigest, ...contract } = value.casePack.coverageContract;
  const instant = hour => "2026-07-22T" + hour + ":00:00.000Z";
  function missing(id, from, until, mediaTypes = ["text/plain"]) {
    const coverageContract = sdk.sealEvidenceCoverageContract({ ...contract, requirements: [
      { ...contract.requirements[0], windowStart: instant(from), windowEnd: instant(until), mediaTypes },
    ] });
    return { ...repack(value, { coverageContract, protocolEvidence: value.casePack.protocolEvidence.slice(1) }),
      id, anchors: { ...value.anchors, coverageContractDigest: coverageContract.contractDigest } };
  }
  const a = missing("a", "09", "11");
  const b = missing("b", "11", "12");
  const c = missing("c", "13", "16", ["application/json", "text/plain"]);
  const d = missing("d", "14", "15");
  const e = missing("e", "09", "16", ["text/csv"]);
  const cases = [e, d, b, c, a];
  const { code, body } = await cli("bottlenecks", { cases });
  assert.equal(code, 3);
  const group = body.result.bottlenecks[0];
  const first = { caseIds: ["a", "b"], window: { start: instant("11"), end: instant("11") }, mediaTypes: ["text/plain"] };
  const last = { caseIds: ["e"], window: { start: instant("09"), end: instant("16") }, mediaTypes: ["text/csv"] };
  assert.deepEqual(group.largestSharedSearch.remainingCaseIds, ["c", "d", "e"]);
  assert.deepEqual(group.searchPlan, [first,
    { caseIds: ["c", "d"], window: { start: instant("14"), end: instant("15") }, mediaTypes: ["text/plain"] },
    last]);
  const plan = subset => sdk.findBatchCollectionBottlenecks(subset).bottlenecks[0].searchPlan;
  assert.deepEqual(plan([...cases].reverse()), group.searchPlan);
  assert.deepEqual(plan([b, a]), [first]);
  assert.deepEqual(plan([e]), [last]);
});

test("common-format windows can use fewer searches than the largest-first plan", async () => {
  const value = input();
  const { contractDigest, ...contract } = value.casePack.coverageContract;
  const instant = h => "2026-07-22T" + String(h).padStart(2, "0") + ":00:00.000Z";
  function missing(id, start, mediaTypes = ["text/plain"]) {
    const coverageContract = sdk.sealEvidenceCoverageContract({ ...contract, requirements: [
      { ...contract.requirements[0], windowStart: instant(start), windowEnd: instant(start + 1), mediaTypes },
    ] });
    return { ...repack(value, { coverageContract, protocolEvidence: value.casePack.protocolEvidence.slice(1) }),
      id, anchors: { ...value.anchors, coverageContractDigest: coverageContract.contractDigest } };
  }
  const cases = [9, 10, 10, 11, 11, 12].map((hour, i) => missing(String(i), hour));
  const { code, body } = await cli("bottlenecks", { cases });
  assert.equal(code, 3);
  const group = body.result.bottlenecks[0];
  assert.equal(group.searchPlan.length, 3);
  const expected = [10, 12].map((hour, i) => ({
    caseIds: i ? ["3", "4", "5"] : ["0", "1", "2"],
    window: { start: instant(hour), end: instant(hour) }, mediaTypes: ["text/plain"],
  }));
  assert.deepEqual(group.minimumSearchPlan, expected);
  const plan = items => sdk.findBatchCollectionBottlenecks(items).bottlenecks[0].minimumSearchPlan;
  assert.deepEqual(plan([...cases].reverse()), expected);
  assert.equal(plan([cases[0], missing("csv", 9, ["text/csv"])]), null);
  assert.equal(plan([cases[0], missing("both", 9, ["text/csv", "text/plain"])]).length, 1);
});

test("batch findings retain comparable changes and distinguish absent comparisons", async () => {
  const value = input();
  const end = value.casePack.coverageContract.validUntil;
  const at = asOf => ({ ...value, anchors: { ...value.anchors, asOf } });
  const before = at(new Date(Date.parse(end) - 1).toISOString());
  const after = at(end);
  const expected = (await cli("finding-diff", { before, after })).body.result.changes;
  assert.deepEqual(expected.map(row => row.code), ["MBCP_COVERAGE_EXPIRED", "MBCP_DELEGATION_EXPIRED"]);
  const pair = (id, value) => ({ ...value, id });
  const { code, body } = await cli("batch-diff", {
    before: [pair("changed", before), pair("same", before), pair("removed", before)],
    after: [pair("same", before), pair("changed", after), pair("added", after)],
  });
  assert.equal(code, 5);
  assert.deepEqual(body.result.cases.map(row => [row.id, row.findingChanges]),
    [["added", null], ["changed", expected], ["removed", null], ["same", []]]);
  const other = sdk.compareCaseBatches([pair("a", before)], [pair("a", { ...after, casePack: null })]);
  assert.equal(other.cases[0].findingChanges, null);
});

test("collection worksheet retains every consumer without changing the dossier or supplying evidence", async () => {
  const value = input();
  const named = (id, rawEvidence) => ({ ...value, id, anchors: { ...value.anchors, rawEvidence } });
  const [alpha] = value.anchors.rawEvidence;
  const cases = [named("a", value.anchors.rawEvidence), named("b", []), named("c", [alpha]),
    named("d", [alpha, { referenceId: "raw.beta", bytes: new Uint8Array([1]) }])];
  const plain = await cli("dossier", { cases });
  const { code, body } = await cli("dossier", { cases: [...cases].reverse() }, "--collection");
  assert.equal(code, 3);
  const { collection, ...rest } = body.result;
  assert.deepEqual(rest, plain.body.result);
  assert.equal(collection.length, 2);
  const beta = collection.find(row => row.missing.length === 2);
  assert.deepEqual(beta.missing.map(row => row.caseId), ["b", "c"]);
  assert.deepEqual(beta.matching.map(row => row.caseId), ["a"]);
  assert.deepEqual(beta.mismatched.map(row => row.caseId), ["d"]);
  assert.ok(!JSON.stringify(collection).includes("bytesBase64"));
  assert.deepEqual((await cli("dossier", { cases: [cases[0]] }, "--collection")).body.result.collection, []);
});

test("search limit prioritizes shared work and leaves other case requirements visible", async () => {
  const value = input();
  const named = (id, rawEvidence) => ({ ...value, id, anchors: { ...value.anchors, rawEvidence } });
  const cases = [named("a", value.anchors.rawEvidence), named("b", []), named("c", value.anchors.rawEvidence.slice(0, 1))];
  const limited = (...opts) => cli("bottlenecks", { cases }, "--max-searches", ...opts);
  const { code, body } = await limited("1");
  assert.equal(code, 3);
  const budget = body.result.searchBudget;
  assert.equal(budget.plannedRequirements, 2);
  assert.equal(budget.selected[0].sourceId, "source.beta");
  assert.deepEqual(budget.allListedRequirementsPlanned, ["c"]);
  assert.deepEqual(budget.remainingCaseIds, ["b"]);
  assert.deepEqual((await limited("0")).body.result.searchBudget.remainingCaseIds, ["b", "c"]);
  assert.deepEqual((await limited("3")).body.result.searchBudget.allListedRequirementsPlanned, ["b", "c"]);
  for (const args of [["-1"], ["1.5"], ["1", "--format", "csv"]]) assert.equal((await limited(...args)).code, 2);
  assert.throws(() => sdk.budgetCollectionSearches(body.result, -1), /nonnegative/);
});

test("the task budget reserves whole reviews in priority order without changing the queue", async () => {
  const value = input();
  const named = (id, rawEvidence) => ({ ...value, id, anchors: { ...value.anchors, rawEvidence } });
  const cases = [named("c", value.anchors.rawEvidence.slice(0, 1)), named("a", value.anchors.rawEvidence), named("b", [])];
  const limited = (...opts) => cli("queue", { cases }, "--task-budget", ...opts);
  const { code, body } = await limited("5");
  assert.equal(code, 3);
  const { taskBudget, ...queue } = body.result;
  assert.deepEqual(queue, (await cli("queue", { cases })).body.result);
  assert.deepEqual(taskBudget.selected.map(row => [row.id, row.tasks]), [["b", 5]]);
  assert.deepEqual(taskBudget.deferred.map(row => [row.id, row.tasks]), [["c", 4]]);
  assert.equal(taskBudget.additionalTasksForNext, 4);
  const small = (await limited("4")).body.result.taskBudget;
  assert.deepEqual(small.selected, []);
  assert.equal(small.additionalTasksForNext, 1);
  assert.equal((await limited("0")).body.result.taskBudget.plannedTasks, 0);
  const full = (await limited("10")).body.result.taskBudget;
  assert.equal(full.plannedTasks, 9);
  assert.equal(full.remaining, 1);
  assert.equal(full.additionalTasksForNext, 0);
  for (const args of [["-1"], ["1.5"], ["9007199254740992"], ["1", "--format", "csv"]]) {
    assert.equal((await limited(...args)).code, 2);
  }
  assert.throws(() => sdk.budgetCaseReviews(queue, -1), /nonnegative/);
  const unassessed = { ...queue.cases[0], needsReview: true, valid: false, assuranceTasks: [], requirements: [] };
  assert.equal(sdk.budgetCaseReviews({ ...queue, cases: [unassessed] }, 1).plannedTasks, 1);
});

test("retained cases identify changed raw references without disclosing evidence bodies", async () => {
  const value = input();
  const [alpha, beta] = value.anchors.rawEvidence;
  const named = (id, rawEvidence) => ({ ...value, id, anchors: { ...value.anchors, rawEvidence } });
  const changed = { ...alpha, bytes: Uint8Array.from(alpha.bytes, byte => byte ^ 1) };
  const before = [named("both", [beta, alpha]), named("same", [alpha, beta]), named("out", [alpha])];
  const after = [named("same", [beta, alpha]), named("in", [alpha]), named("both", [changed])];
  const { body } = await cli("batch-diff", { before, after });
  const [both, incoming, outgoing, same] = body.result.cases;
  assert.deepEqual(both.rawEvidenceChanges.map(row => [row.referenceId, row.change]),
    [[alpha.referenceId, "replaced"], [beta.referenceId, "removed"]]);
  const [replacement, removal] = both.rawEvidenceChanges;
  assert.equal(replacement.before.byteLength, replacement.after.byteLength);
  assert.notEqual(replacement.before.digest, replacement.after.digest);
  assert.equal(removal.after, null);
  assert.equal(incoming.rawEvidenceChanges, null);
  assert.equal(outgoing.rawEvidenceChanges, null);
  assert.deepEqual(same.rawEvidenceChanges, []);
  assert.ok(!JSON.stringify(both.rawEvidenceChanges).includes("bytesBase64"));
  const [reverse] = sdk.compareCaseBatches(after, before).cases;
  assert.equal(reverse.rawEvidenceChanges[1].change, "added");
  assert.deepEqual(reverse.rawEvidenceChanges[1].after, removal.before);
  const [invalid] = sdk.compareCaseBatches([before[0]], [{ ...before[0], casePack: null }]).cases;
  assert.equal(invalid.rawEvidenceChanges, null);
});

test("round budgets never skip an earlier review or split a whole case", async () => {
  const value = input();
  const named = (id, rawEvidence) => ({ ...value, id, anchors: { ...value.anchors, rawEvidence } });
  const cases = [named("c", value.anchors.rawEvidence.slice(0, 1)), named("a", value.anchors.rawEvidence), named("b", [])];
  const { code, body } = await cli("queue", { cases }, "--round-budgets", "4,0,5,3");
  assert.equal(code, 3);
  const { roundPlan, ...queue } = body.result;
  assert.deepEqual(queue, (await cli("queue", { cases })).body.result);
  assert.deepEqual(roundPlan.rounds.map(row => row.selected.map(item => item.id)), [[], [], ["b"], []]);
  assert.deepEqual(roundPlan.rounds.map(row => row.remaining), [4, 0, 0, 3]);
  assert.deepEqual(roundPlan.deferred.map(row => row.id), ["c"]);
  for (const opts of [["--round-budgets", "1,,2"], ["--round-budgets", "1,-2"], ["--finish-in", "0"],
    ["--finish-in", "101"], ["--finish-in", "3", "--task-budget", "8"],
    ["--round-budgets", "0", "--finish-in", "2"], ["--round-budgets", "1", "--format", "csv"]]) {
    assert.equal((await cli("queue", { cases }, ...opts)).code, 2);
  }
});

test("minimum uniform round capacity accounts for indivisible reviews and ready cases", async () => {
  const value = input();
  const named = (id, rawEvidence) => ({ ...value, id, anchors: { ...value.anchors, rawEvidence } });
  const cases = [named("a", []), named("b", []), named("c", value.anchors.rawEvidence.slice(0, 1))];
  const plan = async (rows, count) => (await cli("queue", { cases: rows }, "--finish-in", String(count))).body.result.roundPlan;
  const two = await plan(cases, 2);
  assert.equal(two.minimumTasksPerRound, 9);
  assert.deepEqual(two.rounds.map(row => row.plannedTasks), [5, 9]);
  assert.deepEqual(two.deferred, []);
  assert.equal((await plan(cases, 1)).minimumTasksPerRound, 14);
  assert.equal((await plan(cases, 5)).minimumTasksPerRound, 5);
  assert.equal((await plan([named("ready", value.anchors.rawEvidence)], 2)).minimumTasksPerRound, 0);
});
