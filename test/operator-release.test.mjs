import assert from "node:assert/strict";
import { Readable, Writable } from "node:stream";
import test from "node:test";
import { runCli } from "../dist/cli.js";
import { buildScenario } from "../dist/simulator.js";
import { operatorFixture } from "./fixtures/operator-fixture.mjs";
import { inventoryCaseEvidence, compareCaseCoverage, compareCaseEnvelopes, compareCaseFindings, compareCaseAnchorContext, createAssessmentReceipt, verifyAssessmentReceipt } from "../dist/operator-review.js";
import { createMandateBoundCasePack, sealProtocolEvidenceEnvelope } from "../dist/casepack.js";
import { createCaseReviewQueue, renderCaseReviewQueueCsv } from "../dist/operator.js";

function invocation(fixture = operatorFixture()) {
  return { casePack: fixture.pack, anchors: { ...fixture.anchors, rawEvidence: fixture.anchors.rawEvidence.map((item) =>
    ({ referenceId: item.referenceId, bytesBase64: Buffer.from(item.bytes).toString("base64") })) } };
}

async function cli(args, value, overrides = {}) {
  let output = "";
  const capture = new Writable({ write(chunk, _encoding, next) { output += chunk; next(); } });
  const code = await runCli(args, { stdin: Readable.from([JSON.stringify(value)]), stdout: capture,
    stderr: new Writable({ write(_chunk, _encoding, next) { next(); } }), ...overrides });
  return { code, output, json: () => JSON.parse(output) };
}

test("case-report does not present unreadable input as a clean zero-coverage assessment", async () => {
  const input = { casePack: null, anchors: invocation().anchors };
  for (const format of ["html", "markdown"]) {
    const result = await cli(["case-report", "--format", format], input);
    assert.equal(result.code, 3);
    assert.match(result.output, /No coverage results were returned/);
    assert.doesNotMatch(result.output, /0 coverage requirements need review|No applicable coverage requirements/);
  }
  const json = await cli(["case-report", "--format", "json"], input);
  assert.equal(json.code, 3);
  assert.deepEqual(json.json().result.coverage, []);
});

test("native preview uses the existing engine without touching a store", async () => {
  const input = buildScenario("unresolved").input;
  const result = await cli(["preview"], input, { store: new Proxy({}, { get() { throw new Error("store touched"); } }) });
  assert.equal(result.code, 0, result.output);
  assert.equal(result.json().result.policyOutcome, "unresolved");
  assert.equal(result.json().result.legalEffect, "not-determined");
  assert.equal((await cli(["preview", "--store", "unused"], input)).code, 2);
  assert.equal((await cli(["preview", "--format", "html"], input)).code, 2);
});

test("receipt verification requires an independent anchor and detects tampering and assessment drift", async () => {
  const fixture = operatorFixture();
  const input = { casePack: fixture.pack, anchors: fixture.anchors };
  const receipt = createAssessmentReceipt(input);
  const digest = receipt.receiptDigest;
  assert.equal(verifyAssessmentReceipt(input, receipt, digest).matches, true);
  assert.equal(verifyAssessmentReceipt(input, { ...receipt, valid: false }, digest).anchored, false);
  assert.equal(verifyAssessmentReceipt(input, receipt, "sha256:" + "0".repeat(64)).matches, false);
  assert.throws(() => verifyAssessmentReceipt(input, receipt, "bad"));
  assert.throws(() => verifyAssessmentReceipt(input, { ...receipt, extra: true }, digest));
  assert.throws(() => verifyAssessmentReceipt(input, { ...receipt, legalEffect: "decided" }, digest));
  const later = { ...input, anchors: { ...input.anchors, asOf: "2026-07-24T00:00:00.000Z" } };
  assert.ok(verifyAssessmentReceipt(later, receipt, digest).differences.includes("anchorDigest"));
  const invalid = { casePack: null, anchors: input.anchors };
  const failedReceipt = createAssessmentReceipt(invalid);
  const verifiedFailure = verifyAssessmentReceipt(invalid, failedReceipt, failedReceipt.receiptDigest);
  assert.equal(verifiedFailure.matches, true);
  assert.equal(verifiedFailure.valid, false);
  const jsonInput = { invocation: invocation(fixture), receipt };
  const args = ["operator", "receipt-verify", "--expected-receipt-digest", digest];
  assert.equal((await cli(args, jsonInput)).code, 0);
  assert.equal((await cli(["operator", "receipt-verify"], jsonInput)).code, 2);
  assert.equal((await cli(args, { ...jsonInput, extra: true })).code, 3);
  assert.equal((await cli(args, { ...jsonInput, receipt: { ...receipt, valid: false } })).code, 3);
  assert.equal((await cli(args, { ...jsonInput, invocation: { ...jsonInput.invocation, anchors: { ...jsonInput.invocation.anchors, asOf: later.anchors.asOf } } })).code, 5);
});

test("assessment receipts bind the case, exact evidence, anchors and verifier result", async () => {
  const fixture = operatorFixture();
  const input = { casePack: fixture.pack, anchors: fixture.anchors };
  const receipt = createAssessmentReceipt(input);
  assert.equal(receipt.valid, true);
  assert.equal(receipt.legalEffect, "not-determined");
  assert.deepEqual(receipt, createAssessmentReceipt(input));
  assert.deepEqual(receipt, createAssessmentReceipt({ ...input, anchors: { ...input.anchors, rawEvidence: [...input.anchors.rawEvidence].reverse() } }));
  assert.notEqual(receipt.receiptDigest, createAssessmentReceipt({ ...input, anchors: { ...input.anchors, rawEvidence: [] } }).receiptDigest);
  assert.equal(createAssessmentReceipt({ casePack: null, anchors: input.anchors }).valid, false);
  assert.equal(Object.keys(receipt).some((key) => ["casePack", "rawEvidence", "report"].includes(key)), false);
  assert.equal((await cli(["operator", "receipt"], invocation(fixture))).json().result.receiptDigest, receipt.receiptDigest);
  assert.equal((await cli(["operator", "receipt"], { casePack: null, anchors: invocation(fixture).anchors })).code, 3);
});

test("anchor comparison exposes changed review context without raw bytes", async () => {
  const fixture = operatorFixture();
  const before = { casePack: fixture.pack, anchors: fixture.anchors };
  const reordered = { ...before, anchors: { ...before.anchors, rawEvidence: [...before.anchors.rawEvidence].reverse() } };
  assert.equal(compareCaseAnchorContext(before, reordered).changed, false);
  const later = { ...before, anchors: { ...before.anchors, asOf: "2026-07-24T00:00:00.000Z" } };
  const report = compareCaseAnchorContext(before, later);
  assert.deepEqual(report.changes, ["asOf"]);
  assert.equal(JSON.stringify(report).includes('"bytes"'), false);
  assert.equal(compareCaseAnchorContext(before, { casePack: null, anchors: before.anchors }).sameCase, false);
  assert.throws(() => compareCaseAnchorContext(before, { ...before, anchors: { ...before.anchors, coveragePolicyDigest: "bad" } }));
  const input = invocation(fixture);
  assert.equal((await cli(["operator", "anchor-diff"], { before: input, after: input })).code, 0);
  assert.equal((await cli(["operator", "anchor-diff"], { before: input, after: { ...input, anchors: { ...input.anchors, asOf: later.anchors.asOf } } })).code, 5);
});

test("anchor and batch diffs preserve changes to supplied references regardless of order", async () => {
  const base = invocation();
  const extra = { referenceId: "raw.extra", bytesBase64: "YWJj" };
  const withRows = (...rows) => ({ ...base, anchors: { ...base.anchors, rawEvidence: [...base.anchors.rawEvidence, ...rows] } });
  const before = withRows(extra);
  const reversed = { ...before, anchors: { ...before.anchors, rawEvidence: [...before.anchors.rawEvidence].reverse() } };
  for (const after of [reversed, base, withRows({ ...extra, referenceId: "raw.other" }),
    withRows({ ...extra, bytesBase64: "ZGVm" })]) {
    const expected = after === reversed ? [] : ["rawEvidence"];
    const anchor = await cli(["operator", "anchor-diff"], { before, after });
    const batch = await cli(["operator", "batch-diff"], {
      before: [{ id: "kept", ...before }], after: [{ id: "kept", ...after }],
    });
    assert.equal(anchor.code, expected.length ? 5 : 0);
    assert.equal(batch.code, anchor.code);
    assert.deepEqual(anchor.json().result.changes, expected);
    assert.deepEqual(batch.json().result.cases[0].contextChanges, expected);
  }
});

test("finding comparison tracks new occurrences without claiming invalid inputs are resolved", async () => {
  const fixture = operatorFixture();
  const before = { casePack: fixture.pack, anchors: fixture.anchors };
  const after = { ...before, anchors: { ...fixture.anchors, rawEvidence: fixture.anchors.rawEvidence.map((item) => ({ ...item, bytes: Buffer.from("wrong") })) } };
  const result = compareCaseFindings(before, after);
  assert.equal(result.hasRegression, true);
  assert.ok(result.changes.every((item) => item.afterCount > item.beforeCount));
  assert.equal(result.changes.some((item) => Object.hasOwn(item, "message")), false);
  assert.equal(compareCaseFindings(after, before).hasRegression, false);
  assert.deepEqual(compareCaseFindings(before, before).changes, []);
  assert.equal(compareCaseFindings(before, { casePack: null, anchors: fixture.anchors }).comparable, false);
  const input = invocation(fixture);
  const wrong = { ...input, anchors: { ...input.anchors, rawEvidence: input.anchors.rawEvidence.map((item) => ({ ...item, bytesBase64: Buffer.from("wrong").toString("base64") })) } };
  assert.equal((await cli(["operator", "finding-diff"], { before: input, after: wrong })).code, 5);
});

test("finding comparisons explain new expirations on the same pack at the assessment boundary", async () => {
  const input = invocation();
  const expiry = input.casePack.coverageContract.validUntil;
  const prior = new Date(Date.parse(expiry) - 1).toISOString();
  const at = asOf => ({ ...input, anchors: { ...input.anchors, asOf } });
  for (const [start, end, exit] of [[prior, expiry, 5], [expiry, prior, 0], [prior, prior, 0]]) {
    const diff = await cli(["operator", "finding-diff"], { before: at(start), after: at(end) });
    assert.equal(diff.code, exit);
    const report = diff.json().result;
    assert.equal(report.beforeAssessedAt, start);
    assert.equal(report.afterAssessedAt, end);
    assert.equal(report.hasRegression, exit === 5);
    assert.deepEqual(report.changes.map(item => item.code),
      start === end ? [] : ["MBCP_COVERAGE_EXPIRED", "MBCP_DELEGATION_EXPIRED"]);
  }
  const unrelated = await cli(["operator", "finding-diff"], {
    before: at(prior), after: { ...at(expiry), casePack: null },
  });
  assert.equal(unrelated.code, 3);
  const report = unrelated.json().result;
  assert.equal(report.comparable, false);
  assert.deepEqual([report.beforeAssessedAt, report.afterAssessedAt], [prior, expiry]);
  assert.deepEqual(report.changes, []);
});

test("envelope comparison preserves removed and newly ineligible evidence", async () => {
  const fixture = operatorFixture();
  const before = { casePack: fixture.pack, anchors: fixture.anchors };
  const missing = { ...before, anchors: { ...fixture.anchors, rawEvidence: [] } };
  assert.equal(compareCaseEnvelopes(before, missing).hasRegression, true);
  assert.equal(compareCaseEnvelopes(missing, before).hasRegression, false);
  assert.deepEqual(compareCaseEnvelopes(before, before).changes, []);
  const removed = compareCaseEnvelopes(before, { casePack: removedEnvelope(fixture).pack, anchors: fixture.anchors });
  assert.equal(removed.changes[0].after, null);
  assert.equal(compareCaseEnvelopes(before, { casePack: null, anchors: fixture.anchors }).comparable, false);
  const input = invocation(fixture);
  assert.equal((await cli(["operator", "envelope-diff"], { before: input, after: { ...input, anchors: { ...input.anchors, rawEvidence: [] } } })).code, 5);
});

function removedEnvelope(fixture) {
  const { casePackDigest: ignored, ...material } = fixture.pack;
  return { ...fixture, pack: createMandateBoundCasePack({ ...material, protocolEvidence: material.protocolEvidence.slice(1) }) };
}

test("coverage diff retains count changes when the requirement stays satisfied", async () => {
  const fixture = operatorFixture();
  const { envelopeDigest, ...alpha } = fixture.alpha;
  const extra = sealProtocolEvidenceEnvelope({ ...alpha, envelopeId: "envelope.extra",
    rawEvidence: { ...alpha.rawEvidence, reference: { ...alpha.rawEvidence.reference, referenceId: "raw.extra" } } });
  const { casePackDigest, ...material } = fixture.pack;
  const before = invocation(fixture);
  const after = invocation({ pack: createMandateBoundCasePack({ ...material, protocolEvidence: [extra, ...material.protocolEvidence] }),
    anchors: { ...fixture.anchors, rawEvidence: [...fixture.anchors.rawEvidence,
      { referenceId: "raw.extra", bytes: fixture.anchors.rawEvidence[0].bytes }] } });
  const diff = await cli(["operator", "coverage-diff"], { before, after });
  assert.equal(diff.code, 0);
  const row = { requirementId: "requirement.alpha", status: "satisfied" };
  assert.deepEqual(diff.json().result.changes, [{ requirementId: row.requirementId,
    before: { ...row, matchedEnvelopes: 1 }, after: { ...row, matchedEnvelopes: 2 }, regression: false }]);
});

test("envelope diff shows an upstream change even if both assessments have expired", async () => {
  const fixture = operatorFixture();
  const { envelopeDigest, ...alpha } = fixture.alpha;
  const { casePackDigest, ...material } = fixture.pack;
  const before = invocation(fixture);
  before.anchors.asOf = fixture.coverageContract.validUntil;
  const after = { ...before, casePack: createMandateBoundCasePack({ ...material,
    protocolEvidence: [fixture.beta, sealProtocolEvidenceEnvelope({ ...alpha, upstreamValid: false })] }) };
  const diff = await cli(["operator", "envelope-diff"], { before, after });
  assert.equal(diff.code, 3);
  const { changes, hasRegression } = diff.json().result;
  assert.equal(hasRegression, false);
  assert.equal(changes.length, 1);
  assert.equal(changes[0].before.upstreamValid, true);
  assert.deepEqual(changes[0].after, { ...changes[0].before, upstreamValid: false });
});

test("coverage comparison locates lost requirements under unchanged coverage pins", async () => {
  const fixture = operatorFixture();
  const revised = removedEnvelope(fixture);
  const before = { casePack: fixture.pack, anchors: fixture.anchors };
  const after = { casePack: revised.pack, anchors: revised.anchors };
  const result = compareCaseCoverage(before, after);
  assert.equal(result.comparable, true);
  assert.equal(result.hasRegression, true);
  assert.equal(result.changes[0].requirementId, "requirement.alpha");
  assert.deepEqual(compareCaseCoverage(before, before).changes, []);
  assert.equal(compareCaseCoverage(before, { casePack: null, anchors: fixture.anchors }).comparable, false);
  assert.equal((await cli(["operator", "coverage-diff"], { before: invocation(fixture), after: invocation(revised) })).code, 5);
  assert.equal((await cli(["operator", "coverage-diff"], { before: invocation(fixture), after: invocation(fixture) })).code, 0);
  assert.equal((await cli(["operator", "coverage-diff"], {})).code, 3);
  const json = invocation(fixture);
  const missingRaw = { ...json, anchors: { ...json.anchors, rawEvidence: [] } };
  const invalidUnchangedCoverage = await cli(["operator", "coverage-diff"], { before: missingRaw, after: missingRaw });
  assert.equal(invalidUnchangedCoverage.code, 3);
  assert.equal(invalidUnchangedCoverage.json().ok, false);
});

test("collection worksheet retains case-specific windows, ready and unassessable rows", async () => {
  const value = invocation();
  const { casePackDigest, ...material } = value.casePack;
  const missing = createMandateBoundCasePack({ ...material, protocolEvidence: material.protocolEvidence.slice(1) });
  const cases = [{ id: "ready", ...value }, { id: "missing", ...value, casePack: missing },
    { id: "incomplete", ...value, casePack: null }];
  const args = ["operator", "bottlenecks", "--format", "csv"];
  const result = await cli(args, { cases });
  assert.equal(result.code, 3);
  const [header, task, unknown, ready, end] = result.output.split("\r\n");
  assert.equal(end, "");
  assert.match(header, /"windowStart","windowEnd","mediaTypes"/);
  assert.match(task, /^"missing",/);
  assert.ok(task.includes('"requirement.alpha","missing","0","1"'));
  assert.ok(task.includes(material.coverageContract.requirements[0].windowStart));
  assert.ok(task.includes('"[""application/json""]"'));
  assert.ok(task.includes(material.coverageContract.contractDigest));
  assert.ok(unknown.includes('"unassessable"'));
  assert.ok(ready.includes('"no_unmet_requirement_reported"'));
  assert.ok([unknown, ready, task].every(row => row.endsWith('"not-determined","not-established"')));
  assert.ok(!result.output.includes(value.anchors.rawEvidence[0].bytesBase64));
  assert.equal((await cli(args, { cases: [...cases].reverse() })).output, result.output);
  assert.equal((await cli(args, { cases: [cases[0]] })).code, 0);
});

test("queue CSV preserves task-free cases and neutralizes hostile presentation fields", async () => {
  const { pack, anchors } = operatorFixture();
  const queue = createCaseReviewQueue([{ id: "ready", casePack: pack, anchors }]);
  assert.match(renderCaseReviewQueueCsv(queue), /No review tasks reported/);
  const hostile = structuredClone(queue);
  hostile.cases[0].id = '=HYPERLINK("bad")';
  assert.ok(renderCaseReviewQueueCsv(hostile).includes('"\'=HYPERLINK(""bad"")"'));
  const input = invocation();
  assert.match((await cli(["operator", "queue", "--format", "csv"], { cases: [{ id: "ready", ...input }] })).output, /^"id",/);
  const invalid = await cli(["operator", "queue", "--format", "csv"], { cases: [{ id: "bad", casePack: null, anchors: input.anchors }] });
  assert.equal(invalid.code, 3);
  assert.match(invalid.output, /not valid/);
  assert.match(invalid.output, /not-determined/);
});

test("review queue prioritizes conflicts without dropping ready or unresolved cases", async () => {
  const { pack, anchors } = operatorFixture();
  const inputs = [{ id: "ready", casePack: pack, anchors }, { id: "missing", casePack: pack, anchors: { ...anchors, rawEvidence: [] } },
    { id: "conflict", casePack: null, anchors }];
  const queue = createCaseReviewQueue(inputs);
  assert.deepEqual(queue.cases.map((item) => item.id), ["conflict", "missing", "ready"]);
  assert.deepEqual(queue.summary, { total: 3, needsReview: 2, highPriority: 1 });
  assert.equal(queue.valid, false);
  assert.deepEqual(queue, createCaseReviewQueue([...inputs].reverse()));
  assert.throws(() => createCaseReviewQueue([inputs[0], inputs[0]]));
  const input = invocation();
  const result = await cli(["operator", "queue"], { cases: [{ id: "ready", ...input }] });
  assert.equal(result.code, 0);
  assert.equal(result.json().result.cases.length, 1);
  assert.equal((await cli(["operator", "queue"], { cases: [] })).code, 3);
});

test("inventory distinguishes missing and wrong bytes without exposing evidence", async () => {
  const { pack, anchors } = operatorFixture();
  const input = { casePack: pack, anchors };
  const report = inventoryCaseEvidence(input);
  assert.ok(report.records.every((item) => item.matches));
  assert.equal(JSON.stringify(report).includes('"amount"'), false);
  assert.equal(inventoryCaseEvidence({ ...input, anchors: { ...anchors, rawEvidence: [] } }).records[0].supplied, false);
  const changed = { ...anchors, rawEvidence: [{ referenceId: "raw.alpha", bytes: Buffer.from("wrong") }, { referenceId: "other", bytes: Buffer.from("extra") }] };
  const bad = inventoryCaseEvidence({ ...input, anchors: changed });
  assert.equal(bad.valid, false);
  assert.equal(bad.records[0].matches, false);
  assert.deepEqual(bad.otherSuppliedReferences, ["other"]);
  assert.deepEqual(inventoryCaseEvidence({ casePack: null, anchors }).records, []);
  assert.throws(() => inventoryCaseEvidence({ ...input, anchors: { ...anchors, rawEvidence: [anchors.rawEvidence[0], anchors.rawEvidence[0]] } }));
  assert.equal((await cli(["operator", "inventory"], invocation())).code, 0);
  assert.equal((await cli(["operator", "inventory"], { casePack: null, anchors: invocation().anchors })).code, 3);
});
