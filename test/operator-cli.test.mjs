import assert from "node:assert/strict";
import { Readable, Writable } from "node:stream";
import test from "node:test";
import { runCli } from "../dist/cli.js";
import { operatorFixture } from "./fixtures/operator-fixture.mjs";

export function jsonInvocation() {
  const { pack, anchors } = operatorFixture();
  return { casePack: pack, anchors: { ...anchors, rawEvidence: anchors.rawEvidence.map((item) =>
    ({ referenceId: item.referenceId, bytesBase64: Buffer.from(item.bytes).toString("base64") })) } };
}

async function cli(args, value) {
  let output = "";
  const capture = new Writable({ write(chunk, _encoding, next) { output += chunk; next(); } });
  const code = await runCli(args, { stdin: Readable.from([JSON.stringify(value)]), stdout: capture,
    stderr: new Writable({ write(_chunk, _encoding, next) { next(); } }) });
  return { code, output };
}

test("operator CLI runs triage, checklist, batches and comparisons through strict evidence decoding", async () => {
  const input = jsonInvocation();
  for (const action of ["triage", "checklist"]) {
    const result = await cli(["operator", action], input);
    assert.equal(result.code, 0);
    assert.equal(JSON.parse(result.output).result.legalEffect, "not-determined");
    assert.equal((await cli(["operator", action], { ...input, extra: true })).code, 3);
  }
  assert.equal((await cli(["operator", "batch"], { cases: [{ id: "one", ...input }] })).code, 0);
  assert.equal((await cli(["operator", "batch"], { cases: [] })).code, 3);
  assert.equal((await cli(["operator", "dossier"], { cases: [{ id: "one", ...input }] })).code, 0);
  assert.equal((await cli(["operator", "dossier"], { cases: [{ id: "bad", casePack: null, anchors: input.anchors }] })).code, 3);
  assert.equal((await cli(["operator", "batch"], { cases: [input] })).code, 3);
  assert.equal((await cli(["operator", "batch"], { cases: [{ id: "one", ...input }, { id: "bad", casePack: null, anchors: input.anchors }] })).code, 3);
  assert.equal((await cli(["operator", "compare"], { before: input, after: input })).code, 0);
  assert.equal((await cli(["operator", "compare"], { before: input, after: { ...input, anchors: { ...input.anchors, rawEvidence: [] } } })).code, 5);
  assert.equal((await cli(["operator", "compare"], { before: input, after: { casePack: null, anchors: input.anchors } })).code, 3);
  assert.equal((await cli(["operator", "compare"], {})).code, 3);
  assert.equal((await cli(["operator", "audit"], {})).code, 3);
  assert.equal((await cli(["operator", "triage", "--store", "unused"], input)).code, 2);
  assert.equal((await cli(["operator", "unknown"], input)).code, 2);
  const bad = structuredClone(input);
  bad.anchors.rawEvidence[0].bytesBase64 = "not base64";
  assert.equal((await cli(["operator", "triage"], bad)).code, 3);
});

test("operator input errors identify the original batch array and zero-based case position", async () => {
  const input = jsonInvocation();
  const cases = ["z", "a"].map(id => ({ id, ...input }));
  const missingDate = { ...input.anchors };
  delete missingDate.asOf;
  for (const [side, index] of [["before", 0], ["after", 1], ["cases", 1]]) {
    const data = side === "cases" ? { cases } : { before: cases, after: cases };
    const command = ["operator", side === "cases" ? "batch" : "batch-diff"];
    const corrected = await cli(command, data);
    assert.equal(corrected.code, 0);
    const rows = cases.map((row, i) => i === index ? { ...row, anchors: missingDate } : row);
    const bad = await cli(command, { ...data, [side]: rows });
    assert.equal(bad.code, 3);
    const { error } = JSON.parse(bad.output);
    assert.equal(error.code, "ALB_CLI_INPUT");
    assert.equal(error.message, side + "[" + index + "]: CasePack anchors are invalid.");
    rows[index].anchors = input.anchors;
    assert.deepEqual(await cli(command, { ...data, [side]: rows }), corrected);
  }
  const malformed = await cli(["operator", "queue"], { cases: [cases[0], null] });
  assert.match(JSON.parse(malformed.output).error.message, /^cases\[1\]: Input has an invalid shape/);
  const invalid = await cli(["operator", "batch"], { cases: [{ ...cases[0], casePack: null }] });
  assert.equal(invalid.code, 3);
  assert.equal(JSON.parse(invalid.output).result.valid, false);
});

test("operator locates malformed string IDs and accepts both length limits", async () => {
  const input = jsonInvocation();
  const cases = ["7", "West.desk:_-" + "x".repeat(116)].map(id => ({ id, ...input }));
  for (const [side, index, id] of [["before", 0, "-West"], ["after", 1, "West desk"],
    ["cases", 0, ""], ["cases", 1, "x".repeat(129)]]) {
    const command = ["operator", side === "cases" ? "batch" : "batch-diff"];
    const data = side === "cases" ? { cases } : { before: cases, after: cases };
    const clean = await cli(command, data);
    assert.equal(clean.code, 0);
    const rows = cases.map((row, i) => i === index ? { ...row, id } : row);
    const invalid = await cli(command, { ...data, [side]: rows });
    assert.equal(invalid.code, 3);
    const { error } = JSON.parse(invalid.output);
    assert.equal(error.code, "ALB_OPERATOR_INPUT");
    assert.ok(error.message.startsWith(side + "[" + index + "]:"));
    assert.match(error.message, /1 to 128 ASCII characters/);
    if (id) assert.ok(!error.message.includes(id));
    rows[index].id = cases[index].id;
    assert.deepEqual(await cli(command, { ...data, [side]: rows }), clean);
  }
});

test("operator reports both source positions of a duplicate id within the same array", async () => {
  const input = jsonInvocation();
  const cases = ["zeta", "alpha", "beta"].map(id => ({ id, ...input }));
  for (const [side, first] of [["before", 0], ["after", 1], ["cases", 0]]) {
    const data = side === "cases" ? { cases } : { before: cases, after: cases };
    const command = ["operator", side === "cases" ? "queue" : "batch-diff"];
    const clean = await cli(command, data);
    assert.equal(clean.code, 0);
    const rows = [...cases, { ...cases[first] }];
    const invalid = await cli(command, { ...data, [side]: rows });
    assert.equal(invalid.code, 3);
    const { error } = JSON.parse(invalid.output);
    assert.equal(error.code, "ALB_OPERATOR_INPUT");
    assert.equal(error.message, side + "[3]: duplicate id first used at " + side + "[" + first + "].");
    rows.pop();
    assert.deepEqual(await cli(command, { ...data, [side]: rows }), clean);
  }
});

// operatorFixture() mints a fresh case on every call, so a tampered revision
// is derived from the same invocation it is compared with.
function tamperedInvocation(source) {
  const input = structuredClone(source);
  const bytes = Buffer.from(input.anchors.rawEvidence[0].bytesBase64, "base64");
  bytes[0] ^= 0x01;
  input.anchors.rawEvidence[0].bytesBase64 = bytes.toString("base64");
  return input;
}

test("operator compare exits 3 when the current case is invalid even without a regression", async () => {
  const valid = jsonInvocation();
  const tampered = tamperedInvocation(valid);

  // Both revisions carry the same tampered raw evidence: nothing regressed,
  // but the current assessment is invalid, so a CI gate must not pass it.
  const both = await cli(["operator", "compare"], { before: tampered, after: tampered });
  assert.equal(both.code, 3, both.output);
  const report = JSON.parse(both.output);
  assert.equal(report.ok, false);
  assert.equal(report.result.comparable, true);
  assert.equal(report.result.hasRegression, false);
  assert.equal(report.result.after.valid, false);

  // The sibling comparisons already treated the same input as invalid.
  for (const action of ["coverage-diff", "envelope-diff", "finding-diff", "anchor-diff"]) {
    const sibling = await cli(["operator", action], { before: tampered, after: tampered });
    assert.equal(sibling.code, 3, action);
    assert.equal(JSON.parse(sibling.output).ok, false, action);
  }

  // A regression still outranks the invalid current case, and clean input passes.
  const regressed = await cli(["operator", "compare"], { before: valid, after: tampered });
  assert.equal(regressed.code, 5, regressed.output);
  assert.equal(JSON.parse(regressed.output).result.hasRegression, true);
  const clean = await cli(["operator", "compare"], { before: valid, after: valid });
  assert.equal(clean.code, 0, clean.output);
  assert.equal(JSON.parse(clean.output).ok, true);
});

test("case-report CLI emits Markdown and CSV through the same verifier", async () => {
  const input = jsonInvocation();
  const markdown = await cli(["case-report", "--format", "markdown"], input);
  assert.equal(markdown.code, 0);
  assert.match(markdown.output, /^# Case report/);
  const csv = await cli(["case-report", "--format", "csv"], input);
  assert.equal(csv.code, 0);
  assert.match(csv.output, /^"casePackId",/);
  const invalid = await cli(["case-report", "--format", "markdown"], { casePack: null, anchors: input.anchors });
  assert.equal(invalid.code, 3);
  assert.match(invalid.output, /Verification: not valid/);
});
