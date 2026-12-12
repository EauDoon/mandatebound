import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { createAssessmentReceipt, planCaseCollection, triageCase } from "../dist/index.js";
import { actOnGovernanceCase, handoffGovernanceCase, openGovernanceCase, refreshGovernanceCase, sha256Digest } from "../dist/index.js";
import { operatorFixture } from "./fixtures/operator-fixture.mjs";

const at = "2026-11-30T12:00:00.000Z";
const actor = "owner";
const why = "Reviewed the retained evidence.";
function inputs() {
  const { pack: casePack, anchors } = operatorFixture();
  return { full: { casePack, anchors }, missing: { casePack, anchors: { ...anchors, rawEvidence: [] } } };
}
function act(file, kind, args) {
  return actOnGovernanceCase(file, file.head, { at, actor, kind, ...args });
}
function inspect(file, input) { return handoffGovernanceCase(file, file.head, input); }
function cli(action, input, expected = 0) {
  const bin = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
  const run = spawnSync(process.execPath, [bin, "operator", action, "-"], { input: JSON.stringify(input), encoding: "utf8" });
  assert.equal(run.status, expected, run.stdout + run.stderr);
  const parsed = JSON.parse(run.stdout);
  return parsed.result ?? parsed.error;
}
function wire(input) {
  return { ...input, anchors: { ...input.anchors, rawEvidence: input.anchors.rawEvidence.map(({referenceId, bytes}) =>
    ({ referenceId, bytesBase64: Buffer.from(bytes).toString("base64") })) } };
}

test("intake and refresh bind the same receipt, gaps and descriptors as independent assessments", () => {
  const { full, missing } = inputs();
  const original = openGovernanceCase(missing, actor, at);
  const refreshed = refreshGovernanceCase(original, original.head, full, actor, at, why);
  for (const [file, input] of [[original, missing], [refreshed, full]]) {
    const { basis } = inspect(file, input);
    assert.equal(basis.receipt, createAssessmentReceipt(input).receiptDigest);
    assert.deepEqual(basis.gaps, triageCase(input).items.map(item => item.area + "." + item.status));
    assert.deepEqual(basis.references, planCaseCollection(input).requests.map(item => ({
      id: item.referenceId, status: item.status, descriptor: sha256Digest([item.expectedDigests, item.expectedByteLengths]),
    })));
  }
  assert.notEqual(original.head, refreshed.head);
  assert.throws(() => handoffGovernanceCase(refreshed, original.head, full));
});

test("verified intake, real CLI request, recovery, independent review and reopening", () => {
  const { missing, full } = inputs();
  let evidence = wire(missing);
  let file = cli("case-open", { invocation: evidence, actor, at });
  const opened = file;
  let head = file.head;
  const envelope = () => ({ caseFile: file, expectedHead: head });
  const brief = () => cli("case-handoff", { ...envelope(), invocation: evidence });
  const advance = (kind, args, expected = 0) => {
    const next = cli("case-act", { ...envelope(), event: { kind, actor, at, ...args } }, expected);
    if (expected === 0) { file = next; head = next.head; }
  };
  assert.equal(brief().basis.valid, false);
  advance("request", { id: "r1", reference: "raw.alpha", assignee: "collector", reason: why });
  advance("close-request", { id: "r1", outcome: "fulfilled", reason: why }, 5);
  advance("dispute", { id: "d1", reference: "raw.beta", reason: "Capture provenance disputed." });
  const refreshed = cli("case-refresh", { ...envelope(), invocation: wire(full), actor, at, reason: why });
  file = refreshed; head = refreshed.head; evidence = wire(full);
  let review = brief();
  assert.ok(review.blockers.includes("request/r1") && review.blockers.includes("dispute/d1"));
  assert.ok(review.unreviewedChanges.includes("references"));
  const receipt = review.basis.receipt;
  const proposal = { disposition: "evidence-reviewed", reviewer: "reviewer", reason: why, receipt };
  advance("propose", proposal, 5);
  advance("acknowledge", { receipt, reason: why });
  advance("close-request", { id: "r1", outcome: "fulfilled", reason: why });
  advance("resolve", { id: "d1", reason: "Operator compared the preserved capture." });
  advance("transfer", { to: "lead", reason: why });
  advance("propose", proposal, 5);
  advance("propose", { ...proposal, actor: "lead" });
  advance("review", { actor: "lead", outcome: "accepted", reason: why }, 5);
  advance("review", { actor: "reviewer", outcome: "returned", reason: "Clarify rationale." });
  advance("propose", { ...proposal, actor: "lead", reason: "Reviewed both asserted capture references." });
  advance("review", { actor: "reviewer", outcome: "accepted", reason: why });
  review = brief();
  assert.equal(review.phase, "closed");
  assert.equal(review.requests[0].status, "fulfilled");
  assert.equal(review.disputes[0].resolution, "Operator compared the preserved capture.");
  assert.deepEqual(review.decisions.map(p => p.outcome), ["returned", "accepted"]);
  advance("reopen", { actor: "lead", reason: "Additional review requested." });
  assert.equal(brief().phase, "open");
  assert.equal(opened.events.length, 1);
  assert.equal(brief().legalEffect, "not-determined");
  assert.ok(!JSON.stringify(file).includes("bytesBase64"));
});

test("assessments supersede pending proposals, wrong evidence and old approval fail", () => {
  const { full, missing } = inputs();
  const file = openGovernanceCase(full, actor, at);
  const { receipt } = inspect(file, full).basis;
  const proposal = { disposition: "evidence-reviewed", reviewer: "peer", receipt, reason: why };
  assert.throws(() => act(file, "propose", { ...proposal, reviewer: "OWNER" }), /distinct/);
  const pending = act(file, "propose", proposal);
  const changed = refreshGovernanceCase(pending, pending.head, missing, actor, at, why);
  const brief = inspect(changed, missing);
  assert.equal(brief.phase, "open");
  assert.equal(brief.decisions[0].outcome, "superseded");
  assert.throws(() => act(changed, "review", { actor: "peer", outcome: "accepted", reason: why }));
  assert.throws(() => inspect(changed, full), /Supplied evidence differs/);
  assert.throws(() => refreshGovernanceCase(changed, changed.head, missing, actor, at, why), /already/);
  assert.throws(() => act(changed, "acknowledge", {receipt, reason: why}), /matching/);
  const escalation = act(changed, "propose", { ...proposal, disposition: "escalate", receipt: brief.basis.receipt });
  const escalated = act(escalation, "review", { actor: "peer", outcome: "accepted", reason: why });
  assert.equal(inspect(escalated, missing).readyForEvidenceDisposition, false);
  assert.throws(() => refreshGovernanceCase(escalated, escalated.head, full, actor, at, why), /Reopen/);
});

test("invalid transitions, forks, duplicate requests, withdrawal and tampered imports", () => {
  const { missing, full } = inputs();
  const file = openGovernanceCase(missing, actor, at);
  const event = { kind: "request", at, actor, id: "key", reference: "raw.alpha", assignee: "collector", reason: why };
  const withRequest = actOnGovernanceCase(file, file.head, event);
  for (const change of [{ id: "second" }, { reference: "raw.beta" }]) {
    assert.throws(() => actOnGovernanceCase(withRequest, withRequest.head, { ...event, ...change }));
  }
  const withdrawn = act(withRequest, "close-request", { id: "key", outcome: "withdrawn", reason: why });
  assert.ok(inspect(withdrawn, missing).blockers.some(id => id.includes("raw.alpha")));
  assert.throws(() => act(withdrawn, "close-request", {id: "key", outcome: "fulfilled", reason: why}));
  const tampered = structuredClone(withRequest);
  tampered.events[1].assignee = "changed";
  tampered.head = sha256Digest({format: file.format, previous: file.head, event: tampered.events[1]});
  assert.throws(() => handoffGovernanceCase(tampered, withRequest.head, missing), /head differs/);
  assert.throws(() => actOnGovernanceCase(withRequest, file.head, event), /head differs/);
  assert.throws(() => handoffGovernanceCase(file, withRequest.head, missing));
  assert.throws(() => openGovernanceCase({casePack: null, anchors: full.anchors}, actor, at));
  assert.throws(() => act(file, "request", { ...event, at: "2000-01-01T00:00:00.000Z" }));
  assert.throws(() => act(file, "refresh", {basis: { valid:true }}));
  assert.throws(() => act(file, "transfer", {to:"owner", reason:why}));
  assert.throws(() => act(file, "transfer", {to:"alice", reason:"\u202eoperator"}));
  assert.throws(() => act(file, "resolve", { id: "missing", reason: why }));
  assert.throws(() => act(file, "dispute", { id: "d", reference: "unknown", reason: why }));
  assert.throws(() => act(file, "reopen", {reason: why}));
  assert.throws(() => act(file, "unrecognized", {}));
  assert.throws(() => act(file, "transfer", {to:"alice", reason:why, extra:1}));
  assert.equal(inspect(withRequest, missing).requests[0].assignee, "collector");
});
