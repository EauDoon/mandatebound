import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { before, test } from "node:test";
import { fileURLToPath } from "node:url";

const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const evidence = JSON.parse(await readFile(new URL("./fixtures/retained-governance-input.json", import.meta.url), "utf8"));
const missingBoth = {...evidence, anchors: {...evidence.anchors, rawEvidence: []}};
const missingBeta = {...evidence, anchors: {...evidence.anchors,
  rawEvidence: evidence.anchors.rawEvidence.filter(row => row.referenceId === "raw.alpha")}};
const actor = "desk-A";
const at = "2026-11-30T15:00:00.000Z";
const reason = "Reviewed the retained evidence changes.";
const zero = "sha256:" + "0".repeat(64);

// Independent canonical JSON for the retained fixture's plain data and independently supplied pins.
function canonical(value) {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value !== null && typeof value === "object") {
    return "{" + Object.keys(value).sort().map(key => JSON.stringify(key) + ":" + canonical(value[key])).join(",") + "}";
  }
  return JSON.stringify(value);
}
function hash(value) {
  return "sha256:" + createHash("sha256").update(canonical(value)).digest("hex");
}
function pin(record, field) {
  const {[field]: claimed, ...material} = record;
  const digest = hash(material);
  assert.equal(digest, claimed);
  return digest;
}
function heads(file) {
  const sequence = [];
  for (const event of file.events) {
    sequence.push(hash({format: file.format, previous: sequence.at(-1) ?? null, event}));
  }
  assert.equal(sequence.at(-1), file.head);
  return sequence;
}
function source(caseFile, invocation = evidence) {
  return {caseFile, expectedHead: heads(caseFile).at(-1), invocation};
}
function run(action, input, expected = 0, options = {}) {
  const args = [cli, "operator", action, "-", ...(options.store ? ["--store", options.store] : [])];
  const child = spawnSync(process.execPath, args, {encoding: "utf8", input: JSON.stringify(input), cwd: options.cwd});
  assert.ifError(child.error);
  assert.equal(child.status, expected, child.stdout + child.stderr);
  const response = JSON.parse(child.stdout);
  return response.result ?? response.error;
}
function refresh(file, invocation, why) {
  return run("case-refresh", {...source(file, invocation), at, actor, reason: why});
}
function review(file, invocation = evidence) {
  return run("case-review-changes", source(file, invocation));
}
function accept(file, invocation, record) {
  return run("case-acknowledge-changes", {...source(file, invocation), expectedReviewDigest: pin(record, "reviewDigest"), actor, at, reason});
}
function verify(caseFile, invocation, acknowledgment) {
  return {...source(caseFile, invocation), acknowledgment, expectedAcknowledgmentDigest: pin(acknowledgment, "acknowledgmentDigest")};
}
function referenceEdits(before, after) {
  const old = new Map(before.references.map(({id, ...state}) => [id, state]));
  const next = new Map(after.references.map(({id, ...state}) => [id, state]));
  const ids = [...new Set([...old.keys(), ...next.keys()])].sort();
  return ids.filter(id => canonical(old.get(id) ?? null) !== canonical(next.get(id) ?? null))
    .map(id => ({id, before: old.get(id) ?? null, after: next.get(id) ?? null}));
}

let intake, leftMid, rightMid, left, right, leftReview, rightReview, issued;

before(() => {
  intake = run("case-open", {actor, at, invocation: evidence});
  leftMid = refresh(intake, missingBoth, "Recheck local evidence availability.");
  rightMid = refresh(intake, missingBeta, "Recheck local evidence availability.");
  left = refresh(leftMid, evidence, "Restore original retained evidence.");
  right = refresh(rightMid, evidence, "Restore original retained evidence.");
  leftReview = review(left);
  rightReview = review(right);
  issued = accept(left, evidence, leftReview);
});

test("same terminal receipt with different intermediate references produces distinct independently replayed reviews", () => {
  assert.equal(leftReview.baselineReceipt, leftReview.assessmentReceipt);
  assert.equal(leftReview.assessmentReceipt, rightReview.assessmentReceipt);
  assert.notEqual(pin(leftReview, "reviewDigest"), pin(rightReview, "reviewDigest"));
  for (const [file, record, changedIds] of [[left, leftReview, ["raw.alpha", "raw.beta"]], [right, rightReview, ["raw.beta"]]]) {
    const revisions = heads(file);
    assert.equal(record.baselineHead, revisions[0]);
    assert.equal(record.reviewHead, revisions.at(-1));
    assert.equal(record.canAcknowledge, true);
    assert.equal(record.assessmentValid, true);
    assert.equal(record.steps.length, 2);
    for (const [index, step] of record.steps.entries()) {
      const before = file.events[index].basis, after = file.events[index + 1].basis;
      assert.equal(step.eventNumber, index + 2);
      assert.equal(step.eventHead, revisions[index + 1]);
      assert.equal(step.fromReceipt, before.receipt);
      assert.equal(step.toReceipt, after.receipt);
      assert.deepEqual(step.references, referenceEdits(before, after));
      assert.deepEqual(step.references.map(ref => ref.id), changedIds);
      for (const edit of step.references) {
        assert.deepEqual([edit.before.status, edit.after.status], index === 0 ? ["supplied", "missing"] : ["missing", "supplied"]);
      }
      for (const field of ["valid", "gaps"]) {
        assert.deepEqual(step.fields.find(row => row.field === field), {field, before: before[field], after: after[field]});
      }
    }
    assert.ok(!JSON.stringify(record).includes("bytesBase64"));
  }
});

test("a review digest binds the exact snapshot and the acting owner even when another snapshot has the same receipt", () => {
  const instruction = {...source(left), expectedReviewDigest: pin(leftReview, "reviewDigest"), actor, at, reason};
  for (const bad of [
    {...instruction, ...source(right)},
    {...instruction, expectedHead: right.head},
    {...instruction, expectedReviewDigest: zero},
    {...instruction, actor: "other-desk"},
  ]) run("case-acknowledge-changes", bad, 5);
  const disputed = run("case-act", {caseFile: left, expectedHead: heads(left).at(-1), event: {
    kind: "dispute", actor, at, id: "d1", reference: "raw.beta", reason: "This record still needs review."}});
  run("case-acknowledge-changes", {...instruction, ...source(disputed)}, 5);
  const updated = review(disputed);
  assert.deepEqual(updated.steps, leftReview.steps);
  assert.equal(updated.assessmentValid, true);
  assert.ok(updated.otherBlockers.includes("dispute/d1"));
  assert.notEqual(pin(updated, "reviewDigest"), pin(leftReview, "reviewDigest"));
  const accepted = accept(disputed, evidence, updated);
  const state = run("case-handoff", source(accepted.caseFile));
  assert.deepEqual(state.unreviewedChanges, []);
  assert.ok(state.blockers.includes("dispute/d1"));
  assert.deepEqual(state.blockers, updated.otherBlockers);
  const missingReview = review(leftMid, missingBoth);
  assert.equal(missingReview.assessmentValid, false);
  assert.ok(missingReview.otherBlockers.includes("assessment.invalid"));
  assert.ok(missingReview.otherBlockers.includes("evidence.missing/raw.alpha"));
  assert.ok(missingReview.otherBlockers.includes("evidence.missing/raw.beta"));
  const invalid = accept(leftMid, missingBoth, missingReview);
  const after = run("case-handoff", source(invalid.caseFile, missingBoth));
  assert.deepEqual(after.unreviewedChanges, []);
  assert.deepEqual(after.blockers, missingReview.otherBlockers);
});

test("the acknowledgment is a native v1 event and a legacy acknowledgment starts a fresh review interval", () => {
  const {caseFile, acknowledgment} = issued;
  const native = {kind: "acknowledge", actor, at, reason, receipt: leftReview.assessmentReceipt};
  assert.deepEqual(caseFile.events.at(-1), native);
  assert.deepEqual(run("case-act", {caseFile: left, expectedHead: heads(left).at(-1), event: native}), caseFile);
  assert.equal(acknowledgment.reviewHead, leftReview.reviewHead);
  assert.equal(acknowledgment.reviewDigest, pin(leftReview, "reviewDigest"));
  assert.equal(acknowledgment.acknowledgedHead, heads(caseFile).at(-1));
  assert.equal(acknowledgment.assessmentReceipt, leftReview.assessmentReceipt);
  const verified = run("case-verify-acknowledgment", verify(caseFile, evidence, acknowledgment));
  assert.equal(verified.relation, "tip");
  assert.equal(verified.laterRefreshCount, 0);
  assert.deepEqual(verified.review, leftReview);
  assert.deepEqual([verified.actor, verified.at, verified.reason], [actor, at, reason]);

  const legacy = run("case-act", {caseFile: right, expectedHead: heads(right).at(-1), event: native});
  const empty = review(legacy);
  assert.equal(empty.canAcknowledge, false);
  assert.deepEqual(empty.steps, []);
  run("case-acknowledge-changes", {...source(legacy), expectedReviewDigest: pin(empty, "reviewDigest"), actor, at, reason}, 5);
  const further = refresh(legacy, missingBeta, "Recheck beta after the earlier review.");
  const renewed = review(further, missingBeta);
  assert.equal(renewed.baselineHead, heads(legacy).at(-1));
  assert.equal(renewed.steps.length, 1);
  assert.equal(renewed.steps[0].eventNumber, further.events.length);
  assert.deepEqual(renewed.steps[0].references.map(ref => ref.id), ["raw.beta"]);
  run("case-verify-acknowledgment", verify(legacy, evidence, acknowledgment), 5);
});

test("native custody can adopt and retry the reviewed event after an intervening refresh", async t => {
  const root = await mkdtemp(join(tmpdir(), "evidence change custody "));
  t.after(() => rm(root, {recursive: true, force: true}));
  const store = join(root, "desk");
  run("custody-init", source(left), 0, {store});
  const request = {expectedHead: heads(left).at(-1), event: issued.caseFile.events.at(-1)};
  const adopted = run("custody-act", request, 0, {store});
  assert.equal(adopted.committedHead, issued.acknowledgment.acknowledgedHead);
  assert.equal(adopted.replayed, false);
  const changed = run("custody-refresh", {expectedHead: adopted.committedHead, invocation: missingBoth, actor, at,
    reason: "Later evidence is unavailable."}, 0, {store});
  const retry = run("custody-act", request, 0, {store});
  assert.equal(retry.replayed, true);
  assert.equal(retry.committedHead, adopted.committedHead);
  const live = run("custody-export", {expectedHead: changed.committedHead, invocation: missingBoth}, 0, {store});
  const verified = run("case-verify-acknowledgment", verify(live.caseFile, evidence, issued.acknowledgment));
  assert.equal(verified.relation, "ancestor");
  assert.equal(verified.confirmedHead, heads(live.caseFile).at(-1));
  assert.equal(verified.acknowledgedHead, adopted.committedHead);
  assert.equal(verified.reviewDigest, pin(leftReview, "reviewDigest"));
  assert.equal(verified.laterRefreshCount, 1);
  run("case-verify-acknowledgment", verify(live.caseFile, missingBoth, issued.acknowledgment), 5);
});

test("a fresh recipient reconstructs the historical review from separate pins and rejects validly rehashed substitutions", async t => {
  const target = await mkdtemp(join(tmpdir(), "restored evidence changes "));
  t.after(() => rm(target, {recursive: true, force: true}));
  const file = refresh(issued.caseFile, missingBeta, "Review new availability on a later desk.");
  const acknowledgment = issued.acknowledgment;
  const artifacts = {caseFile: file, invocation: evidence, acknowledgment};
  const pins = {expectedHead: heads(file).at(-1), expectedAcknowledgmentDigest: pin(acknowledgment, "acknowledgmentDigest")};
  await writeFile(join(target, "export.json"), JSON.stringify(artifacts));
  await writeFile(join(target, "pins.json"), JSON.stringify(pins));
  const packet = JSON.parse(await readFile(join(target, "export.json"), "utf8"));
  const trusted = JSON.parse(await readFile(join(target, "pins.json"), "utf8"));
  const input = {...packet, ...trusted};
  const verified = run("case-verify-acknowledgment", input, 0, {cwd: target});
  assert.equal(verified.confirmedHead, trusted.expectedHead);
  assert.deepEqual(verified.review, leftReview);
  assert.deepEqual((await readdir(target)).sort(), ["export.json", "pins.json"]);
  run("case-verify-acknowledgment", {...input, expectedHead: right.head}, 5);
  run("case-verify-acknowledgment", {...input, expectedAcknowledgmentDigest: zero}, 5);
  const {acknowledgmentDigest: original, ...material} = acknowledgment;
  const substituted = {...material, reviewDigest: pin(rightReview, "reviewDigest")};
  const counterfeit = hash(substituted);
  assert.notEqual(original, counterfeit);
  run("case-verify-acknowledgment", {...input, acknowledgment: {...substituted, acknowledgmentDigest: counterfeit},
    expectedAcknowledgmentDigest: counterfeit}, 5);
});

test("structurally valid historical journal metadata exposes added, removed and descriptor-changed references", () => {
  // This test supplies synthetic intake metadata. The retained fixture is reassessed only for the current tip.
  const historical = structuredClone(intake);
  const oldEvent = historical.events[0];
  const basis = oldEvent.basis;
  const currentAlpha = basis.references.find(row => row.id === "raw.alpha");
  const oldAlpha = {...currentAlpha, descriptor: hash({fixture: "historical-alpha-descriptor"})};
  const oldGamma = {id: "raw.gamma", status: "missing", descriptor: hash({fixture: "historical-gamma-descriptor"})};
  basis.references = [oldAlpha, oldGamma];
  basis.receipt = hash({fixture: "structural-history", references: basis.references});
  historical.head = hash({format: historical.format, event: oldEvent, previous: null});
  const restored = refresh(historical, evidence, "Reassess the current retained evidence.");
  const report = review(restored);
  const [step] = report.steps;
  assert.equal(report.steps.length, 1);
  assert.equal(report.baselineHead, heads(historical)[0]);
  assert.equal(report.assessmentValid, true);
  assert.equal(step.fromReceipt, basis.receipt);
  assert.equal(step.toReceipt, intake.events[0].basis.receipt);
  assert.deepEqual(step.references, referenceEdits(basis, restored.events[1].basis));
  const [changed, added, removed] = step.references;
  assert.deepEqual(step.references.map(edit => edit.id), ["raw.alpha", "raw.beta", "raw.gamma"]);
  assert.equal(changed.before.status, changed.after.status);
  assert.equal(changed.before.descriptor, oldAlpha.descriptor);
  assert.equal(changed.after.descriptor, currentAlpha.descriptor);
  assert.equal(added.before, null);
  assert.equal(added.after.status, "supplied");
  assert.deepEqual(removed.before, {status: oldGamma.status, descriptor: oldGamma.descriptor});
  assert.equal(removed.after, null);
  pin(report, "reviewDigest");
});
