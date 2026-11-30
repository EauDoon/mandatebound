import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

const cliPath = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const invocation = JSON.parse(await readFile(new URL("./fixtures/retained-governance-input.json", import.meta.url)));
const at = "2026-11-30T15:00:00.000Z";
const missingHead = "sha256:" + "0".repeat(64);
const privateNote = "Recover retained evidence from the offline review desk.";
let temporary;
let original, fork, later, independent, prior, current, initial, firstRequest, input;

function cli(action, input, { directory, exit = 0 } = {}) {
  const args = [cliPath, "operator", action, "-"];
  if (directory) args.push("--store", directory);
  const processResult = spawnSync(process.execPath, args, { input: JSON.stringify(input), encoding: "utf8" });
  assert.ifError(processResult.error);
  assert.equal(processResult.status, exit, processResult.stderr + processResult.stdout);
  return JSON.parse(processResult.stdout);
}
function movement(expectedHead, actor, to) {
  return { expectedHead, event: { at, actor, kind: "transfer", to, reason: privateNote } };
}
function adopt(directory, caseFile) {
  return cli("custody-init", { expectedHead: caseFile.head, caseFile, invocation }, { directory }).result;
}
function exported(directory, receipt) {
  return cli("custody-export", { expectedHead: receipt.committedHead, invocation }, { directory }).result.caseFile;
}
function successor(directory, request) {
  const receipt = cli("custody-act", request, { directory }).result;
  return { receipt, caseFile: exported(directory, receipt) };
}
function alternate({ caseFile }) { return { caseFile, expectedHead: caseFile.head }; }
function reconcile(participants, exit = 0, changes = {}) {
  return cli("reconcile-receipts", { ...input, participants, ...changes }, { exit });
}
function byId(result) { return Object.fromEntries(result.participants.map(item => [item.id, item])); }

before(async () => {
  // Use the previous custody workflow's CLI and v1 receipt format to build
  // all receipts. The input fixture carries only retained synthetic evidence.
  temporary = await mkdtemp(join(tmpdir(), "portable receipt review "));
  const adopted = join(temporary, "adopted");
  original = cli("case-open", { actor: "intake", at, invocation }).result;
  initial = adopt(adopted, original);
  firstRequest = movement(original.head, "intake", "review-one");
  prior = successor(adopted, firstRequest);
  current = successor(adopted, movement(prior.receipt.committedHead, "review-one", "review-two"));
  input = { caseFile: current.caseFile, expectedHead: current.receipt.committedHead, invocation };
  // This real successor arrived after the custodian made the pinned export.
  later = successor(adopted, movement(current.caseFile.head, "review-two", "review-three"));

  const sibling = join(temporary, "sibling");
  adopt(sibling, prior.caseFile);
  fork = successor(sibling, movement(prior.caseFile.head, "review-one", "other-desk"));

  const separate = join(temporary, "independent");
  const otherOpening = cli("case-open", { actor: "another-intake", at, invocation }).result;
  independent = { receipt: adopt(separate, otherOpening), caseFile: otherOpening };
});
after(async () => { if (temporary) await rm(temporary, { recursive: true, force: true }); });

test("portable reconciliation matches genuine v1 receipts to a pinned export and recovers an earlier exact request", () => {
  const rows = [
    { id: "tip", receipt: current.receipt },
    { id: "missing-reply", receipt: null, attempt: firstRequest },
    { id: "earlier", receipt: prior.receipt },
    { id: "intake", receipt: initial },
  ];
  const report = reconcile(rows).result;
  assert.equal(report.format, "MandateBoundCustodyReconciliation/v1");
  assert.equal(report.needsReview, false);
  assert.equal(report.identityAuthenticated, false);
  assert.equal(report.sourceTruth, "unknown");
  assert.equal(report.legalEffect, "not-determined");
  assert.deepEqual(report.outstanding, []);
  assert.deepEqual(report.participants.map(row => row.id), ["earlier", "intake", "missing-reply", "tip"]);
  const items = byId(report);
  assert.equal(items.earlier.status, "adopted-ancestor");
  assert.equal(items.earlier.eventsBehindTip, 1);
  assert.equal(items.intake.eventsBehindTip, 2);
  assert.equal(items.tip.status, "adopted-tip");
  assert.equal(items.tip.participantHead, current.caseFile.head);
  assert.equal(items["missing-reply"].status, "prior-request-adopted");
  assert.equal(items["missing-reply"].proposedHead, prior.caseFile.head);
  assert.deepEqual(reconcile([...rows].reverse()).result, report);
  for (const field of [privateNote, "bytesBase64", "review-two"]) assert.ok(!JSON.stringify(report).includes(field));
});

test("a pinned participant journal distinguishes a shared fork, a later revision and an unrelated intake", () => {
  const report = reconcile([
    { id: "foreign", receipt: independent.receipt, alternate: alternate(independent) },
    { id: "fork", receipt: fork.receipt, alternate: alternate(fork) },
    { id: "future", receipt: later.receipt, alternate: alternate(later) },
    { id: "bare", receipt: fork.receipt },
  ], 5).result;
  assert.equal(report.needsReview, true);
  const items = byId(report);
  assert.equal(items.foreign.status, "unrelated");
  assert.equal(items.fork.status, "divergent");
  assert.equal(items.fork.sharedHead, prior.caseFile.head);
  assert.equal(items.future.status, "ahead-of-export");
  assert.equal(items.bare.status, "unlocated");
  assert.ok(items.bare.nextAction);
  // A receipt for an intermediate point on a branch may be paired with a
  // longer participant journal. The receipt's position governs classification.
  const earlier = reconcile([{ id: "desk", receipt: prior.receipt, alternate: alternate(fork) }]).result;
  assert.equal(earlier.participants[0].status, "adopted-ancestor");
});

test("outstanding recovery separates a displaced request, a later attempt and a missing base", () => {
  const report = reconcile([
    { id: "competed", receipt: null, attempt: movement(prior.caseFile.head, "review-one", "other-desk") },
    { id: "later", receipt: null, attempt: movement(current.caseFile.head, "review-two", "review-three") },
    { id: "unknown-base", receipt: null, attempt: movement(missingHead, "review-one", "review-two") },
    { id: "missing", receipt: null },
  ], 5).result;
  const rows = byId(report);
  assert.equal(rows.competed.status, "competing-successor");
  assert.equal(rows.competed.proposedHead, fork.caseFile.head);
  assert.equal(rows.later.status, "no-adopted-successor");
  assert.equal(rows.later.proposedHead, later.caseFile.head);
  assert.equal(rows["unknown-base"].status, "base-unlocated");
  assert.equal(rows.missing.status, "receipt-missing");
  assert.deepEqual(report.outstanding, report.participants.map(({ id, nextAction }) => ({ id, nextAction })));
  assert.ok(Object.values(rows).every(item => item.nextAction));
});

test("wrong pins, tampering, ambiguous receipts and changed evidence cannot produce a reconciliation report", () => {
  const tip = { id: "tip", receipt: current.receipt };
  const tampered = structuredClone(current.caseFile);
  tampered.events.at(-1).to = "elsewhere";
  const changed = { ...invocation, anchors: { ...invocation.anchors, rawEvidence: [] } };
  for (const patch of [
    { expectedHead: original.head }, { caseFile: tampered }, { invocation: changed },
  ]) assert.ok(reconcile([tip], 5, patch).error);
  assert.ok(reconcile([tip, tip], 3).error);
  assert.ok(reconcile([{ ...tip, receipt: { ...current.receipt, replayed: "true" } }], 3).error);
  assert.ok(reconcile([{ ...tip, attempt: firstRequest }], 3).error);
  assert.ok(reconcile([{ id: "fork", receipt: fork.receipt, alternate: { ...alternate(fork), expectedHead: original.head } }], 5).error);
  assert.ok(reconcile([{ ...tip, alternate: alternate(fork) }], 3).error);
});

test("matching receipts still expose an invalid evidence assessment; oversized participant or witness sets fail", () => {
  const changed = { ...invocation, anchors: { ...invocation.anchors, rawEvidence: [] } };
  const file = cli("case-open", { actor: "intake", at, invocation: changed }).result;
  const dir = join(temporary, "missing-evidence");
  const receipt = cli("custody-init", { caseFile: file, expectedHead: file.head, invocation: changed }, { directory: dir }).result;
  const snapshot = { caseFile: file, expectedHead: file.head, invocation: changed };
  const matched = reconcile([{ id: "intake", receipt }], 0, snapshot).result;
  assert.equal(matched.participants[0].status, "adopted-tip");
  assert.equal(matched.needsReview, false);
  assert.equal(matched.assessmentValid, false);
  assert.equal(matched.readyForEvidenceDisposition, false);

  const participants = Array.from({ length: 33 }, (_, i) => ({ id: "desk-" + i, receipt }));
  assert.ok(reconcile(participants, 3, snapshot).error);
  const witnesses = participants.slice(0, 9).map(row => ({ ...row, alternate: { caseFile: file, expectedHead: file.head } }));
  assert.ok(reconcile(witnesses, 3, snapshot).error);
});
