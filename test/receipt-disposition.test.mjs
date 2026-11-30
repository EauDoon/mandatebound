import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const invocation = JSON.parse(await readFile(new URL("./fixtures/retained-governance-input.json", import.meta.url)));
const at = "2026-11-30T15:00:00.000Z";
const decision = { actor: "desk-A", at, outcome: "retain-adopted-history", reason: "Custodian checked the two offline histories." };
let root, initial, adopted, competing, source, record, missingSource;

// Independent oracle for the bounded JSON values in these fixtures. No SDK
// serializing, hashing, or journal helpers are used to compute either pin.
function encode(value) {
  if (Array.isArray(value)) return "[" + value.map(encode).join(",") + "]";
  if (value && typeof value === "object") {
    const entries = Object.keys(value).sort().map(key => JSON.stringify(key) + ":" + encode(value[key]));
    return "{" + entries.join(",") + "}";
  }
  return JSON.stringify(value);
}
function hash(value) { return "sha256:" + createHash("sha256").update(encode(value)).digest("hex"); }
function independentHead(file) {
  let previous = null;
  for (const event of file.events) previous = hash({ event, format: "MandateBoundGovernanceCase/v1", previous });
  assert.equal(file.head, previous);
  return previous;
}
function decisionPin(value) {
  const { decisionDigest, ...boundFields } = value;
  const calculated = hash(boundFields);
  assert.equal(decisionDigest, calculated);
  return calculated;
}
function run(action, input, exit = 0, dir) {
  const args = [cli, "operator", action, "-"];
  if (dir) args.push("--store", dir);
  const p = spawnSync(process.execPath, args, { input: JSON.stringify(input), encoding: "utf8" });
  assert.ifError(p.error);
  assert.equal(p.status, exit, p.stderr + p.stdout);
  return JSON.parse(p.stdout);
}
function act(file, event) {
  return run("case-act", { caseFile: file, expectedHead: independentHead(file), event: { actor: "desk-A", at, ...event } }).result;
}
function dispute(id) {
  return { kind: "dispute", reference: "raw.alpha", id, reason: "Retain the original capture for review." };
}
function branch(directory, event) {
  const dir = join(root, directory);
  run("custody-init", { caseFile: initial, expectedHead: independentHead(initial), invocation }, 0, dir);
  const receipt = run("custody-act", { expectedHead: initial.head, event: { actor: "desk-A", at, ...event } }, 0, dir).result;
  const file = run("custody-export", { expectedHead: receipt.committedHead, invocation }, 0, dir).result.caseFile;
  assert.equal(receipt.committedHead, independentHead(file));
  return { file, receipt };
}
function atFile(file, evidence = invocation) { return { ...source, caseFile: file, expectedHead: independentHead(file), invocation: evidence }; }
function decide(s, changes = {}, exit = 0) { return run("decide-receipt", { source: s, decision: { ...decision, ...changes } }, exit); }
function review(current, exit = 0, overrides = {}) {
  return run("review-receipt-decision", { original: source, current, record, expectedDecisionDigest: decisionPin(record), ...overrides }, exit);
}

before(async () => {
  root = await mkdtemp(join(tmpdir(), "mandatebound independent decision "));
  initial = run("case-open", { actor: "desk-A", at, invocation }).result;
  adopted = branch("retained", dispute("primary"));
  competing = branch("alternate", dispute("competing"));
  source = {
    caseFile: adopted.file, expectedHead: independentHead(adopted.file), invocation,
    participant: { id: "operator-log", receipt: competing.receipt, alternate: {
      caseFile: competing.file, expectedHead: independentHead(competing.file),
    } },
  };
  missingSource = { ...source, participant: { id: source.participant.id, receipt: competing.receipt } };
  record = decide(source).result;
});
after(async () => { if (root) await rm(root, { recursive: true, force: true }); });

test("independent case-chain and decision pins bind the owner, participant, rationale and witnessed fork", () => {
  assert.equal(record.format, "MandateBoundReceiptDisposition/v1");
  assert.equal(record.caseHead, independentHead(adopted.file));
  assert.equal(record.eventCount, adopted.file.events.length);
  assert.equal(record.participantId, source.participant.id);
  assert.equal(record.submissionDigest, hash(source.participant));
  assert.equal(record.identityAuthenticated, false);
  assert.equal(record.finding.status, "divergent");
  assert.equal(record.finding.sharedHead, independentHead(initial));
  assert.equal(record.actor, decision.actor);
  assert.equal(record.outcome, decision.outcome);
  assert.equal(record.reason, decision.reason);
  const retainedPin = decisionPin(record);
  assert.deepEqual(decide(source).result, record);
  assert.notEqual(decisionPin(decide(source, { reason: "Corrected custodian finding." }).result), retainedPin);
  const unchanged = review(source).result;
  assert.equal(unchanged.verdict, "applicable");
  assert.equal(unchanged.canCarryForward, true);
  assert.equal(unchanged.ownerFollowUpRequired, false);
  assert.deepEqual(unchanged.changes, []);
  assert.ok(!JSON.stringify(unchanged).includes(decision.reason));
  assert.ok(!JSON.stringify(record).includes("bytesBase64"));
});

test("a benign descendant carries the disposition; equivalent owners at the endpoints cannot conceal intervening transfers", () => {
  const benign = act(adopted.file, dispute("followup"));
  const continued = review(atFile(benign)).result;
  assert.equal(continued.verdict, "applicable");
  assert.deepEqual(continued.changes, []);
  const moved = act(benign, { kind: "transfer", to: "desk-B", reason: "Temporary cover." });
  const back = act(moved, { actor: "desk-B", kind: "transfer", to: "desk-A", reason: "Original custodian returned." });
  const changed = review(atFile(back), 5).result;
  assert.equal(changed.verdict, "reassess");
  assert.equal(changed.canCarryForward, false);
  assert.ok(changed.changes.includes("ownership-transfer"));
});

test("intervening evidence changes and a closed and reopened case require fresh review", () => {
  const missing = { ...invocation, anchors: { ...invocation.anchors, rawEvidence: [] } };
  const refresh = (file, evidence) => run("case-refresh", { caseFile: file, expectedHead: independentHead(file), invocation: evidence,
    actor: "desk-A", at, reason: "Recheck evidence availability." }).result;
  const restored = refresh(refresh(adopted.file, missing), invocation);
  const refreshed = review(atFile(restored), 5).result;
  assert.equal(refreshed.verdict, "reassess");
  assert.ok(refreshed.changes.includes("evidence-refresh"));
  const basis = run("case-handoff", { caseFile: adopted.file, expectedHead: independentHead(adopted.file), invocation }).result.basis;
  const proposal = act(adopted.file, { kind: "propose", reviewer: "reviewer-two", disposition: "escalate", receipt: basis.receipt, reason: "Evidence remains disputed." });
  const closed = act(proposal, { actor: "reviewer-two", kind: "review", outcome: "accepted", reason: "Accepted for escalation." });
  assert.ok(decide(atFile(closed), {}, 5).error);
  const reopened = act(closed, { kind: "reopen", reason: "New reviewer requested." });
  const reviewed = review(atFile(reopened), 5).result;
  assert.equal(reviewed.canCarryForward, false);
  assert.ok(reviewed.changes.includes("case-reopened"));
});

test("a valid alternate journal is outside adopted ancestry; a new witness and changed status remain distinguishable", () => {
  const other = review(atFile(competing.file), 5).result;
  assert.equal(other.verdict, "not-descendant");
  assert.deepEqual(other.changes, ["history-diverged"]);
  assert.equal(other.canCarryForward, false);
  const beforeDecision = review(atFile(initial), 5).result;
  assert.equal(beforeDecision.verdict, "not-descendant");
  assert.deepEqual(beforeDecision.changes, ["snapshot-precedes-decision"]);
  const separate = run("case-open", { actor: "another-intake", at, invocation }).result;
  const unrelated = review(atFile(separate), 5).result;
  assert.deepEqual(unrelated.changes, ["different-intake"]);
  assert.ok(decide(missingSource, {}, 5).error);
  const investigate = decide(missingSource, { outcome: "investigate" }).result;
  assert.equal(investigate.finding.status, "unlocated");
  const openInvestigation = review(missingSource, 0, { original: missingSource, record: investigate, expectedDecisionDigest: decisionPin(investigate) }).result;
  assert.equal(openInvestigation.ownerFollowUpRequired, true);
  const supplied = review(source, 5, { original: missingSource, record: investigate, expectedDecisionDigest: decisionPin(investigate) }).result;
  assert.ok(supplied.changes.includes("participant-submission"));
  assert.ok(supplied.changes.includes("finding-changed"));
  assert.equal(supplied.originalStatus, "unlocated");
  assert.equal(supplied.currentStatus, "divergent");
  const replayed = { ...source.participant, receipt: { ...competing.receipt, replayed: true } };
  const revised = review({ ...source, participant: replayed }, 5).result;
  assert.ok(revised.changes.includes("participant-submission"));
  assert.equal(revised.currentStatus, "divergent");
});

test("stale pins, a forged decision, a substituted original source and relabelled participant fail", () => {
  const pin = decisionPin(record);
  assert.ok(review(source, 5, { expectedDecisionDigest: hash("stale") }).error);
  assert.ok(review(source, 5, { record: { ...record, reason: "Changed after filing." } }).error);
  const { decisionDigest: ignored, ...forged } = { ...record, caseHead: competing.file.head };
  const rewritten = { ...forged, decisionDigest: hash(forged) };
  assert.notEqual(rewritten.decisionDigest, pin);
  assert.ok(review(source, 5, { record: rewritten, expectedDecisionDigest: pin }).error);
  assert.ok(review(source, 5, { original: missingSource }).error);
  assert.ok(review({ ...source, expectedHead: initial.head }, 5).error);
  assert.ok(review({ ...source, participant: { ...source.participant, id: "renamed" } }, 3).error);
  assert.ok(decide(source, { actor: "desk-B" }, 5).error);
  assert.ok(decide(source, { at: "2026-11-30T14:59:59.999Z" }, 5).error);
});

test("a reconstructed competing request supports retention, while accepted receipts and missing requests do not", () => {
  const attempt = { expectedHead: independentHead(initial), event: competing.file.events.at(-1) };
  const withAttempt = { ...source, participant: { id: "no-reply-desk", receipt: null, attempt } };
  const result = decide(withAttempt).result;
  assert.equal(result.finding.status, "competing-successor");
  assert.equal(result.finding.proposedHead, independentHead(competing.file));
  assert.equal(result.finding.adoptedSuccessor, independentHead(adopted.file));
  assert.equal(result.submissionDigest, hash(withAttempt.participant));
  assert.equal(result.decisionDigest, decisionPin(result));
  const accepted = { ...source, participant: { id: source.participant.id, receipt: adopted.receipt } };
  assert.ok(decide(accepted, { outcome: "investigate" }, 5).error);
  const missing = { ...source, participant: { id: "no-reply-desk", receipt: null } };
  assert.ok(decide(missing, {}, 5).error);
  assert.ok(decide(source, { reason: "not a single line\nsecond line" }, 3).error);
});
