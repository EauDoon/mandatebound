import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { before, test } from "node:test";

const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const invocation = JSON.parse(await readFile(new URL("./fixtures/retained-governance-input.json", import.meta.url), "utf8"));
const at = "2026-11-30T15:00:00.000Z";
const actor = "desk-A";
const note = "Locally checked competing desk instructions.";
const zero = "sha256:" + "0".repeat(64);

function run(name, input, expected = 0, directory) {
  const result = spawnSync(process.execPath, [cli, "operator", name, "-", ...(directory ? ["--store", directory] : [])], { input: JSON.stringify(input), encoding: "utf8" });
  assert.ifError(result.error);
  assert.equal(result.status, expected, result.stdout + result.stderr);
  return JSON.parse(result.stdout);
}
// An independent canonical JSON + SHA-256 implementation for the fixture's JSON subset.
function canonical(value) {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value && typeof value === "object") {
    return "{" + Object.keys(value).sort().map(k => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
  }
  return JSON.stringify(value);
}
function hash(value) { return "sha256:" + createHash("sha256").update(canonical(value)).digest("hex"); }
function decisionPin(record) {
  const { decisionDigest, ...material } = record;
  const pin = hash(material);
  assert.equal(decisionDigest, pin);
  return pin;
}
function registerPin(register) {
  let previous = null;
  for (const entry of register.entries) previous = hash({ format: register.format, previous, entry });
  assert.equal(previous, register.head);
  return previous;
}
function act(file, kind, fields) {
  return run("case-act", {caseFile: file, expectedHead: file.head, event: {kind, actor, at, reason: note, ...fields}}).result;
}
function issue(source, outcome, reason = note, who = actor) {
  return run("decide-receipt", { source, decision: {actor: who, at, outcome, reason} }).result;
}
function registration(source, record, register = null, supersedes = null, pin = register?.head ?? null) {
  return { source, record, expectedDecisionDigest: decisionPin(record), register, expectedRegisterHead: pin, supersedes };
}
function review(original, current, record, register, expected = 0) {
  return run("review-registered-decision", {original, current, record, expectedDecisionDigest: decisionPin(record),
    register, expectedRegisterHead: registerPin(register)}, expected).result;
}

let opened, adopted, participant, source, investigation, retention, base, replacement;
before(() => {
  opened = run("case-open", {actor, at, invocation}).result;
  adopted = act(opened, "dispute", {id:"d1", reference:"raw.alpha"});
  participant = {id:"offsite",receipt:null,attempt:{expectedHead:opened.head,
    event:{kind:"transfer",actor,at,to:"desk-X",reason:"Retained case transfer."}}};
  source = {caseFile:adopted,expectedHead:adopted.head,invocation,participant};
  investigation = issue(source, "investigate");
  retention = issue(source, "retain-adopted-history");
  base = run("register-receipt-decision", registration(source, investigation)).result;
  replacement = run("register-receipt-decision", registration(source, retention, base, decisionPin(investigation))).result;
});

test("explicit selection supersedes one of two individually applicable legacy decisions at the same instant", () => {
  for (const record of [investigation, retention]) {
    const prior = run("review-receipt-decision", {original:source,current:source,record,expectedDecisionDigest:decisionPin(record)}).result;
    assert.equal(prior.verdict, "applicable");
  }
  assert.equal(base.entries[0].supersedes, null);
  assert.equal(replacement.entries[1].supersedes, decisionPin(investigation));
  assert.equal(replacement.head, registerPin(replacement));
  assert.deepEqual(run("register-receipt-decision", registration(source, retention, base, decisionPin(investigation))).result, replacement);
  const old = review(source,source,investigation,replacement,5);
  assert.deepEqual([old.selection,old.continuityVerdict,old.canUse,old.supersededBy],
    ["superseded","applicable",false,decisionPin(retention)]);
  const active = review(source,source,retention,replacement);
  assert.equal(active.selection,"active");
  assert.equal(active.ownerFollowUpRequired,false);
  assert.ok(!JSON.stringify(replacement).includes(note));
});

test("an unregistered candidate and forked portable copy cannot replace the selected decision", () => {
  const other = issue(source,"investigate","Recover additional information.");
  const competing = run("register-receipt-decision",registration(source,other,base,decisionPin(investigation))).result;
  assert.notEqual(competing.head,replacement.head);
  assert.equal(review(source,source,other,replacement,5).selection,"unregistered");
  assert.ok(run("register-receipt-decision",registration(source,other,replacement,decisionPin(investigation)),5).error);
  assert.ok(run("register-receipt-decision",registration(source,investigation,replacement,decisionPin(retention)),5).error);
  assert.ok(run("review-registered-decision",{original:source,current:source,record:other,expectedDecisionDigest:decisionPin(other),
    register:competing,expectedRegisterHead:registerPin(replacement)},5).error);
  const changed = structuredClone(replacement);
  changed.entries[0].actor = "changed";
  assert.ok(run("review-registered-decision",{original:source,current:source,record:retention,
    expectedDecisionDigest:decisionPin(retention),register:changed,expectedRegisterHead:registerPin(replacement)},5).error);
  assert.ok(run("register-receipt-decision",{...registration(source,other,base,decisionPin(investigation)),expectedDecisionDigest:zero},5).error);
});

test("a transfer requires a fresh choice by the incoming owner and a verified descendant source", () => {
  const transferred = act(adopted,"transfer",{to:"desk-B"});
  const next = {...source,caseFile:transferred,expectedHead:transferred.head};
  const stale = review(source,next,retention,replacement,5);
  assert.equal(stale.selection,"active");
  assert.equal(stale.canUse,false);
  assert.ok(stale.continuityChanges.includes("ownership-transfer"));
  const fresh = issue(next,"investigate","Check the earlier finding after handoff.","desk-B");
  const third = run("register-receipt-decision",registration(next,fresh,replacement,decisionPin(retention))).result;
  assert.equal(third.entries[2].actor,"desk-B");
  assert.equal(review(next,next,fresh,third).ownerFollowUpRequired,true);
  const archived = review(source,source,retention,third,5);
  assert.equal(archived.snapshotCoversRegister,false);
  assert.equal(archived.supersededBy,decisionPin(fresh));
  const fork = act(opened,"dispute",{id:"other",reference:"raw.beta"});
  const otherBranch = {...source,caseFile:fork,expectedHead:fork.head};
  const forkRecord = issue(otherBranch,"investigate");
  assert.ok(run("register-receipt-decision",registration(otherBranch,forkRecord,base,decisionPin(investigation)),5).error);
});

test("a repeated label cannot join distinct losing revisions; a genuine v1 receipt can identify the same revision", async t => {
  const otherAttempt = structuredClone(participant);
  otherAttempt.attempt.event.to = "different-desk";
  const otherSource = {...source,participant:otherAttempt};
  const other = issue(otherSource,"investigate");
  assert.ok(run("register-receipt-decision",registration(otherSource,other,base,decisionPin(investigation)),5).error);
  const missing = {...source,participant:{id:participant.id,receipt:null}};
  const unknown = issue(missing,"investigate");
  assert.ok(run("register-receipt-decision",registration(missing,unknown),5).error);
  const claimed = investigation.finding.proposedHead;
  const root = await mkdtemp(join(tmpdir(),"decision-register-"));
  t.after(() => rm(root,{recursive:true,force:true}));
  const directory = join(root,"comparison");
  run("custody-init",{caseFile:opened,expectedHead:opened.head,invocation},0,directory);
  const emitted = run("custody-act",participant.attempt,0,directory).result;
  assert.equal(emitted.committedHead,claimed);
  const receiptSource = {...source,participant:{id:participant.id,receipt:emitted}};
  const amended = issue(receiptSource,"investigate","Compare the newly supplied receipt.");
  const reg = run("register-receipt-decision",registration(receiptSource,amended,base,decisionPin(investigation))).result;
  assert.equal(reg.entries[0].subjectHead,reg.entries[1].subjectHead);
  assert.equal(review(receiptSource,receiptSource,amended,reg).canUse,true);
});
