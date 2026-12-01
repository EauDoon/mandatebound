import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { before, test } from "node:test";

const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const invocation = JSON.parse(await readFile(new URL("./fixtures/retained-governance-input.json", import.meta.url), "utf8"));
const actor = "desk-A";
const at = "2026-11-30T15:00:00.000Z";
const later = "2026-11-30T15:01:00.000Z";
const zero = "sha256:" + "0".repeat(64);

// Independent oracle for the fixture's plain JSON; no product hashing or comparison helpers.
function canonical(value) {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value && typeof value === "object") {
    const fields = Object.keys(value).sort().map(key => JSON.stringify(key) + ":" + canonical(value[key]));
    return "{" + fields.join(",") + "}";
  }
  return JSON.stringify(value);
}
function hash(value) {
  return "sha256:" + createHash("sha256").update(canonical(value)).digest("hex");
}
function pin(value, field) {
  const { [field]: claimed, ...material } = value;
  const calculated = hash(material);
  assert.equal(claimed, calculated);
  return calculated;
}
function prefixHeads(register) {
  const heads = [];
  for (const entry of register.entries) {
    heads.push(hash({format: register.format, previous: heads.at(-1) ?? null, entry}));
  }
  assert.equal(register.head, heads.at(-1));
  return heads;
}
function copyOf(register) {
  return {register, expectedRegisterHead: prefixHeads(register).at(-1)};
}

function cliRun(action, input, expected = 0, options = {}) {
  const args = [cli, "operator", action, ...(options.file ? ["--input", options.file] : ["-"])];
  const p = spawnSync(process.execPath, args, {
    cwd: options.cwd, input: options.file ? undefined : JSON.stringify(input), encoding: "utf8",
  });
  assert.ifError(p.error);
  assert.equal(p.status, expected, p.stdout + p.stderr);
  const response = JSON.parse(p.stdout);
  return response.result ?? response.error;
}
function issue(source, outcome, reason, time = at) {
  return cliRun("decide-receipt", {source, decision: {actor, at: time, outcome, reason}});
}
function register(source, record, prior = null) {
  return cliRun("register-receipt-decision", {
    source, record, expectedDecisionDigest: pin(record, "decisionDigest"), register: prior,
    expectedRegisterHead: prior ? copyOf(prior).expectedRegisterHead : null,
    supersedes: prior?.entries.at(-1).decisionDigest ?? null,
  });
}

let source, root, short, long, longPrefix, third, shortRecord, longRecord, copies, request;
before(() => {
  const file = cliRun("case-open", {actor, at, invocation});
  const dispute = {actor, at, kind: "dispute", id: "d1", reference: "raw.alpha", reason: "Check the capture."};
  const adopted = cliRun("case-act", {caseFile: file, expectedHead: file.head, event: dispute});
  const attempt = {expectedHead: file.head, event: {actor, at, kind: "transfer", to: "desk-X", reason: "Requested handoff."}};
  source = {caseFile: adopted, expectedHead: adopted.head, invocation, participant: {id: "offsite", receipt: null, attempt}};
  root = register(source, issue(source, "investigate", "Open a review."));
  shortRecord = issue(source, "retain-adopted-history", "Keep the confirmed handoff.");
  short = register(source, shortRecord, root);
  longPrefix = register(source, issue(source, "investigate", "Check the second desk's records."), root);
  longRecord = issue(source, "investigate", "Wait for the requested comparison.", later);
  long = register(source, longRecord, longPrefix);
  third = register(source, issue(source, "investigate", "Check an independent observation."), root);
  copies = [copyOf(short), copyOf(long)];
  request = {copies, original: source, current: source, record: shortRecord,
    expectedDecisionDigest: pin(shortRecord, "decisionDigest"),
    choice: {selectedHead: copies[0].expectedRegisterHead, actor, at: later, reason: "Keep the reviewed shorter history."}};
});

test("comparison reports replayed common history and each exclusive suffix without selecting a head", () => {
  const shortHeads = prefixHeads(short);
  const longHeads = prefixHeads(long);
  assert.equal(shortHeads[0], longHeads[0]);
  assert.notEqual(shortHeads[1], longHeads[1]);
  for (const [branch, decision] of [[short, shortRecord], [long, longRecord]]) {
    const active = cliRun("review-registered-decision", {original: source, current: source, record: decision,
      expectedDecisionDigest: pin(decision, "decisionDigest"), register: branch, expectedRegisterHead: copyOf(branch).expectedRegisterHead});
    assert.equal(active.canUse, true);
  }
  const observed = cliRun("compare-register-copies", {copies});
  assert.equal(observed.relation, "siblings");
  assert.equal(observed.commonHead, shortHeads[0]);
  assert.equal(observed.commonLength, 1);
  assert.ok(!Object.hasOwn(observed, "selectedHead"));
  assert.deepEqual(observed.copies.map(c => c.head), [short.head, long.head].sort());
  for (const branch of [short, long]) {
    const side = observed.copies.find(c => c.head === branch.head);
    assert.equal(side.length, branch.entries.length);
    assert.equal(side.activeDecisionDigest, branch.entries.at(-1).decisionDigest);
    assert.deepEqual(side.exclusiveDecisions, branch.entries.slice(1).map(e => e.decisionDigest));
  }
  assert.deepEqual(cliRun("compare-register-copies", {copies: [...copies].reverse()}), observed);
});

test("explicit choice can retain the shorter and older copy and restore it from exported files alone", async t => {
  const selected = cliRun("choose-register-copy", request);
  const independentPin = pin(selected, "choiceDigest");
  assert.deepEqual(cliRun("choose-register-copy", {...request, copies: [...copies].reverse()}), selected);
  assert.ok(shortRecord.at < longRecord.at);
  assert.equal(selected.at, longRecord.at);
  assert.equal(selected.identityAuthenticated, false);
  assert.equal(selected.selectedHead, short.head);
  assert.equal(selected.otherHead, long.head);
  assert.equal(selected.selectedDecisionDigest, shortRecord.decisionDigest);
  assert.equal(selected.otherDecisionDigest, longRecord.decisionDigest);
  assert.equal(selected.commonHead, prefixHeads(root)[0]);
  assert.equal(selected.caseHead, source.caseFile.head);

  const destination = await mkdtemp(join(tmpdir(), "restored register choice "));
  t.after(() => rm(destination, {recursive: true, force: true}));
  const {choice: _instruction, ...inputs} = request;
  // A receiving desk gets the packet and its independently kept digest from distinct inputs.
  const packet = {...inputs, copies: [...copies].reverse(), choiceRecord: selected};
  await writeFile(join(destination, "handoff.json"), JSON.stringify(packet));
  await writeFile(join(destination, "choice.pin"), independentPin);
  const restoredPacket = JSON.parse(await readFile(join(destination, "handoff.json"), "utf8"));
  const restoredPin = await readFile(join(destination, "choice.pin"), "utf8");
  await writeFile(join(destination, "packet.json"), JSON.stringify({...restoredPacket, expectedChoiceDigest: restoredPin}));
  const restored = cliRun("verify-register-choice", undefined, 0, {cwd: destination, file: "packet.json"});
  assert.deepEqual((await readdir(destination)).sort(), ["choice.pin", "handoff.json", "packet.json"]);
  assert.equal(restored.choiceDigest, independentPin);
  assert.equal(restored.otherHead, long.head);
  assert.equal(restored.selectedHead, short.head);
  assert.deepEqual(restored.selectedRegister, short);

  const check = {original: source, current: source, register: restored.selectedRegister,
    expectedRegisterHead: prefixHeads(restored.selectedRegister).at(-1)};
  const accepted = cliRun("review-registered-decision", {...check, record: shortRecord, expectedDecisionDigest: pin(shortRecord, "decisionDigest")});
  assert.equal(accepted.canUse, true);
  const refused = cliRun("review-registered-decision", {...check, record: longRecord, expectedDecisionDigest: pin(longRecord, "decisionDigest")}, 5);
  assert.equal(refused.selection, "unregistered");
  assert.equal(refused.canUse, false);
});

test("valid opposing substitution, a stale pin, wrong winner and wrong owner cannot authorize handoff", () => {
  const selected = cliRun("choose-register-copy", request);
  const {choice: _instruction, ...inputs} = request;
  const verifyInput = {...inputs, choiceRecord: selected, expectedChoiceDigest: pin(selected, "choiceDigest")};
  cliRun("verify-register-choice", {...verifyInput, copies: [copyOf(short), copyOf(third)]}, 5);
  cliRun("verify-register-choice", {...verifyInput, expectedChoiceDigest: zero}, 5);
  cliRun("verify-register-choice", {...verifyInput, choiceRecord: {...selected, reason: "Different decision."}}, 5);
  cliRun("choose-register-copy", {...request, copies: [copyOf(short), {register: long, expectedRegisterHead: short.head}]}, 5);
  cliRun("choose-register-copy", {...request, record: longRecord, expectedDecisionDigest: pin(longRecord, "decisionDigest")}, 5);
  cliRun("choose-register-copy", {...request, choice: {...request.choice, actor: "desk-B"}}, 5);
  cliRun("choose-register-copy", {...request, choice: {...request.choice, at: shortRecord.at}}, 5);
  cliRun("choose-register-copy", {...request, choice: {...request.choice, at: "2026-11-30T14:59:59.000Z"}}, 5);
  const extended = cliRun("case-act", {caseFile: source.caseFile, expectedHead: source.expectedHead,
    event: {actor, at, kind: "dispute", id: "d2", reference: "raw.beta", reason: "Inspect the second record."}});
  const extendedSource = {...source, caseFile: extended, expectedHead: extended.head};
  const outside = register(extendedSource, issue(extendedSource, "investigate", "Check the additional revision."), root);
  assert.equal(cliRun("compare-register-copies", {copies: [copyOf(short), copyOf(outside)]}).relation, "siblings");
  cliRun("choose-register-copy", {...request, copies: [copyOf(short), copyOf(outside)]}, 5);
  const transfer = cliRun("case-act", {caseFile: source.caseFile, expectedHead: source.expectedHead,
    event: {actor, at: later, kind: "transfer", to: "desk-B", reason: "Change review desks."}});
  const changed = {...source, caseFile: transfer, expectedHead: transfer.head};
  cliRun("verify-register-choice", {...verifyInput, current: changed}, 5);
});

test("identical, prefix and separate-root histories remain distinguishable from sibling choices", () => {
  cliRun("compare-register-copies", {copies: [copyOf(short)]}, 3);
  const otherRoot = register(source, shortRecord);
  const participant = structuredClone(source.participant);
  participant.attempt.event.to = "other-requested-desk";
  const alternateSource = {...source, participant};
  const otherScope = register(alternateSource, issue(alternateSource, "investigate", "Keep a different subject."));
  for (const [left, right, relation, length] of [
    [short, short, "identical", short.entries.length],
    [root, short, "extension", root.entries.length],
    [root, otherRoot, "separate-roots", 0],
    [short, otherScope, "different-subject", 0],
  ]) {
    const pair = [copyOf(left), copyOf(right)];
    const compared = cliRun("compare-register-copies", {copies: pair});
    assert.equal(compared.relation, relation);
    assert.equal(compared.commonLength, length);
    cliRun("choose-register-copy", {...request, copies: pair, choice: {...request.choice, selectedHead: left.head}}, 5);
  }
});

function journalHeads(file) {
  const heads = [];
  for (const event of file.events) {
    heads.push(hash({format: file.format, previous: heads.at(-1) ?? null, event}));
  }
  assert.equal(heads.at(-1), file.head);
  return heads;
}

function advance(file, kind, fields) {
  return cliRun("case-act", {caseFile: file, expectedHead: journalHeads(file).at(-1),
    event: {kind, actor, at: later, ...fields}});
}

function atJournal(file) {
  return {...source, caseFile: file, expectedHead: journalHeads(file).at(-1)};
}

test("a receiving desk reviews the frozen choice, presented register and latest journal together", async t => {
  const h = source.caseFile;
  const x = advance(h, "dispute", {id: "local-x", reference: "raw.beta", reason: "Review the second record."});
  const y = advance(h, "dispute", {id: "local-y", reference: "raw.beta", reason: "Inspect another copy."});
  const benign = advance(x, "resolve", {id: "local-x", reason: "Concluded the local record review."});
  const {choice, ...inputs} = request;
  const choiceRecord = cliRun("choose-register-copy", {...inputs, choice, current: atJournal(x)});
  const handoff = {...inputs, current: atJournal(x), choiceRecord, expectedChoiceDigest: pin(choiceRecord, "choiceDigest")};
  const restored = cliRun("verify-register-choice", handoff);
  assert.deepEqual(restored.selectedRegister, short);
  const selected = copyOf(restored.selectedRegister);

  function review(file, presented = selected, exit = 0) {
    return cliRun("review-choice-handoff", {handoff, presented, latest: atJournal(file)}, exit);
  }
  function checkHistory(observed, file, relation) {
    const frozen = journalHeads(x);
    const latest = journalHeads(file);
    let common = 0;
    while (common < frozen.length && common < latest.length && frozen[common] === latest[common]) common++;
    assert.equal(observed.caseHistory.choiceHead, frozen.at(-1));
    assert.equal(observed.caseHistory.latestHead, latest.at(-1));
    assert.equal(observed.caseHistory.relation, relation);
    assert.equal(observed.caseHistory.commonLength, common);
    assert.equal(observed.caseHistory.commonHead, frozen[common - 1] ?? null);
  }

  await t.test("the original decision can apply on a sibling which excludes the later choice", () => {
    const standalone = cliRun("review-registered-decision", {original: source, current: atJournal(y),
      record: shortRecord, expectedDecisionDigest: pin(shortRecord, "decisionDigest"), ...selected});
    assert.equal(standalone.selection, "active");
    assert.equal(standalone.canUse, true);
    assert.equal(journalHeads(y).includes(choiceRecord.caseHead), false);
    for (const [file, relation] of [[h, "older"], [y, "divergent"]]) {
      const refused = review(file, selected, 5);
      checkHistory(refused, file, relation);
      assert.equal(refused.decisionReview.canUse, true);
      assert.equal(refused.registerRelation, "selected");
      assert.equal(refused.canRely, false);
      assert.equal(refused.ownerFollowUpRequired, true);
    }
    const unrelated = cliRun("case-open", {actor: "other-desk", at, invocation});
    const otherIntake = review(unrelated, selected, 5);
    checkHistory(otherIntake, unrelated, "different-intake");
    assert.equal(otherIntake.canRely, false);
  });

  await t.test("a clean desk can use the pinned choice on its own snapshot and a benign descendant", async t => {
    const atChoice = review(x);
    checkHistory(atChoice, x, "same");
    assert.equal(atChoice.canRely, true);

    const dir = await mkdtemp(join(tmpdir(), "offline handoff review "));
    t.after(() => rm(dir, {recursive: true, force: true}));
    const {expectedHead: originalPin, ...original} = handoff.original;
    const {expectedHead: choiceCasePin, ...current} = handoff.current;
    const {expectedHead: latestPin, ...latest} = atJournal(benign);
    const artifacts = {original, current, latest, frozenCopies: copies.map(copy => copy.register),
      record: shortRecord, choiceRecord, presented: selected.register};
    const trusted = {originalPin, choiceCasePin, latestPin, registerPins: copies.map(copy => prefixHeads(copy.register).at(-1)),
      decision: pin(shortRecord, "decisionDigest"), choice: pin(choiceRecord, "choiceDigest"), presented: selected.expectedRegisterHead};
    await writeFile(join(dir, "export.json"), JSON.stringify(artifacts));
    await writeFile(join(dir, "pins.json"), JSON.stringify(trusted));
    const a = JSON.parse(await readFile(join(dir, "export.json"), "utf8"));
    const p = JSON.parse(await readFile(join(dir, "pins.json"), "utf8"));
    const restoredInput = {handoff: {copies: a.frozenCopies.map((register, i) => ({register, expectedRegisterHead: p.registerPins[i]})),
      original: {...a.original, expectedHead: p.originalPin}, current: {...a.current, expectedHead: p.choiceCasePin},
      record: a.record, expectedDecisionDigest: p.decision, choiceRecord: a.choiceRecord, expectedChoiceDigest: p.choice},
      presented: {register: a.presented, expectedRegisterHead: p.presented}, latest: {...a.latest, expectedHead: p.latestPin}};
    const report = cliRun("review-choice-handoff", restoredInput, 0, {cwd: dir});
    checkHistory(report, benign, "descendant");
    assert.equal(report.canRely, true);
    assert.equal(report.ownerFollowUpRequired, false);
    assert.equal(report.decisionReview.canUse, true);
    assert.equal(report.registerRelation, "selected");
    assert.equal(report.choiceDigest, p.choice);
    assert.equal(report.selectedHead, p.presented);
    assert.equal(report.presentedHead, p.presented);
    assert.ok(!Object.hasOwn(report, "selectedRegister"));
    assert.deepEqual((await readdir(dir)).sort(), ["export.json", "pins.json"]);
  });

  await t.test("relying on an investigation keeps the outstanding owner action", () => {
    const frozenInputs = {...inputs, record: longRecord, expectedDecisionDigest: pin(longRecord, "decisionDigest"), current: atJournal(x)};
    const investigation = cliRun("choose-register-copy", {...frozenInputs, choice: {...choice, selectedHead: long.head}});
    const report = cliRun("review-choice-handoff", {handoff: {...frozenInputs, choiceRecord: investigation,
      expectedChoiceDigest: pin(investigation, "choiceDigest")}, presented: copyOf(long), latest: atJournal(benign)});
    assert.equal(report.canRely, true);
    assert.equal(report.ownerFollowUpRequired, true);
  });

  await t.test("intervening transfers, closure, reopening and a restored assessment each require fresh review", () => {
    const away = advance(x, "transfer", {to: "desk-B", reason: "Delegate to a different custodian."});
    const back = advance(away, "transfer", {actor: "desk-B", to: actor, reason: "Return the case."});
    const proposal = advance(x, "propose", {reviewer: "reviewer", disposition: "escalate",
      receipt: choiceRecord.assessmentReceipt, reason: "Request independent review."});
    const closed = advance(proposal, "review", {actor: "reviewer", outcome: "accepted", reason: "Accept escalation."});
    const reopened = advance(closed, "reopen", {reason: "Reassess the receipt."});
    const missing = {...invocation, anchors: {...invocation.anchors, rawEvidence: []}};
    function refresh(file, evidence) {
      return cliRun("case-refresh", {caseFile: file, expectedHead: journalHeads(file).at(-1), invocation: evidence,
        actor, at: later, reason: "Reassess retained evidence."});
    }
    const returnedEvidence = refresh(refresh(x, missing), invocation);
    assert.equal(returnedEvidence.events.at(-1).basis.receipt, choiceRecord.assessmentReceipt);
    for (const [file, why] of [[back, "ownership-transfer"], [closed, "case-not-open"],
      [reopened, "case-reopened"], [returnedEvidence, "evidence-refresh"]]) {
      const refused = review(file, selected, 5);
      checkHistory(refused, file, "descendant");
      assert.equal(refused.canRely, false);
      assert.equal(refused.ownerFollowUpRequired, true);
      assert.equal(refused.decisionReview.canUse, false);
      assert.ok(refused.decisionReview.continuityChanges.includes(why));
    }
  });

  await t.test("register history and independent handoff, evidence and register pins govern reliance", () => {
    const newDecision = issue(source, "investigate", "Revisit next desk review.", later);
    const advanced = register(source, newDecision, short);
    const opposingAdvanced = register(source, newDecision, long);
    const thirdWithSelectedDecision = register(source, shortRecord, third);
    assert.equal(thirdWithSelectedDecision.entries.at(-1).decisionDigest, shortRecord.decisionDigest);
    assert.notEqual(prefixHeads(thirdWithSelectedDecision).at(-1), prefixHeads(short).at(-1));
    for (const [branch, relation] of [[long, "opposing"], [advanced, "selected-advanced"],
      [opposingAdvanced, "opposing-advanced"], [longPrefix, "older"], [thirdWithSelectedDecision, "other"]]) {
      const refused = review(benign, copyOf(branch), 5);
      checkHistory(refused, benign, "descendant");
      assert.equal(refused.presentedHead, branch.head);
      assert.equal(refused.registerRelation, relation);
      assert.equal(refused.decisionReview.canUse, true);
      assert.equal(refused.canRely, false);
      assert.equal(refused.ownerFollowUpRequired, true);
      assert.ok(!Object.hasOwn(refused, "selectedRegister"));
    }
    const twoBlockers = review(y, copyOf(long), 5);
    assert.equal(twoBlockers.caseHistory.relation, "divergent");
    assert.equal(twoBlockers.registerRelation, "opposing");
    assert.equal(twoBlockers.decisionReview.canUse, true);
    assert.deepEqual([...twoBlockers.requiredActions].sort(), ["establish-choice-ancestry", "review-presented-register"]);

    const foreignSource = atJournal(y);
    const foreignDecision = issue(foreignSource, "investigate", "Check the desk's other journal.", later);
    const foreignExtension = register(foreignSource, foreignDecision, short);
    assert.ok(!journalHeads(benign).includes(foreignExtension.entries.at(-1).caseHead));
    const outside = review(benign, copyOf(foreignExtension), 5);
    assert.equal(outside.registerRelation, "selected-advanced");
    assert.equal(outside.presentedRevisionsInCase, false);
    assert.equal(outside.canRely, false);

    const good = {handoff, latest: atJournal(benign), presented: selected};
    for (const bad of [
      {...good, handoff: {...handoff, expectedChoiceDigest: zero}},
      {...good, handoff: {...handoff, current: atJournal(y)}},
      {...good, latest: {...good.latest, expectedHead: x.head}},
      {...good, presented: {...selected, expectedRegisterHead: long.head}},
    ]) {
      const error = cliRun("review-choice-handoff", bad, 5);
      assert.equal(typeof error.code, "string");
      assert.ok(!Object.hasOwn(error, "canRely"));
    }
  });
});
