import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const evidence = JSON.parse(await readFile(new URL("./fixtures/retained-governance-input.json", import.meta.url), "utf8"));
const missing = {...evidence, anchors: {...evidence.anchors, rawEvidence: []}};
const at = "2026-11-30T15:00:00.000Z";
const actor = "desk-A";
const zero = "sha256:" + "0".repeat(64);

// The oracle uses only canonical JSON and the standard SHA-256 implementation.
function canonical(value) {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value !== null && typeof value === "object") {
    return "{" + Object.keys(value).sort().map(key => JSON.stringify(key) + ":" + canonical(value[key])).join(",") + "}";
  }
  return JSON.stringify(value);
}
function digest(value) {
  return "sha256:" + createHash("sha256").update(canonical(value)).digest("hex");
}
function heads(file) {
  const chain = [];
  for (const event of file.events) chain.push(digest({format: file.format, previous: chain.at(-1) ?? null, event}));
  assert.equal(chain.at(-1), file.head);
  return chain;
}
function backupPin(backup) {
  const {backupDigest, ...material} = backup;
  const independent = digest(material);
  assert.equal(independent, backupDigest);
  return independent;
}

function run(action, input, store, interrupt, publicationSlot = "0000.json") {
  return new Promise((resolve, reject) => {
    const args = [cli, "operator", action, "-", ...(store ? ["--store", store] : [])];
    // Terminate only this test process, immediately before or after the selected revision publication syscall.
    const hook = `
      import fs from "node:fs/promises";
      import { writeSync } from "node:fs";
      import { basename } from "node:path";
      import { syncBuiltinESMExports } from "node:module";
      const original = fs.link;
      fs.link = async (source, dest) => {
        if (basename(dest) !== ${JSON.stringify(publicationSlot)}) return original(source, dest);
        if (${JSON.stringify(interrupt)} === "after") await original(source, dest);
        writeSync(2, "checkpoint interrupt");
        process.kill(process.pid, "SIGKILL");
      };
      syncBuiltinESMExports();
    `;
    const preload = interrupt ? ["--import", "data:text/javascript," + encodeURIComponent(hook)] : [];
    const child = spawn(process.execPath, [...preload, ...args]);
    let stdout = "", stderr = "";
    child.stdout.on("data", chunk => { stdout += chunk; });
    child.stderr.on("data", chunk => { stderr += chunk; });
    child.on("error", reject);
    child.on("close", code => {
      if (interrupt && !stdout) {
        resolve({code, diagnostic: stderr});
        return;
      }
      try { resolve({code, ...JSON.parse(stdout)}); } catch { reject(new Error(stderr || stdout)); }
    });
    child.stdin.end(JSON.stringify(input));
  });
}
async function checked(action, input, store, expected = 0) {
  const result = await run(action, input, store);
  assert.equal(result.code, expected, JSON.stringify(result));
  return result.result ?? result.error;
}

let directory, opened, imported, historical, importInput, sourceStore, localAct, localRefresh, tip, exportInput, backupInput, backup, packet;
before(async () => {
  directory = await mkdtemp(join(tmpdir(), "offline custody backup "));
  sourceStore = join(directory, "original");
  opened = await checked("case-open", {invocation: evidence, actor, at});
  historical = {expectedHead: heads(opened).at(-1), event: {kind: "dispute", actor, at, id: "historical",
    reference: "raw.alpha", reason: "Retained before local custody."}};
  imported = await checked("case-act", {caseFile: opened, ...historical});
  importInput = {caseFile: imported, expectedHead: heads(imported).at(-1), invocation: evidence};
  await checked("custody-init", importInput, sourceStore);
  localAct = {expectedHead: importInput.expectedHead, event: {kind: "transfer", actor, at, to: "desk-B", reason: "Assign the receiving desk."}};
  const acted = await checked("custody-act", localAct, sourceStore);
  localRefresh = {expectedHead: acted.committedHead, actor: "desk-B", at, reason: "Recheck the retained bytes.", invocation: missing};
  const refreshed = await checked("custody-refresh", localRefresh, sourceStore);
  exportInput = {expectedHead: refreshed.committedHead, invocation: missing};
  tip = (await checked("custody-export", exportInput, sourceStore)).caseFile;
  assert.deepEqual(heads(tip), [opened.head, imported.head, acted.committedHead, refreshed.committedHead]);
  backupInput = {...exportInput, expectedImportHead: imported.head};
  backup = await checked("custody-backup", backupInput, sourceStore);
  packet = {backup, expectedBackupDigest: backupPin(backup), ...backupInput};
});
after(async () => { if (directory) await rm(directory, {recursive: true, force: true}); });

test("restoring separate pins and a portable backup reproduces genuine receipts while excluding pre-import revisions", async () => {
  assert.equal(backup.format, "MandateBoundCustodyBackup/v1");
  assert.equal(backup.importHead, heads(imported).at(-1));
  assert.deepEqual(backup.caseFile, tip);
  assert.ok(!JSON.stringify(backup).includes("bytesBase64"));
  const desk = join(directory, "receiving desk");
  const restored = join(desk, "custody");
  await mkdir(desk);
  const {backup: artifact, invocation, ...pins} = packet;
  await writeFile(join(desk, "backup.json"), JSON.stringify(artifact));
  await writeFile(join(desk, "confirmed-pins.json"), JSON.stringify(pins));
  await writeFile(join(desk, "current-evidence.json"), JSON.stringify(invocation));
  const read = async name => JSON.parse(await readFile(join(desk, name), "utf8"));
  const restoredInput = {...await read("confirmed-pins.json"), invocation: await read("current-evidence.json"), backup: await read("backup.json")};
  assert.deepEqual(await checked("custody-restore", restoredInput, restored),
    {format: "MandateBoundCustodyReceipt/v1", committedHead: tip.head, replayed: false});

  const originalReview = await checked("custody-review", {expectedHead: imported.head, invocation: missing}, sourceStore);
  const recoveredReview = await checked("custody-review", {expectedHead: imported.head, invocation: missing}, restored);
  assert.deepEqual(recoveredReview, originalReview);
  assert.deepEqual(recoveredReview.interveningEvents, tip.events.slice(imported.events.length));
  assert.equal(recoveredReview.requiresHeadConfirmation, true);
  assert.deepEqual((await checked("custody-export", exportInput, restored)).caseFile, tip);
  for (const [name, request, expectedHead] of [
    ["custody-act", localAct, localRefresh.expectedHead], ["custody-refresh", localRefresh, tip.head], ["custody-init", importInput, imported.head],
  ]) {
    const originalReceipt = await checked(name, request, sourceStore);
    assert.deepEqual(await checked(name, request, restored), originalReceipt);
    assert.equal(originalReceipt.committedHead, expectedHead);
    assert.equal(originalReceipt.replayed, true);
  }
  await checked("custody-act", historical, restored, 5);
  await checked("custody-review", {expectedHead: opened.head, invocation: missing}, restored, 5);
  await checked("custody-act", {...localAct, event: {...localAct.event, to: "other-desk"}}, restored, 5);
  assert.deepEqual(await checked("custody-backup", backupInput, restored), backup);

  const plain = join(directory, "plain journal import");
  await checked("custody-init", {caseFile: tip, ...exportInput}, plain);
  assert.deepEqual((await checked("custody-export", exportInput, plain)).caseFile, tip);
  await checked("custody-act", localAct, plain, 5);
  await checked("custody-review", {expectedHead: imported.head, invocation: missing}, plain, 5);
  await checked("custody-restore", packet, plain, 5);
  const plainBackup = await checked("custody-backup", {...exportInput, expectedImportHead: tip.head}, plain);
  assert.equal(plainBackup.importHead, tip.head);
  assert.notEqual(backupPin(plainBackup), backupPin(backup));
});

test("a later local write survives a repeated restore and a second offline recovery", async () => {
  const first = join(directory, "pre-existing empty destination");
  await mkdir(first);
  await checked("custody-restore", packet, first);
  const candidates = ["desk-C", "desk-D"].map(to => ({expectedHead: tip.head, event: {
    kind: "transfer", actor: "desk-B", at, to, reason: "Take the next review."}}));
  const race = await Promise.all(candidates.map(request => run("custody-act", request, first)));
  assert.deepEqual(race.map(result => result.code).sort(), [0, 5]);
  const index = race.findIndex(result => result.code === 0);
  const next = candidates[index];
  const committed = race[index].result;
  const earlier = await checked("custody-restore", packet, first);
  assert.equal(earlier.replayed, true);
  assert.equal(earlier.committedHead, tip.head);
  const nextInput = {...backupInput, expectedHead: committed.committedHead};
  const continued = await checked("custody-backup", nextInput, first);
  assert.deepEqual(heads(continued.caseFile), [...heads(tip), committed.committedHead]);
  assert.equal(continued.importHead, imported.head);
  const second = join(directory, "second recovery");
  await checked("custody-restore", {...nextInput, backup: continued, expectedBackupDigest: backupPin(continued)}, second);
  assert.deepEqual(await checked("custody-backup", nextInput, second), continued);
  assert.equal((await checked("custody-act", next, second)).replayed, true);
  assert.equal((await checked("custody-act", localAct, second)).committedHead, localRefresh.expectedHead);
  await checked("custody-act", historical, second, 5);
});

test("independent payload, import and tip pins reject substitutions before adopting a destination", async () => {
  const target = join(directory, "unadopted");
  await mkdir(target);
  const {backupDigest: _pin, ...material} = backup;
  const earlierImport = {...material, importHead: opened.head};
  const rewritten = {...earlierImport, backupDigest: digest(earlierImport)};
  for (const bad of [
    {...packet, expectedBackupDigest: zero},
    {...packet, expectedHead: imported.head},
    {...packet, expectedImportHead: opened.head},
    {...packet, invocation: evidence},
    {...packet, backup: rewritten, expectedImportHead: opened.head},
    {...packet, backup: rewritten, expectedBackupDigest: backupPin(rewritten)},
  ]) {
    await checked("custody-restore", bad, target, 5);
    assert.deepEqual(await readdir(target), []);
  }
  await checked("custody-backup", {...backupInput, expectedImportHead: opened.head}, sourceStore, 5);
  await checked("custody-backup", {...backupInput, expectedHead: imported.head}, sourceStore, 5);
  await checked("custody-backup", {...backupInput, invocation: evidence}, sourceStore, 5);
  await writeFile(join(target, "keep.txt"), "Retained operator file.");
  const refused = await run("custody-restore", packet, target);
  assert.notEqual(refused.code, 0);
  assert.deepEqual(await readdir(target), ["keep.txt"]);
  assert.equal(await readFile(join(target, "keep.txt"), "utf8"), "Retained operator file.");
});

test("competing valid restore processes adopt exactly one complete history with its real boundary", async () => {
  const otherStore = join(directory, "sibling");
  await checked("custody-init", importInput, otherStore);
  const competitor = {...localAct, event: {...localAct.event, to: "desk-C"}};
  const receipt = await checked("custody-act", competitor, otherStore);
  const otherInput = {expectedHead: receipt.committedHead, expectedImportHead: imported.head, invocation: evidence};
  const alt = await checked("custody-backup", otherInput, otherStore);
  const altPacket = {...otherInput, backup: alt, expectedBackupDigest: backupPin(alt)};
  const raced = join(directory, "competing restores");
  const contenders = [packet, altPacket];
  const results = await Promise.all(contenders.map(p => run("custody-restore", p, raced)));
  assert.deepEqual(results.map(r => r.code).sort(), [0, 5]);
  const i = results.findIndex(r => r.code === 0);
  const winner = contenders[i], loser = contenders[1 - i];
  assert.equal(results[i].result.replayed, false);
  assert.equal(results[i].result.committedHead, winner.expectedHead);
  const observed = await checked("custody-backup", {expectedHead: winner.expectedHead, expectedImportHead: imported.head,
    invocation: winner.invocation}, raced);
  assert.deepEqual(observed, winner.backup);
  await checked("custody-restore", loser, raced, 5);
  assert.equal((await checked("custody-restore", winner, raced)).replayed, true);
  const retry = await checked("custody-act", i === 0 ? localAct : competitor, raced);
  assert.equal(retry.committedHead, heads(winner.backup.caseFile)[2]);
  assert.equal(retry.replayed, true);
  await checked("custody-act", historical, raced, 5);
});

test("abrupt exit before or after the initial checkpoint publication recovers the full custody boundary", async () => {
  for (const interrupt of ["before", "after"]) {
    const target = join(directory, "interrupted " + interrupt);
    const stopped = await run("custody-restore", packet, target, interrupt);
    assert.notEqual(stopped.code, 0);
    assert.equal(stopped.diagnostic, "checkpoint interrupt");
    const observed = await run("custody-review", {expectedHead: imported.head, invocation: missing}, target);
    if (interrupt === "before") {
      assert.notEqual(observed.code, 0);
    } else {
      assert.equal(observed.code, 0);
      assert.equal(observed.result.observedHead, tip.head);
      assert.deepEqual(observed.result.interveningEvents, tip.events.slice(imported.events.length));
    }
    const retried = await checked("custody-restore", packet, target);
    assert.equal(retried.replayed, interrupt === "after");
    assert.equal(retried.committedHead, tip.head);
    assert.deepEqual(await checked("custody-backup", backupInput, target), backup);
    assert.equal((await checked("custody-act", localAct, target)).replayed, true);
    await checked("custody-act", historical, target, 5);
  }
});

test("the backup envelope can exceed one MiB around a full-size valid case with pinned historical metadata", async () => {
  const limit = 1_048_576;
  const basis = opened.events[0].basis;
  // Old rows are synthetic metadata. The real retained evidence is reassessed at the final refresh.
  const large = {format: opened.format, events: [opened.events[0]], head: zero};
  const historicalRefs = Array.from({length: 2048}, (_, index) => ({
    id: "archived." + String(index).padStart(4, "0"), status: "supplied", descriptor: digest({historicalRef: index}),
  }));
  const historicalEvents = Array.from({length: 5}, (_, index) => ({
    kind: "refresh", actor, at, reason: "Read retained metadata.",
    basis: {...basis, receipt: digest({historicalAssessment: index}), references: []},
  }));
  const last = {kind: "refresh", actor, at, reason: "Return to retained evidence.", basis};
  large.events.push(...historicalEvents, last);
  const byteLength = value => Buffer.byteLength(canonical(value));
  const refLength = byteLength(historicalRefs[0]);
  let remaining = limit - byteLength(large);
  for (const event of historicalEvents) {
    // Fixed-width IDs and digests make every row the same size; commas appear only between rows.
    const count = Math.min(historicalRefs.length, Math.floor((remaining + 1) / (refLength + 1)));
    if (!count) break;
    event.basis.references = historicalRefs.slice(0, count);
    remaining -= count * (refLength + 1) - 1;
  }
  assert.ok(remaining >= 0 && last.reason.length + remaining <= 512);
  last.reason += "x".repeat(remaining);
  let previous = null;
  for (const event of large.events) previous = digest({format: large.format, previous, event});
  large.head = previous;
  assert.equal(byteLength(large), limit);

  const native = join(directory, "full size native");
  const target = join(directory, "full size restore");
  const pins = {expectedHead: large.head, expectedImportHead: large.head, invocation: evidence};
  await checked("custody-init", {caseFile: large, expectedHead: large.head, invocation: evidence}, native);
  const archive = await checked("custody-backup", pins, native);
  assert.ok(byteLength(archive) > limit);
  const retainedDigest = backupPin(archive);
  const restored = await checked("custody-restore", {...pins, backup: archive, expectedBackupDigest: retainedDigest}, target);
  assert.equal(restored.committedHead, large.head);
  const readBack = await checked("custody-backup", pins, target);
  assert.equal(backupPin(readBack), retainedDigest);
  assert.equal(heads(readBack.caseFile).at(-1), large.head);
  assert.equal(backupPin((await checked("custody-recover-prefix", pins, target)).backup), retainedDigest);
});

function expectedReceipt(head, replayed) {
  return {format: "MandateBoundCustodyReceipt/v1", committedHead: head, replayed};
}

test("recover a confirmed native prefix past an unreadable tail using historical evidence and the original boundary", async () => {
  const local = join(directory, "damaged later revision");
  await checked("custody-init", importInput, local);
  const transfer = await checked("custody-act", localAct, local);
  const atTransfer = {expectedHead: transfer.committedHead, expectedImportHead: imported.head, invocation: evidence};
  const retained = await checked("custody-backup", atTransfer, local);
  const refreshed = await checked("custody-refresh", localRefresh, local);
  await writeFile(join(local, "0002.json"), "{truncated");
  const original = await revisionBytes(local);
  await checked("custody-backup", atTransfer, local, 3);
  const recovered = await checked("custody-recover-prefix", atTransfer, local);
  assert.deepEqual(recovered, {format: "MandateBoundCustodyRecovery/v1", scope: "confirmed-prefix-only", backup: retained});

  const clean = join(directory, "clean prefix recovery");
  await checked("custody-restore", {...atTransfer, backup: recovered.backup, expectedBackupDigest: backupPin(retained)}, clean);
  assert.deepEqual(await checked("custody-backup", atTransfer, clean), retained);
  assert.deepEqual(await checked("custody-act", localAct, clean), expectedReceipt(transfer.committedHead, true));
  await checked("custody-review", {expectedHead: opened.head, invocation: evidence}, clean, 5);
  await checked("custody-export", {expectedHead: refreshed.committedHead, invocation: missing}, clean, 5);
  await checked("custody-recover-prefix", {...atTransfer, expectedHead: refreshed.committedHead, invocation: missing}, local, 3);
  await checked("custody-recover-prefix", {...atTransfer, invocation: missing}, local, 5);
  await checked("custody-recover-prefix", {...atTransfer, expectedImportHead: opened.head}, local, 5);
  assert.deepEqual(await revisionBytes(local), original);
});

test("interior cutoffs in both restored and advanced records exclude subsequent valid changes", async () => {
  const head = heads(tip).at(-2);
  const request = {expectedHead: head, expectedImportHead: imported.head, invocation: evidence};
  const body = {format: backup.format, importHead: imported.head,
    caseFile: {format: tip.format, events: tip.events.slice(0, -1), head}};
  const expected = {...body, backupDigest: digest(body)};
  for (const mode of ["restored", "advanced"]) {
    const local = join(directory, "interior cutoff " + mode);
    if (mode === "restored") await checked("custody-restore", packet, local);
    else {
      await checked("custody-init", importInput, local);
      await checked("custody-advance", {...packet, expectedLocalHead: imported.head}, local);
    }
    const result = await checked("custody-recover-prefix", request, local);
    assert.deepEqual(result.backup, expected);
    assert.deepEqual(heads(result.backup.caseFile), heads(tip).slice(0, -1));
    await checked("custody-recover-prefix", {...request, expectedHead: opened.head}, local, 5);
    assert.deepEqual(await checked("custody-backup", backupInput, local), backup);

    if (mode === "advanced") {
      // Keep both content hashes consistent but break the later transition inside
      // the same physical record. Its earlier interior head cannot be salvaged.
      const path = join(local, "0001.json");
      const segment = JSON.parse(await readFile(path, "utf8"));
      segment.events[1].at = "1990-01-01T00:00:00.000Z";
      segment.head = digest({format: tip.format, previous: head, event: segment.events[1]});
      await writeFile(path, JSON.stringify(segment));
      await checked("custody-recover-prefix", request, local, 3);
    }
  }
});

test("prefix recovery stops at missing physical revisions and never skips to a later slot", async () => {
  const local = join(directory, "missing middle");
  await checked("custody-init", importInput, local);
  await checked("custody-act", localAct, local);
  await checked("custody-refresh", localRefresh, local);
  await rm(join(local, "0001.json"));
  const original = await revisionBytes(local);
  await checked("custody-backup", backupInput, local, 3);
  await checked("custody-recover-prefix", backupInput, local, 5);
  const recovered = await checked("custody-recover-prefix", {...backupInput, expectedHead: imported.head, invocation: evidence}, local);
  assert.deepEqual(recovered.backup.caseFile, imported);
  assert.deepEqual(await revisionBytes(local), original);
});
async function revisionBytes(path) {
  const names = (await readdir(path)).filter(name => /^\d{4}\.json$/u.test(name)).sort();
  return Object.fromEntries(await Promise.all(names.map(async name => [name, await readFile(join(path, name))])));
}
async function retainedPacket(store, head, invocation) {
  const pins = {expectedHead: head, expectedImportHead: imported.head, invocation};
  const artifact = await checked("custody-backup", pins, store);
  assert.equal(heads(artifact.caseFile).at(-1), head);
  return {...pins, backup: artifact, expectedBackupDigest: backupPin(artifact)};
}

test("two lagging-store advances preserve local bytes, retry receipts, and the boundary across a clean restore", async () => {
  const receiver = join(directory, "lagging receiver");
  await checked("custody-init", importInput, receiver);
  const originalBytes = await revisionBytes(receiver);
  assert.deepEqual(Object.keys(originalBytes), ["0000.json"]);
  // Restore only creates a missing checkpoint or recognizes one already present.
  await checked("custody-restore", packet, receiver, 5);
  assert.deepEqual(await revisionBytes(receiver), originalBytes);

  const first = {...packet, expectedLocalHead: heads(imported).at(-1)};
  const firstHead = heads(tip).at(-1);
  assert.deepEqual(await checked("custody-advance", first, receiver), expectedReceipt(firstHead, false));
  const afterFirst = await revisionBytes(receiver);
  assert.deepEqual(Object.keys(afterFirst), ["0000.json", "0001.json"]);
  assert.deepEqual(afterFirst["0000.json"], originalBytes["0000.json"]);
  assert.deepEqual(await checked("custody-backup", backupInput, receiver), backup);
  assert.deepEqual(await checked("custody-act", localAct, receiver), expectedReceipt(heads(tip)[2], true));
  assert.deepEqual(await checked("custody-refresh", localRefresh, receiver), expectedReceipt(firstHead, true));

  // A disconnected source keeps working and sends another multi-event suffix.
  const donor = join(directory, "continuing source");
  await checked("custody-restore", packet, donor);
  const handover = {expectedHead: firstHead, event: {kind: "transfer", actor: "desk-B", to: "desk-C", at, reason: "Second desk takes custody."}};
  const handoverHead = digest({format: tip.format, previous: firstHead, event: handover.event});
  assert.deepEqual(await checked("custody-act", handover, donor), expectedReceipt(handoverHead, false));
  const recovery = {expectedHead: handoverHead, invocation: evidence, actor: "desk-C", at, reason: "Reference bytes were recovered."};
  const recovered = await checked("custody-refresh", recovery, donor);
  const nextPacket = await retainedPacket(donor, recovered.committedHead, evidence);
  const recoveredHead = heads(nextPacket.backup.caseFile).at(-1);
  const second = {...nextPacket, expectedLocalHead: firstHead};
  assert.deepEqual(await checked("custody-advance", second, receiver), expectedReceipt(recoveredHead, false));
  const afterSecond = await revisionBytes(receiver);
  assert.deepEqual(Object.keys(afterSecond), ["0000.json", "0001.json", "0002.json"]);
  for (const [name, bytes] of Object.entries(afterFirst)) assert.deepEqual(afterSecond[name], bytes);
  const interior = await checked("custody-review", {expectedHead: handoverHead, invocation: evidence}, receiver);
  assert.deepEqual(interior.interveningEvents, nextPacket.backup.caseFile.events.slice(-1));

  const final = {expectedHead: recoveredHead, event: {kind: "transfer", actor: "desk-C", to: "desk-D", at, reason: "After both advances."}};
  const finalHead = digest({format: tip.format, previous: recoveredHead, event: final.event});
  assert.deepEqual(await checked("custody-act", final, receiver), expectedReceipt(finalHead, false));
  assert.deepEqual(await checked("custody-advance", first, receiver), expectedReceipt(firstHead, true));
  assert.deepEqual(await checked("custody-advance", second, receiver), expectedReceipt(recoveredHead, true));
  const last = await retainedPacket(receiver, finalHead, evidence);
  assert.deepEqual(heads(last.backup.caseFile), [...heads(nextPacket.backup.caseFile), finalHead]);
  const clean = join(directory, "clean recovery after two advances");
  assert.deepEqual(await checked("custody-restore", last, clean), expectedReceipt(finalHead, false));
  assert.deepEqual((await retainedPacket(clean, finalHead, evidence)).backup, last.backup);
  for (const [action, request, head] of [
    ["custody-act", localAct, heads(tip)[2]], ["custody-refresh", localRefresh, firstHead],
    ["custody-act", handover, handoverHead], ["custody-refresh", recovery, recoveredHead], ["custody-act", final, finalHead],
  ]) assert.deepEqual(await checked(action, request, clean), expectedReceipt(head, true));
  await checked("custody-act", historical, clean, 5);
});

test("advance rejects stale, divergent, pre-import and mismatched inputs without changing stored revisions", async () => {
  const local = join(directory, "pin checks");
  const first = {...packet, expectedLocalHead: imported.head};
  await checked("custody-init", importInput, local);
  const existing = await revisionBytes(local);
  for (const patch of [
    {expectedLocalHead: opened.head}, {expectedLocalHead: tip.head}, {expectedLocalHead: zero},
    {expectedHead: heads(tip)[2]}, {expectedImportHead: opened.head}, {expectedBackupDigest: zero}, {invocation: evidence},
  ]) {
    await checked("custody-advance", {...first, ...patch}, local, 5);
    assert.deepEqual(await revisionBytes(local), existing);
  }

  // The receiver has taken a matching native step since its start was pinned. A
  // stale authorization must not silently bridge the remaining suffix.
  const localHead = heads(tip)[2];
  await checked("custody-act", localAct, local);
  const native = await revisionBytes(local);
  await checked("custody-advance", first, local, 5);
  assert.deepEqual(await revisionBytes(local), native);
  assert.deepEqual(await checked("custody-advance", {...first, expectedLocalHead: localHead}, local), expectedReceipt(tip.head, false));
  const advanced = await revisionBytes(local);
  for (const [name, bytes] of Object.entries(native)) assert.deepEqual(advanced[name], bytes);

  const divergent = join(directory, "divergent receiver");
  await checked("custody-init", importInput, divergent);
  const rival = {...localAct, event: {...localAct.event, to: "separate-desk"}};
  const rivalHead = digest({format: tip.format, previous: imported.head, event: rival.event});
  await checked("custody-act", rival, divergent);
  const retained = await revisionBytes(divergent);
  for (const expectedLocalHead of [imported.head, rivalHead]) {
    await checked("custody-advance", {...first, expectedLocalHead}, divergent, 5);
    assert.deepEqual(await revisionBytes(divergent), retained);
  }
  assert.equal((await checked("custody-export", {expectedHead: rivalHead, invocation: evidence}, divergent)).caseFile.head, rivalHead);
});

test("one publication wins when an incompatible native writer competes with a multi-event advance", async () => {
  const local = join(directory, "concurrent native and segment");
  await checked("custody-init", importInput, local);
  const checkpoint = await readFile(join(local, "0000.json"));
  const advance = {...packet, expectedLocalHead: imported.head};
  const rival = {...localAct, event: {...localAct.event, to: "competing-desk"}};
  const rivalHead = digest({format: tip.format, previous: imported.head, event: rival.event});
  const [segment, native] = await Promise.all([run("custody-advance", advance, local), run("custody-act", rival, local)]);
  assert.deepEqual([segment.code, native.code].sort(), [0, 5]);
  const didAdvance = segment.code === 0;
  const winner = didAdvance ? tip.head : rivalHead;
  assert.deepEqual((didAdvance ? segment : native).result, expectedReceipt(winner, false));
  assert.deepEqual(await readFile(join(local, "0000.json")), checkpoint);
  assert.deepEqual(Object.keys(await revisionBytes(local)), ["0000.json", "0001.json"]);
  const review = await checked("custody-review", {expectedHead: imported.head, invocation: didAdvance ? missing : evidence}, local);
  assert.equal(review.observedHead, winner);
  assert.deepEqual(review.interveningEvents, didAdvance ? tip.events.slice(imported.events.length) : [rival.event]);
  assert.deepEqual(await checked(didAdvance ? "custody-advance" : "custody-act", didAdvance ? advance : rival, local), expectedReceipt(winner, true));
  await checked(didAdvance ? "custody-act" : "custody-advance", didAdvance ? rival : advance, local, 5);
});

test("abrupt exit around an advance exposes either the old tip or every logical transition", async () => {
  const advance = {...packet, expectedLocalHead: imported.head};
  for (const interrupt of ["before", "after"]) {
    const local = join(directory, "interrupted advance " + interrupt);
    await checked("custody-init", importInput, local);
    const rootBytes = await readFile(join(local, "0000.json"));
    const stopped = await run("custody-advance", advance, local, interrupt, "0001.json");
    assert.notEqual(stopped.code, 0);
    assert.equal(stopped.diagnostic, "checkpoint interrupt");
    const after = interrupt === "after";
    const retainedTip = after ? tip : imported;
    const exportAt = {expectedHead: retainedTip.head, invocation: after ? missing : evidence};
    assert.deepEqual((await checked("custody-export", exportAt, local)).caseFile, retainedTip);
    const delta = await checked("custody-review", {...exportAt, expectedHead: imported.head}, local);
    assert.deepEqual(delta.interveningEvents, retainedTip.events.slice(imported.events.length));
    assert.deepEqual(await checked("custody-advance", advance, local), expectedReceipt(tip.head, after));
    assert.deepEqual(await readFile(join(local, "0000.json")), rootBytes);
    assert.deepEqual((await retainedPacket(local, tip.head, missing)).backup, backup);
    assert.deepEqual(await checked("custody-act", localAct, local), expectedReceipt(heads(tip)[2], true));
    await checked("custody-act", historical, local, 5);
  }
});
