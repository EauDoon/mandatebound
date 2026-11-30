import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const invocation = JSON.parse(await readFile(new URL("./fixtures/retained-governance-input.json", import.meta.url), "utf8"));
const at = "2026-11-30T15:00:00.000Z";
const actor = "owner";
const changed = { ...invocation, anchors: { ...invocation.anchors, rawEvidence: [] } };

function run(action, input, store, interrupt) {
  return new Promise((resolve, reject) => {
    // Interrupt the real child immediately before or after its publication syscall.
    // This preload is confined to the test child and never changes production code.
    const preload = `
      import fs from "node:fs/promises";
      import { syncBuiltinESMExports } from "node:module";
      const link = fs.link;
      fs.link = async (...args) => {
        if (${JSON.stringify(interrupt)} === "before") process.kill(process.pid, "SIGKILL");
        await link(...args);
        process.kill(process.pid, "SIGKILL");
      };
      syncBuiltinESMExports();
    `;
    const execArgs = interrupt ? ["--import", "data:text/javascript," + encodeURIComponent(preload)] : [];
    const args = [...execArgs, cli, "operator", action, "-", ...(store ? ["--store", store] : [])];
    const proc = spawn(process.execPath, args);
    let out = "", err = "";
    proc.stdout.on("data", chunk => { out += chunk; });
    proc.stderr.on("data", chunk => { err += chunk; });
    proc.on("error", reject);
    proc.on("close", code => {
      if (interrupt && !out) { resolve({ code, stdout: out }); return; }
      try { resolve({ code, ...JSON.parse(out) }); } catch { reject(new Error(err || out)); }
    });
    proc.stdin.end(JSON.stringify(input));
  });
}
async function ok(...args) {
  const result = await run(...args);
  assert.equal(result.code, 0, JSON.stringify(result));
  return result.result;
}
async function start(t) {
  const root = await mkdtemp(join(tmpdir(), "mandatebound case custody "));
  t.after(() => rm(root, { force: true, recursive: true }));
  const dir = join(root, "case");
  const file = await ok("case-open", { invocation, actor, at });
  return { dir, file, input: { caseFile: file, expectedHead: file.head, invocation } };
}
const transfer = (expectedHead, to, by = actor) => ({ expectedHead,
  event: { kind: "transfer", actor: by, at, to, reason: "Reassign case review." } });

test("two real processes contend; lost response and competing writer recover after later commits", async t => {
  const { dir, file, input } = await start(t);
  const adopted = await ok("custody-init", input, dir);
  assert.equal(adopted.committedHead, file.head);
  assert.equal(adopted.replayed, false);
  const requests = ["mira", "dev"].map(to => transfer(file.head, to));
  const results = await Promise.all(requests.map(request => run("custody-act", request, dir)));
  assert.deepEqual(results.map(r => r.code).sort(), [0, 5]);
  const winner = results.findIndex(r => r.code === 0);
  const chosen = requests[winner];
  const first = results[winner].result;
  const review = await ok("custody-review", { expectedHead: file.head, invocation }, dir);
  assert.equal(review.confirmedAncestor, file.head);
  assert.equal(review.observedHead, first.committedHead);
  assert.equal(review.requiresHeadConfirmation, true);
  assert.deepEqual(review.interveningEvents, [chosen.event]);
  const retry = transfer(review.observedHead, "next", chosen.event.to);
  const second = await ok("custody-act", retry, dir);
  const recovered = await ok("custody-act", chosen, dir);
  assert.deepEqual(recovered, { ...first, replayed: true });
  assert.equal((await ok("custody-init", input, dir)).replayed, true);
  assert.equal((await run("custody-export", { expectedHead: recovered.committedHead, invocation }, dir)).code, 5);
  const confirmed = await ok("custody-export", { expectedHead: second.committedHead, invocation }, dir);
  assert.equal(confirmed.handoff.owner, "next");
  assert.deepEqual(await ok("case-handoff", { caseFile: confirmed.caseFile, expectedHead: second.committedHead, invocation }), confirmed.handoff);
  assert.deepEqual((await readdir(dir)).sort(), ["0000.json", "0001.json", "0002.json"]);
});

test("simultaneous identical actions agree, refresh is retryable and stale evidence fails closed", async t => {
  const { dir, file, input } = await start(t);
  const multi = await ok("case-act", { ...transfer(file.head, "lead"), caseFile: file });
  const adopted = { ...input, caseFile: multi, expectedHead: multi.head };
  const initializations = await Promise.all([ok("custody-init", adopted, dir), ok("custody-init", adopted, dir)]);
  assert.deepEqual(initializations.map(r => r.replayed).sort(), [false, true]);
  const request = { expectedHead: multi.head, invocation: changed, actor: "lead", at, reason: "Bytes withdrawn for review." };
  const attempts = await Promise.all([ok("custody-refresh", request, dir), ok("custody-refresh", request, dir)]);
  assert.equal(attempts[0].committedHead, attempts[1].committedHead);
  assert.deepEqual(attempts.map(r => r.replayed).sort(), [false, true]);
  const expectedHead = attempts[0].committedHead;
  assert.equal((await run("custody-export", { expectedHead, invocation }, dir)).code, 5);
  const recovered = await ok("custody-export", { expectedHead, invocation: changed }, dir);
  assert.ok(recovered.handoff.blockers.includes("assessment.invalid"));
  assert.equal((await run("custody-review", { expectedHead: file.head, invocation: changed }, dir)).code, 5);
  assert.equal((await run("custody-init", input, dir)).code, 5);
});

test("interrupted staging stays invisible, failed intake writes nothing, corrupt revision is never adopted", async t => {
  const { dir, file, input } = await start(t);
  const badPin = "sha256:" + "0".repeat(64);
  assert.equal((await run("custody-init", { ...input, expectedHead: badPin }, dir)).code, 5);
  await assert.rejects(readdir(dir), { code: "ENOENT" });
  await mkdir(dir);
  const partial = join(dir, ".pending-00000000-0000-0000-0000-000000000000");
  await writeFile(partial, "{partial");
  await ok("custody-init", input, dir);
  await writeFile(join(dir, "0002.json"), "{}");
  assert.equal((await run("custody-act", transfer(file.head, "next"), dir)).code, 3);
  await rm(join(dir, "0002.json"));
  const { committedHead } = await ok("custody-act", transfer(file.head, "next"), dir);
  const record = JSON.parse(await readFile(join(dir, "0001.json"), "utf8"));
  record.event.to = "other";
  await writeFile(join(dir, "0001.json"), JSON.stringify(record));
  assert.equal((await run("custody-export", { expectedHead: committedHead, invocation }, dir)).code, 3);
  assert.equal((await run("custody-review", { expectedHead: file.head, invocation }, dir)).code, 3);
  assert.equal(await readFile(partial, "utf8"), "{partial");
});

test("abrupt termination on either side of atomic publication is recoverable", async t => {
  const { dir, file, input } = await start(t);
  await ok("custody-init", input, dir);
  const next = transfer(file.head, "relief");
  const before = await run("custody-act", next, dir, "before");
  assert.notEqual(before.code, 0);
  assert.equal(before.stdout, "");
  assert.deepEqual((await ok("custody-export", {expectedHead: file.head, invocation}, dir)).caseFile, file);
  const after = await run("custody-act", next, dir, "after");
  assert.notEqual(after.code, 0);
  assert.equal(after.stdout, "");
  const recovered = await ok("custody-act", next, dir);
  assert.equal(recovered.replayed, true);
  const result = await ok("custody-export", {expectedHead: recovered.committedHead, invocation}, dir);
  assert.equal(result.caseFile.events.length, 2);
  assert.equal(result.handoff.owner, "relief");
});
