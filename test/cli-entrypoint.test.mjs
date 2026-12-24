import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));

test("npm-style bin symlinks invoke the CLI and preserve failure exit codes", {
  skip: process.platform === "win32" ? "npm uses command shims on Windows" : false,
}, async () => {
  const directory = await mkdtemp(join(tmpdir(), "mandatebound-bin-"));
  try {
    for (const name of ["mandatebound", "alb"]) {
      const link = join(directory, name);
      await symlink(cli, link);
      const version = spawnSync(process.execPath, [link, "version"], { encoding: "utf8" });
      assert.equal(version.status, 0, version.stderr);
      assert.equal(JSON.parse(version.stdout).result.name, "MandateBound");
      const invalid = spawnSync(process.execPath, [link, "unknown-command"], { encoding: "utf8" });
      assert.equal(invalid.status, 2, invalid.stderr);
      assert.equal(JSON.parse(invalid.stdout).error.code, "ALB_CLI_USAGE");
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("SDK import stays inert with another or unavailable entrypoint", async () => {
  const directory = await mkdtemp(join(tmpdir(), "mandatebound-import-"));
  try {
    const script = join(directory, "consumer.mjs");
    const moduleUrl = new URL("../dist/index.js", import.meta.url).href;
    await writeFile(script, `
if (process.env.MISSING_ENTRY === "1") process.argv[1] = "nonexistent-entry.mjs";
await import(${JSON.stringify(moduleUrl)});
console.log("sdk-import-only");
`);
    for (const missing of ["0", "1"]) {
      const result = spawnSync(process.execPath, [script, "version"], {
        encoding: "utf8", env: { ...process.env, MISSING_ENTRY: missing },
      });
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.stdout, "sdk-import-only\n");
      assert.equal(result.stderr, "");
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("case-report filters requirements and compares coverage without changing current exit codes", async () => {
  const directory = await mkdtemp(join(tmpdir(), "mandatebound-coverage-"));
  const invoke = (args, input) => spawnSync(process.execPath, [cli, ...args], { encoding: "utf8", input });
  try {
    const reference = join(directory, "complete.json");
    const changed = join(directory, "altered.json");
    const complete = invoke(["sample", "complete"]).stdout;
    const altered = invoke(["sample", "altered-checkout"]).stdout;
    await writeFile(reference, complete);
    await writeFile(changed, altered);
    const focused = invoke(["case-report", "--format", "outstanding"], altered);
    assert.equal(focused.status, 3, focused.stderr);
    assert.match(focused.stdout, /requirement\.checkout +conflicting/);
    assert.doesNotMatch(focused.stdout, /requirement\.(agent-log|receipt|mandate)/);
    assert.match(focused.stdout, /MBCP_RAW_DIGEST_MISMATCH/);
    assert.match(focused.stdout, /Legal effect is not determined/);
    const clear = invoke(["case-report", reference, "--format", "outstanding"]);
    assert.equal(clear.status, 0, clear.stderr);
    assert.match(clear.stdout, /None among assessed requirements/);
    const compare = (file, input) => invoke(["case-report", "--format", "text", "--compare", file], input);
    const delta = compare(reference, altered);
    assert.equal(delta.status, 3, delta.stderr);
    assert.match(delta.stdout, /requirement\.checkout +satisfied \(1 matched\) -> conflicting \(1 matched\)/);
    assert.doesNotMatch(delta.stdout, /requirement\.receipt/);
    assert.match(delta.stdout, /sample\.complete/);
    const reverse = compare(changed, complete);
    assert.equal(reverse.status, 0, reverse.stderr);
    assert.match(reverse.stdout, /conflicting \(1 matched\) -> satisfied \(1 matched\)/);
    assert.match(compare(reference, complete).stdout, /No changes in requirement coverage/);
    assert.equal(compare("-", altered).status, 2);
    assert.equal(invoke(["case-report", "--compare", reference], altered).status, 2);
    assert.notEqual(compare(join(directory, "missing.json"), complete).status, 0);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
