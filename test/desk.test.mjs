import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { connect } from "node:net";
import { Readable, Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { renderDemo } from "../scripts/build-demo.mjs";
import { createApiServer, hostHeaderFor } from "../dist/api.js";
import { createEvidenceBundle } from "../dist/bundle.js";
import { createMandateBoundCasePack, sealEvidenceCoverageContract, sealProtocolEvidenceEnvelope } from "../dist/casepack.js";
import { parseCasePackInvocation } from "../dist/casepack-input.js";
import { renderCaseReportText, textStyle } from "../dist/cli-text.js";
import { CLI_EXIT, runCli } from "../dist/cli.js";
import { createCaseDeskView } from "../dist/desk.js";
import { createCaseReport, describeCaseReport, renderCaseReportHtml } from "../dist/report.js";
import { buildSampleCase, encodeCasePackInvocation, SAMPLE_CASES } from "../dist/samples.js";
import { buildScenario } from "../dist/simulator.js";

const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const wire = (sample) => JSON.parse(JSON.stringify(encodeCasePackInvocation(sample)));
const view = (name, change = (anchors) => anchors) => {
  const { casePack, anchors } = buildSampleCase(name);
  return createCaseDeskView({ casePack, anchors: change(anchors) });
};
const requirement = (desk, key) => desk.requirements.find((item) => item.requirementId === `requirement.${key}`);

async function run(argv, input = "", { tty = false } = {}) {
  const sink = () => {
    let text = "";
    const stream = new Writable({ write(chunk, _encoding, next) { text += chunk; next(); } });
    stream.isTTY = tty;
    return { stream, text: () => text };
  };
  const stdout = sink();
  const stderr = sink();
  const code = await runCli(argv, { stdin: Readable.from([input]), stdout: stdout.stream, stderr: stderr.stream });
  return { code, stdout: stdout.text(), stderr: stderr.text() };
}

async function withServer(options, use) {
  const api = createApiServer(options);
  const { url } = await api.listen();
  try { await use(url); } finally { await api.close(); }
}

test("each sample has exactly the cause its title states", () => {
  const expected = {
    "complete": ["The evidence holds together.", null, null],
    "missing-receipt": ["One required record is missing.", "receipt", "missing"],
    "altered-checkout": ["One record does not match what was sealed.", "checkout", "conflicting"],
    "late-receipt": ["One required record is missing.", "receipt", "missing"],
    "bytes-not-supplied": ["One record cannot be checked yet.", "agent-log", "unknown"],
    "expired-delegation": ["The agent's authority was not current on the review date.", null, null],
  };
  assert.deepEqual(SAMPLE_CASES.map((item) => item.name), Object.keys(expected));
  for (const [name, [headline, key, status]] of Object.entries(expected)) {
    const desk = view(name);
    assert.equal(desk.headline, headline, name);
    assert.equal(desk.report.valid, name === "complete", name);
    assert.equal(desk.legalEffect, "not-determined");
    const failed = desk.requirements.filter((item) => item.status !== "satisfied");
    assert.deepEqual(failed.map((item) => [item.requirementId, item.status]),
      key === null ? [] : [[`requirement.${key}`, status]], name);
  }
  assert.throws(() => buildSampleCase("nope"), { code: "ALB_SAMPLE_UNKNOWN" });
});

test("desk explanations separate absent, late, unsupplied and changed records", () => {
  assert.match(requirement(view("missing-receipt"), "receipt").explanation, /none was supplied/u);
  assert.match(requirement(view("late-receipt"), "receipt").explanation, /1 h 47 min after its window closed/u);
  assert.match(requirement(view("bytes-not-supplied"), "agent-log").explanation, /the file was not supplied/u);
  const altered = view("altered-checkout");
  assert.match(requirement(altered, "checkout").explanation, /does not match the digest/u);
  const record = altered.records.find((item) => item.referenceId === "raw.checkout");
  assert.notEqual(record.suppliedDigest, record.expectedDigest);
  assert.equal(record.suppliedBytes, record.expectedBytes + 1);
});

test("rejected evidence rules leave every record unassessed instead of blaming one", () => {
  const desk = view("complete", (anchors) => ({ ...anchors, coveragePolicyDigest: `sha256:${"0".repeat(64)}` }));
  assert.equal(desk.report.valid, false);
  assert.match(desk.headline, /not the ones the reviewer expects/u);
  assert.equal(desk.rulesAccepted, false);
  for (const item of desk.requirements) assert.match(item.explanation, /^Not assessed/u);
});

test("a record that is present never reads as missing or altered when only its checkpoint fails", () => {
  const { casePack, anchors } = buildSampleCase("complete");
  const report = createCaseReport(casePack, anchors);
  const change = (status, matchedEnvelopes, findings = []) => describeCaseReport({
    ...report, valid: false, findings,
    coverage: report.coverage.map((item, index) => index === 0 ? { ...item, status, matchedEnvelopes } : item),
  });
  assert.equal(change("missing", 1), "One required record is incomplete.");
  assert.equal(change("missing", 0), "One required record is missing.");
  assert.equal(change("conflicting", 1, [{ code: "MBCP_CHECKPOINT_EQUIVOCATION", path: "$", message: "" }]),
    "One required record has conflicting evidence.");
  // An altered extra record must not put the blame on the required one, whose file is intact.
  assert.equal(change("conflicting", 1, [{ code: "MBCP_RAW_DIGEST_MISMATCH", path: "$", message: "" }]),
    "One required record has conflicting evidence.");

  // The same split, from a real pack: the contract asks for a checkpoint that no source published.
  const requirements = casePack.coverageContract.requirements.map((item) =>
    item.requirementId === "requirement.receipt" ? { ...item, checkpointRequirement: "required", maxCheckpointAgeSeconds: 3_600 } : item);
  const { contractDigest: _contract, ...contract } = casePack.coverageContract;
  const { casePackDigest: _pack, ...rest } = casePack;
  const coverageContract = sealEvidenceCoverageContract({ ...contract, requirements });
  const desk = createCaseDeskView({
    casePack: createMandateBoundCasePack({ ...rest, coverageContract }),
    anchors: { ...anchors, coverageContractDigest: coverageContract.contractDigest },
  });
  assert.equal(desk.headline, "One required record is incomplete.");
  assert.match(requirement(desk, "receipt").explanation, /^The record is present, but its source checkpoint/u);
});

test("an altered extra record is named even while its requirement is met", () => {
  const { casePack, anchors } = buildSampleCase("complete");
  const receipt = casePack.protocolEvidence.find((item) => item.envelopeId === "envelope.receipt");
  const { envelopeDigest: _digest, ...fields } = receipt;
  const extra = sealProtocolEvidenceEnvelope({
    ...fields, envelopeId: "envelope.receipt-2", capturedAt: "2026-07-22T21:00:00.000Z",
    rawEvidence: { ...fields.rawEvidence, reference: { ...fields.rawEvidence.reference, referenceId: "raw.receipt-2" } },
  });
  const { casePackDigest: _pack, ...rest } = casePack;
  const desk = createCaseDeskView({
    casePack: createMandateBoundCasePack({ ...rest, protocolEvidence: [...rest.protocolEvidence, extra] }),
    anchors: { ...anchors, rawEvidence: [...anchors.rawEvidence, { referenceId: "raw.receipt-2", bytes: Buffer.from("forged") }] },
  });
  const row = requirement(desk, "receipt");
  assert.equal(row.status, "satisfied");
  assert.match(row.explanation, /another record for it does not count/u);
  assert.equal(desk.headline, "Some supplied evidence does not match what was sealed.");
  const status = Object.fromEntries(desk.records.map((item) => [item.envelopeId, item.status]));
  assert.equal(status["envelope.receipt"], "satisfied");
  assert.equal(status["envelope.receipt-2"], "conflicting");
});

test("a repeated raw evidence entry reaches the reader as a finding", () => {
  const desk = view("complete", (anchors) => ({ ...anchors, rawEvidence: [...anchors.rawEvidence, anchors.rawEvidence[0]] }));
  assert.equal(desk.report.valid, false);
  assert.ok(desk.report.findings.some((item) => item.code === "MBCP_RAW_EVIDENCE_INVALID"));
  assert.ok(desk.records.every((item) => item.status === "satisfied"));
});

test("a host that lowered the general limits keeps them on the CasePack routes", async () => {
  const status = async (limits) => {
    let result;
    await withServer({ limits }, async (url) => {
      result = (await fetch(`${url}/v1/casepacks/assess`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify(wire(buildSampleCase("complete"))),
      })).status;
    });
    return result;
  };
  assert.equal(await status({}), 200);
  assert.equal(await status({ maxBodyBytes: 2_000 }), 413);
  for (const limits of [{ maxJsonDepth: 4 }, { maxJsonNodes: 50 }]) assert.notEqual(await status(limits), 200);
  assert.equal(await status({ maxJsonNodes: 50, maxCasePackJsonNodes: 250_000 }), 200);
  assert.equal(await status({ maxJsonStringBytes: 40 }), 413);
  assert.equal(await status({ maxJsonStringBytes: 40, maxCasePackJsonStringBytes: 65_536 }), 200);
});

test("the boundary expects the host spelling that clients send", () => {
  assert.equal(hostHeaderFor("127.0.0.1", 4310), "127.0.0.1:4310");
  assert.equal(hostHeaderFor("127.0.0.1", 80), "127.0.0.1");
  assert.equal(hostHeaderFor("::1", 4310), "[::1]:4310");
  assert.equal(hostHeaderFor("::ffff:127.0.0.1", 4310), "[::ffff:7f00:1]:4310");
});

test("a swapped evidence bundle is named apart from rejected evidence rules", () => {
  const { casePack, anchors } = buildSampleCase("complete");
  const { casePackDigest: _pack, ...rest } = casePack;
  const { evidenceBundle: _embedded, ...native } = buildScenario("model_vendor").input;
  const swapped = createEvidenceBundle(native);
  const desk = createCaseDeskView({ casePack: createMandateBoundCasePack({ ...rest, nativeEvidenceBundle: swapped }), anchors });
  assert.equal(desk.headline, "The case holds a different evidence bundle from the one its rules name.");
  assert.equal(desk.rulesAccepted, false);
  const pinned = createCaseDeskView({ casePack, anchors: { ...anchors, coveragePolicyDigest: `sha256:${"0".repeat(64)}` } });
  assert.equal(pinned.headline, "The case's evidence rules are not the ones the reviewer expects.");
});

test("a late altered record does not explain a requirement that failed on its checkpoint", () => {
  const { casePack, anchors } = buildSampleCase("complete");
  const receipt = casePack.protocolEvidence.find((item) => item.envelopeId === "envelope.receipt");
  const { envelopeDigest: _digest, ...fields } = receipt;
  const late = sealProtocolEvidenceEnvelope({
    ...fields, envelopeId: "envelope.receipt-2", capturedAt: "2026-07-22T23:30:00.000Z",
    rawEvidence: { ...fields.rawEvidence, reference: { ...fields.rawEvidence.reference, referenceId: "raw.receipt-2" } },
  });
  const requirements = casePack.coverageContract.requirements.map((item) =>
    item.requirementId === "requirement.receipt" ? { ...item, checkpointRequirement: "required", maxCheckpointAgeSeconds: 3_600 } : item);
  const { contractDigest: _contract, ...contract } = casePack.coverageContract;
  const coverageContract = sealEvidenceCoverageContract({ ...contract, requirements });
  const { casePackDigest: _pack, ...rest } = casePack;
  const desk = createCaseDeskView({
    casePack: createMandateBoundCasePack({ ...rest, coverageContract, protocolEvidence: [...rest.protocolEvidence, late] }),
    anchors: { ...anchors, coverageContractDigest: coverageContract.contractDigest },
  });
  const row = requirement(desk, "receipt");
  assert.equal(row.status, "missing");
  assert.equal(desk.records.find((item) => item.envelopeId === "envelope.receipt-2").suppliedDigest, null);
  assert.match(row.explanation, /^The record is present, but its source checkpoint/u);
});

test("an unreadable review date is reported and never treated as a verdict", () => {
  const desk = view("complete", (anchors) => ({ ...anchors, asOf: "yesterday" }));
  assert.equal(desk.headline, "The reviewer's own reference values could not be read.");
  assert.equal(desk.rulesAccepted, false);
  assert.equal(desk.report.assessedAt, "yesterday");
});

test("raw evidence decodes up to the documented size and stays canonical", () => {
  const body = wire(buildSampleCase("complete"));
  const decode = (bytesBase64) => parseCasePackInvocation({
    ...body, anchors: { ...body.anchors, rawEvidence: [{ referenceId: "raw.receipt", bytesBase64 }] },
  }).anchors.rawEvidence[0].bytes;
  const limit = 6 * 1024 * 1024;
  assert.equal(decode(Buffer.alloc(limit, 65).toString("base64")).byteLength, limit);
  for (const bad of ["", "QQ", "QQ==\n", "Q Q=", "QR==", "QQ-_", Buffer.alloc(limit + 1).toString("base64")]) {
    assert.throws(() => decode(bad), { code: "ALB_CASEPACK_INPUT" }, bad.slice(0, 8));
  }
});

test("closing the service does not wait for a browser's spare connection", async () => {
  const api = createApiServer({ desk: true });
  const { host, port } = await api.listen();
  const socket = connect(port, host);
  await once(socket, "connect");
  const closed = once(socket, "close");
  await Promise.all([api.close(), closed]);
});

test("a case that is not a CasePack yields a view without inventing records", () => {
  const { anchors } = buildSampleCase("complete");
  const desk = createCaseDeskView({ casePack: { nope: true }, anchors });
  assert.equal(desk.headline, "This case file could not be verified.");
  assert.deepEqual([desk.requirements, desk.records, desk.delegation], [[], [], null]);
});

test("sample command prints documents that the named commands read", async () => {
  for (const { name } of SAMPLE_CASES) {
    const sample = await run(["sample", name]);
    assert.equal(sample.code, CLI_EXIT.SUCCESS);
    const report = await run(["case-report", "-", "--format", "text"], sample.stdout);
    assert.equal(report.code, name === "complete" ? CLI_EXIT.SUCCESS : CLI_EXIT.INVALID, name);
    assert.match(report.stdout, new RegExp(`^sample\\.${name}  `, "u"));
  }
  const batch = await run(["sample", "batch"]);
  const queue = await run(["operator", "queue", "-", "--format", "csv"], batch.stdout);
  assert.match(queue.stdout, /"altered-checkout"/u);
  assert.equal((await run(["preview"], (await run(["sample", "evaluation"])).stdout)).code, CLI_EXIT.SUCCESS);
  assert.equal((await run(["verify"], (await run(["sample", "bundle"])).stdout)).code, CLI_EXIT.SUCCESS);

  const unknown = await run(["sample", "nope"]);
  assert.equal(unknown.code, CLI_EXIT.INVALID);
  assert.equal(JSON.parse(unknown.stdout).error.code, "ALB_SAMPLE_UNKNOWN");
  assert.equal((await run(["sample"])).code, CLI_EXIT.USAGE);
});

test("text output is chosen by a terminal or by --format, and pipes keep JSON", async () => {
  assert.match((await run(["help"], "", { tty: true })).stdout, /mandatebound desk/u);
  assert.equal(JSON.parse((await run(["help"])).stdout).ok, true);
  assert.equal(JSON.parse((await run(["help", "--format", "json"], "", { tty: true })).stdout).ok, true);
  const bare = await run([], "", { tty: true });
  assert.equal(bare.code, CLI_EXIT.USAGE);
  assert.match(bare.stdout, /Start here/u);
  assert.equal(JSON.parse((await run([])).stdout).error.code, "ALB_CLI_USAGE");
  const simulated = await run(["simulate", "--format", "text"]);
  assert.match(simulated.stdout, /^tamper +invalid/mu);
  assert.equal((await run(["conformance", "--format", "text"])).code, CLI_EXIT.USAGE);
});

test("text report neutralizes terminal control and bidirectional characters", () => {
  const { casePack, anchors } = buildSampleCase("altered-checkout");
  const report = createCaseReport(casePack, anchors);
  const escape = String.fromCharCode(27);
  const reorder = String.fromCodePoint(0x202e);
  const hostile = `${escape}[2J${reorder}\nforged`;
  const text = renderCaseReportText({
    ...report, casePackId: hostile, coverage: [{ ...report.coverage[0], requirementId: hostile }],
    findings: [{ code: hostile, path: hostile, message: hostile }],
  }, textStyle(false));
  assert.equal(text.includes(escape), false);
  assert.equal(text.includes(reorder), false);
  assert.equal(text.includes("\nforged"), false);
});

test("a reader that closes the pipe early ends the CLI without a stack trace", {
  skip: process.platform === "win32" ? "pipe closure differs on Windows" : false,
}, async () => {
  const child = spawn(process.execPath, [cli, "sample", "batch"], { stdio: ["ignore", "pipe", "pipe"] });
  let stderr = "";
  child.stderr.on("data", (chunk) => { stderr += chunk; });
  child.stdout.once("data", () => child.stdout.destroy());
  const code = await new Promise((resolve) => { child.once("close", resolve); });
  assert.equal(code, 0);
  assert.equal(stderr, "");
});

test("API assesses and renders a case, and refuses a malformed one", async () => {
  await withServer({}, async (url) => {
    const post = (path, body) => fetch(`${url}${path}`, {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
    });
    const body = wire(buildSampleCase("altered-checkout"));
    const assessed = await post("/v1/casepacks/assess", body);
    assert.equal(assessed.status, 200);
    const parsed = parseCasePackInvocation(body);
    assert.deepEqual(await assessed.json(), JSON.parse(JSON.stringify(createCaseDeskView(parsed))));

    const report = await post("/v1/casepacks/report", body);
    assert.match(report.headers.get("content-type"), /^text\/html/u);
    assert.match(report.headers.get("content-security-policy"), /sandbox/u);
    assert.equal(await report.text(), renderCaseReportHtml(createCaseReport(parsed.casePack, parsed.anchors)));

    for (const bad of [{}, { ...body, extra: 1 }, { ...body, anchors: { ...body.anchors, rawEvidence: [{ referenceId: "x", bytesBase64: "*" }] } }]) {
      const refused = await post("/v1/casepacks/assess", bad);
      assert.equal(refused.status, 422);
      assert.equal((await refused.json()).code, "ALB_CASEPACK_INPUT");
    }
    // The page belongs to the desk command. The plain API never serves it.
    for (const path of ["/", "/desk.js", "/desk.css", "/desk/samples.json"]) {
      assert.equal((await fetch(`${url}${path}`)).status, 404, path);
    }
  });
});

test("desk serves only its own files under a policy that blocks other origins", async () => {
  await withServer({ desk: true }, async (url) => {
    const page = await fetch(`${url}/`);
    assert.equal(page.status, 200);
    const policy = page.headers.get("content-security-policy");
    for (const rule of ["default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'", "frame-ancestors 'none'"]) {
      assert.ok(policy.includes(rule), rule);
    }
    assert.equal(policy.includes("unsafe"), false);
    assert.match((await fetch(`${url}/desk.js`)).headers.get("content-type"), /javascript/u);
    assert.match((await fetch(`${url}/desk.css`)).headers.get("content-type"), /css/u);
    const { samples } = await (await fetch(`${url}/desk/samples.json`)).json();
    assert.deepEqual(samples.map((item) => item.name), SAMPLE_CASES.map((item) => item.name));
    for (const path of ["/desk/", "/desk/index.html", "/desk.js.map", "/%2e%2e/package.json", "/package.json"]) {
      assert.equal((await fetch(`${url}${path}`)).status, 404, path);
    }
    assert.equal((await fetch(`${url}/`, { method: "POST" })).status, 405);
  });
});

test("desk page never turns file content into markup or loads another origin", () => {
  const source = (name) => readFileSync(new URL(`../desk/${name}`, import.meta.url), "utf8");
  assert.doesNotMatch(source("desk.js"), /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function/u);
  assert.doesNotMatch(source("index.html"), /<script>|<style>| style="| on[a-z]+="/u);
  for (const name of ["index.html", "desk.css", "desk.js"]) {
    assert.doesNotMatch(source(name).replaceAll("http://www.w3.org/2000/svg", ""), /https?:\/\/|url\(/u, name);
  }
});

test("hosted demo matches the desk files and records every sample", () => {
  const demo = readFileSync(new URL("../docs/index.html", import.meta.url), "utf8");
  const island = /(<script type="application\/json" id="recorded">)([^<]*)(<\/script>)/u;
  const recording = JSON.parse(island.exec(demo)[2]);
  assert.equal(demo, renderDemo(recording), "docs/index.html is stale. Run npm run desk:demo.");
  assert.deepEqual(recording.samples.map(({ name, title, summary }) => ({ name, title, summary })), [...SAMPLE_CASES]);
  for (const { name } of SAMPLE_CASES) {
    const { view: recorded, changed } = recording.views[name];
    const live = view(name);
    assert.equal(recorded.headline, live.headline);
    assert.deepEqual(recorded.requirements, JSON.parse(JSON.stringify(live.requirements)));
    for (const altered of Object.values(changed)) assert.equal(altered.report.valid, false, name);
  }
});
