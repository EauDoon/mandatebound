/**
 * Write docs/index.html: the evidence desk with recorded results in place of
 * the local service, so a static host can show it. Every result below comes
 * from the real verifier. The page says that it is a recording.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createCaseDeskView } from "../dist/desk.js";
import { parseCasePackInvocation } from "../dist/casepack-input.js";
import { buildSampleCase, encodeCasePackInvocation, SAMPLE_CASES } from "../dist/samples.js";

const desk = (name) => readFileSync(new URL(`../desk/${name}`, import.meta.url), "utf8");

/** Same edit as "Change one character" in desk/desk.js: the last digit moves up by one. */
function changeLastDigit(bytes) {
  const changed = Uint8Array.from(bytes);
  const at = changed.findLastIndex((byte) => byte >= 48 && byte <= 57);
  changed[at] = changed[at] === 57 ? 48 : changed[at] + 1;
  return changed;
}

export function recordDemo() {
  const samples = [];
  const views = {};
  for (const item of SAMPLE_CASES) {
    const sample = buildSampleCase(item.name);
    const invocation = encodeCasePackInvocation(sample);
    const { casePack } = parseCasePackInvocation(JSON.parse(JSON.stringify(invocation)));
    const assess = (rawEvidence) => createCaseDeskView({ casePack, anchors: { ...sample.anchors, rawEvidence } });
    const supplied = sample.anchors.rawEvidence;
    // The recorded page never re-verifies, so it carries the anchors without the pack.
    samples.push({ ...item, invocation: { anchors: invocation.anchors } });
    views[item.name] = {
      view: assess(supplied),
      changed: Object.fromEntries(supplied.map((target) => [target.referenceId, assess(supplied.map((entry) =>
        entry === target ? { ...entry, bytes: changeLastDigit(entry.bytes) } : entry))])),
    };
  }
  return { samples, views };
}

/** The desk files with their two links inlined. Only the recording differs between builds. */
export function renderDemo(recording) {
  const json = JSON.stringify(recording).replaceAll("<", "\\u003c");
  const replacements = [
    ["<title>Evidence desk, MandateBound</title>",
      "<title>Evidence desk, MandateBound</title>\n<meta name=\"description\" content=\"Check the evidence behind an AI agent's purchase. Try it on six sample purchases.\">"],
    ["<link rel=\"stylesheet\" href=\"/desk.css\">", `<style>\n${desk("desk.css")}</style>`],
    ["<script src=\"/desk.js\" defer></script>",
      `<script type="application/json" id="recorded">${json}</script>\n<script>\n${desk("desk.js")}</script>`],
  ];
  let page = desk("index.html");
  for (const [from, to] of replacements) {
    if (page.split(from).length !== 2) throw new Error(`desk/index.html must contain exactly one: ${from}`);
    page = page.replace(from, () => to);
  }
  return page;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  writeFileSync(new URL("../docs/index.html", import.meta.url), renderDemo(recordDemo()));
  process.stdout.write("Wrote docs/index.html\n");
}
