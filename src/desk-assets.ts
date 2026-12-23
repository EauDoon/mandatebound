import { readFile } from "node:fs/promises";
import { buildSampleCase, encodeCasePackInvocation, SAMPLE_CASES } from "./samples.js";

interface DeskAsset {
  readonly contentType: string;
  readonly body: string;
}

const FILES: ReadonlyMap<string, { readonly file: string; readonly contentType: string }> = new Map([
  ["/", { file: "index.html", contentType: "text/html; charset=utf-8" }],
  ["/desk.css", { file: "desk.css", contentType: "text/css; charset=utf-8" }],
  ["/desk.js", { file: "desk.js", contentType: "text/javascript; charset=utf-8" }],
]);
const SAMPLES_PATH = "/desk/samples.json";

export function isDeskPath(path: string): boolean {
  return FILES.has(path) || path === SAMPLES_PATH;
}

/** Only the three listed files can be read; a request path never reaches the file system. */
export async function loadDeskAsset(path: string): Promise<DeskAsset | undefined> {
  const entry = FILES.get(path);
  if (entry === undefined) return undefined;
  return {
    contentType: entry.contentType,
    body: await readFile(new URL(`../desk/${entry.file}`, import.meta.url), "utf8"),
  };
}

let cachedSamples: ReturnType<typeof buildDeskSamples> | undefined;

function buildDeskSamples() {
  return {
    samples: SAMPLE_CASES.map((item) => ({
      ...item, invocation: encodeCasePackInvocation(buildSampleCase(item.name)),
    })),
  };
}

/** Synthetic cases, sealed once per process so a digest stays stable while the desk is open. */
export function loadDeskSamples() {
  cachedSamples ??= buildDeskSamples();
  return cachedSamples;
}
