"use strict";

/*
 * The page draws what the verifier reports. Every status, digest and finding
 * comes from POST /v1/casepacks/assess; nothing is decided here. File content
 * is untrusted, so it only ever reaches the page as text.
 */
(() => {
  const RESULT = {
    satisfied: "Matches", conflicting: "Does not match", missing: "Missing",
    unknown: "Not checked", unsupported: "Not supported", not_applicable: "Not needed",
    not_assessed: "Not assessed",
  };
  /** The same words for one record, where "missing" means that it exists but does not count. */
  const RECORD_RESULT = { ...RESULT, missing: "Does not count" };
  const CHECKS = [
    ["integrity", "Files unchanged since sealing", {
      satisfied: "Every supplied file matches its sealed digest.",
      conflicting: "Parts of the case contradict each other.",
    }],
    ["coverage", "Required records present", {
      satisfied: "Every record the case requires was captured in its window.",
      conflicting: "At least one required record has conflicting evidence.",
      missing: "At least one required record is absent, late or incomplete.",
    }],
    ["upstreamValidity", "Checks made at the source", {
      satisfied: "Each source reported its record as valid when it was captured.",
    }],
    ["evidenceEligibility", "Usable as evidence", {
      satisfied: "Every record passed the checks needed to rely on it.",
      missing: "At least one record cannot be relied on yet.",
    }],
    ["delegation", "Agent's authority", {
      satisfied: "The agent's delegation was current on the review date.",
      missing: "The agent's delegation was not current on the review date.",
    }],
    ["externalTrust", "External trust list", {
      not_applicable: "This case does not use one.",
    }],
    ["sourceTruth", "Whether the sources told the truth", {
      unknown: "Cannot be checked from records alone.",
    }],
  ];
  const MAX_ROWS = 200;
  const MAX_TEXT = 20_000;
  const MAX_CASE_BYTES = 17 * 1024 * 1024;
  /** One record travels as at most 8 MiB of base64, which holds 6 MiB. */
  const MAX_RECORD_BYTES = 6 * 1024 * 1024;
  const HOUR = 3_600_000;
  const STEPS = [HOUR / 60, HOUR / 12, HOUR / 4, HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, 24 * HOUR,
    7 * 24 * HOUR, 30 * 24 * HOUR, 91 * 24 * HOUR, 365 * 24 * HOUR, 3650 * 24 * HOUR];

  const byId = (id) => document.getElementById(id);
  const island = byId("recorded");
  const recorded = island === null ? null : JSON.parse(island.textContent);
  const samples = [];
  const own = [];
  let current = null;

  /** Text children become text nodes. There is no path from file content to markup. */
  function h(tag, properties, ...children) {
    const element = document.createElement(tag);
    for (const [name, value] of Object.entries(properties ?? {})) {
      if (value === undefined || value === null || value === false) continue;
      if (name.startsWith("on")) element.addEventListener(name.slice(2), value);
      else if (name === "class") element.className = value;
      else if (name === "key") element.dataset.key = value;
      else element.setAttribute(name, value === true ? "" : value);
    }
    element.append(...children.flat().filter((child) => child !== null && child !== undefined && child !== false));
    return element;
  }

  const mark = (status, className = "mark") => h("span", { class: `${className} ${status}`, "aria-hidden": "true" });
  const words = (value) => {
    const text = value.replaceAll("_", " ");
    return text.charAt(0).toUpperCase() + text.slice(1);
  };
  const dayFormat = new Intl.DateTimeFormat("en-GB", { day: "2-digit", month: "short", year: "numeric", timeZone: "UTC" });
  const day = (time) => dayFormat.format(new Date(time)).replace("Sept", "Sep");
  const clock = (time) => new Date(time).toISOString().slice(11, 16);
  /** A review date comes from the case file, so it may not be a date at all. */
  const moment = (time) => Number.isNaN(Date.parse(time)) ? `"${time}"` : `${day(time)}, ${clock(time)} UTC`;
  const windowText = (start, end) => day(start) === day(end)
    ? `${day(start)}, ${clock(start)} to ${clock(end)} UTC` : `${moment(start)} to ${moment(end)}`;

  function decode(base64) {
    const binary = atob(base64);
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  }
  function encode(bytes) {
    let binary = "";
    for (let index = 0; index < bytes.length; index += 0x8000) {
      binary += String.fromCharCode(...bytes.subarray(index, index + 0x8000));
    }
    return btoa(binary);
  }
  function asText(bytes) {
    try {
      const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      return text.includes("\u0000") ? null : text;
    } catch { return null; }
  }

  // Requests

  async function post(path, body) {
    let response;
    try {
      response = await fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body });
    } catch {
      throw new Error("The desk is not answering. Start it again with: mandatebound desk. Then reload this page.");
    }
    if (response.ok) return response;
    const problem = await response.json().catch(() => ({}));
    const reason = problem.code === "ALB_CASEPACK_INPUT"
      ? "This is not a case file the verifier can read. It needs a casePack and its anchors, with no repeated or unknown fields."
      : problem.detail ?? "The verifier could not read this file.";
    throw new Error(problem.code === undefined ? reason : `${reason} (${problem.code})`);
  }

  /** An untouched file goes to the verifier exactly as it was read, so strict parsing still applies. */
  function invocation(item) {
    if (item.asOf === null && item.files.size === 0) return item.text;
    const document_ = JSON.parse(item.text);
    if (item.asOf !== null) document_.anchors.asOf = item.asOf;
    if (item.files.size > 0) {
      const kept = (document_.anchors.rawEvidence ?? []).filter((entry) => !item.files.has(entry.referenceId));
      document_.anchors.rawEvidence = [...kept,
        ...[...item.files].map(([referenceId, file]) => ({ referenceId, bytesBase64: encode(file.bytes) }))];
    }
    return JSON.stringify(document_);
  }

  async function assess(item) {
    if (recorded !== null) {
      const changed = [...item.files.keys()][0];
      return changed === undefined ? recorded.views[item.id].view : recorded.views[item.id].changed[changed];
    }
    return (await post("/v1/casepacks/assess", invocation(item))).json();
  }

  function addCase(list, { id, title, text }) {
    const item = { id, title, text, view: null, asOf: null, files: new Map(), pending: null, selected: null, supplied: new Map() };
    const parsed = JSON.parse(text);
    item.originalAsOf = parsed.anchors.asOf;
    for (const entry of parsed.anchors.rawEvidence ?? []) {
      if (!item.supplied.has(entry.referenceId)) item.supplied.set(entry.referenceId, entry.bytesBase64);
    }
    list.push(item);
    return item;
  }

  // Page state

  function say(message) {
    const notice = byId("notice");
    notice.textContent = message ?? "";
    notice.hidden = !message;
  }

  function worst(view) {
    if (view.report.valid) return "satisfied";
    const order = ["conflicting", "missing", "unknown", "unsupported"];
    const required = view.rulesAccepted ? view.requirements.map((item) => item.status) : [];
    const { sourceTruth: _always, ...checks } = view.report.status;
    return order.find((status) => required.includes(status))
      ?? order.find((status) => Object.values(checks).includes(status)) ?? "unknown";
  }

  function drawRail() {
    for (const [list, id] of [[samples, "sample-cases"], [own, "own-cases"]]) {
      byId(id).replaceChildren(...list.map((item) => h("li", null, h("button", {
        type: "button", key: `case:${item.id}`, "aria-current": item === current ? "true" : false,
        disabled: item.view === null, onclick: () => open(item),
      }, mark(item.view === null ? "pending" : worst(item.view)),
      h("span", { class: "name" }, item.title),
      h("span", { class: "state" }, item.view === null ? "Checking" : item.view.headline)))));
    }
    byId("own").hidden = own.length === 0;
  }

  function open(item) {
    current = item;
    say(null);
    if (samples.includes(item)) history.replaceState(null, "", `#${item.id}`);
    draw();
    announce(`${item.title}. ${item.view.headline}`);
  }

  function announce(message) { byId("announce").textContent = message; }

  /**
   * Edits and their verdict land together. Until the answer arrives the case
   * keeps its last checked state, and a newer edit to it replaces an older one.
   */
  async function recheck(item, change) {
    const from = item.pending ?? item;
    const next = { asOf: from.asOf, files: new Map(from.files) };
    change(next);
    item.pending = next;
    byId("main").setAttribute("aria-busy", "true");
    try {
      const view = await assess({ ...item, ...next });
      if (item.pending !== next) return;
      Object.assign(item, next, { view, pending: null });
      if (item === current) {
        say(null);
        draw();
        announce(view.headline);
      } else drawRail();
    } catch (error) {
      if (item.pending !== next) return;
      item.pending = null;
      say(error.message);
      if (item === current) draw();
    } finally {
      if (item.pending === null) byId("main").removeAttribute("aria-busy");
    }
  }

  // Rows: one for each required record, then records no rule asked for

  function rowsOf(view) {
    const rows = view.requirements.map((rule) => ({
      id: `rule:${rule.requirementId}`, rule, status: view.rulesAccepted ? rule.status : "not_assessed", title: words(rule.eventClass ?? rule.requirementId),
      source: rule.sourceId ?? "", explanation: rule.explanation, action: rule.action,
      records: view.records.filter((record) => record.coverageFilter?.requirementId === rule.requirementId),
    }));
    rows.sort((a, b) => (a.rule.windowStart ?? "").localeCompare(b.rule.windowStart ?? "") || a.id.localeCompare(b.id));
    for (const record of view.records) {
      if (record.coverageFilter !== null) continue;
      rows.push({ id: `record:${record.envelopeId}`, rule: null, status: record.status, title: words(record.eventClass),
        source: record.sourceId, records: [record], action: null,
        explanation: "The case holds this record, but its evidence rules do not ask for it." });
    }
    return rows;
  }

  /** A record can be present and still miss something it needs, such as a source checkpoint. */
  function resultOf({ status, rule, records }) {
    if (status === "satisfied" && records.some((record) => record.status !== "satisfied")) return "Met, with a problem";
    if (rule === null) return RECORD_RESULT[status];
    return status === "missing" && rule.matchedEnvelopes > 0 ? "Incomplete" : RESULT[status];
  }

  /** A square shows its own record. It takes the row's status only when the fault lies outside every record. */
  function markOf(row, record) {
    if (record.status === "conflicting") return record.status;
    if (row.status === "not_assessed") return row.status;
    return row.records.every((item) => item.status === "satisfied") ? row.status : record.status;
  }

  const needsReview = (row) => row.status !== "satisfied" || row.records.some((record) => record.status !== "satisfied");

  function timeScale(rows) {
    const times = rows.flatMap((row) => [
      ...(row.rule?.windowStart ? [Date.parse(row.rule.windowStart), Date.parse(row.rule.windowEnd)] : []),
      ...row.records.map((record) => Date.parse(record.capturedAt)),
    ]);
    if (times.length === 0) return null;
    const low = Math.min(...times);
    const high = Math.max(...times);
    const pad = Math.max((high - low) * 0.04, 60_000);
    const start = low - pad;
    const span = high + pad - start;
    const position = (time) => (time - start) / span * 100;
    const step = STEPS.find((size) => span / size <= 5) ?? span / 4;
    const ticks = [];
    for (let time = Math.ceil(start / step) * step; time <= start + span; time += step) {
      const left = position(time);
      if (left >= 5 && left <= 95) ticks.push({ left, label: step >= 24 * HOUR ? day(time) : clock(time) });
    }
    return { position, ticks, low, high };
  }

  function place(element, left, width) {
    element.style.left = `${left}%`;
    if (width !== undefined) element.style.width = `${width}%`;
    return element;
  }

  function drawTrack(row, scale) {
    const track = h("span", { class: "track", "aria-hidden": "true" });
    if (scale === null) return track;
    const { rule } = row;
    let left = 50;
    if (rule?.windowStart) {
      const from = scale.position(Date.parse(rule.windowStart));
      const to = scale.position(Date.parse(rule.windowEnd));
      track.append(place(h("span", { class: "window" }), from, Math.max(to - from, 0.5)));
      left = (from + to) / 2;
    }
    if (row.records.length === 0) track.append(place(mark(row.status, "mark at"), left));
    for (const record of row.records) {
      track.append(place(mark(markOf(row, record), "mark at"), scale.position(Date.parse(record.capturedAt))));
    }
    return track;
  }

  function drawTimeline(item, rows, selected) {
    const shown = rows.slice(0, MAX_ROWS);
    const scale = timeScale(shown);
    const sameDay = scale !== null && day(scale.low) === day(scale.high);
    return [
      h("div", { class: "axis", "aria-hidden": "true" },
        h("span", null, "Record"),
        h("div", { class: "scale" }, scale === null ? null
          : scale.ticks.map((tick) => place(h("span", null, tick.label), tick.left))),
        h("span", null, "Result")),
      ...shown.map((row) => h("button", {
        type: "button", class: "row", key: `row:${row.id}`, "aria-pressed": row === selected ? "true" : "false",
        onclick: () => { item.selected = row.id; draw(); },
      }, h("span", { class: "what" }, row.title, h("span", { class: "from" }, row.source)),
      drawTrack(row, scale),
      h("span", { class: `result tone-${row.status === "satisfied" && needsReview(row) ? "missing" : row.status}` }, resultOf(row)))),
      h("p", { class: "key" },
        scale === null ? "" : `The shaded band is when each record had to be captured. The square is when it was. ${
          sameDay ? `Times are UTC on ${day(scale.low)}.` : "Times are UTC."}`,
        rows.length > shown.length ? ` The first ${MAX_ROWS} of ${rows.length} records are shown.` : ""),
    ];
  }

  // Detail of the selected record

  function changeOne(bytes) {
    const changed = Uint8Array.from(bytes);
    for (let index = changed.length - 1; index >= 0; index -= 1) {
      if (changed[index] >= 48 && changed[index] <= 57) {
        changed[index] = changed[index] === 57 ? 48 : changed[index] + 1;
        return { bytes: changed, at: index };
      }
    }
    changed[changed.length - 1] ^= 1;
    return { bytes: changed, at: changed.length - 1 };
  }

  function bytesOf(item, referenceId) {
    if (item.files.has(referenceId)) return item.files.get(referenceId).bytes;
    return item.supplied.has(referenceId) ? decode(item.supplied.get(referenceId)) : null;
  }

  function drawFile(item, record, name) {
    const { referenceId } = record;
    const edit = item.files.get(referenceId);
    const bytes = bytesOf(item, referenceId);
    const text = bytes === null ? null : asText(bytes);
    const buttons = [];
    if (edit !== undefined) {
      buttons.push(h("button", { type: "button", class: "button", key: `undo:${referenceId}`,
        onclick: () => recheck(item, (next) => next.files.delete(referenceId)) }, "Put it back"));
    } else if (bytes !== null && bytes.length > 0) {
      buttons.push(h("button", { type: "button", class: "button", key: `undo:${referenceId}`,
        onclick: () => recheck(item, (next) => {
          if (recorded !== null) next.files.clear();
          next.files.set(referenceId, changeOne(bytes));
        }) }, text === null ? "Change one byte" : "Change one character"));
    }
    if (recorded === null && record.suppliedDigest !== record.expectedDigest && edit === undefined) {
      const input = h("input", { class: "file", type: "file", id: `supply-${referenceId}`, onchange: async () => {
        const file = input.files[0];
        if (file === undefined) return;
        if (file.size === 0) return say(`${file.name} is empty. The desk cannot check an empty file.`);
        if (file.size > MAX_RECORD_BYTES) return say(`${file.name} is too large. One record can hold up to 6 MiB.`);
        const supplied = new Uint8Array(await file.arrayBuffer());
        await recheck(item, (next) => next.files.set(referenceId, { bytes: supplied, at: null }));
      } });
      buttons.push(h("span", { class: "open-file" },
        h("label", { class: "button", for: `supply-${referenceId}` }, bytes === null ? "Supply the file" : "Supply another copy"), input));
    }
    let body;
    let hint = null;
    if (bytes === null) {
      body = h("p", { class: "hint" }, "No file was supplied for this record.");
    } else if (text === null) {
      body = h("p", { class: "hint" }, `Binary file, ${bytes.length.toLocaleString("en")} bytes.`);
    } else {
      const shown = text.slice(0, MAX_TEXT);
      const at = edit?.at ?? null;
      const before = at === null ? null : new TextDecoder().decode(bytes.subarray(0, at)).length;
      body = h("pre", { class: "bytes", tabindex: "0", "aria-label": name },
        before === null || before >= shown.length ? shown
          : [shown.slice(0, before), h("mark", null, shown.slice(before, before + 1)), shown.slice(before + 1)]);
      if (text.length > shown.length) hint = `The first ${MAX_TEXT.toLocaleString("en")} characters are shown.`;
    }
    if (edit?.at !== undefined && edit.at !== null) {
      hint = "You changed one character in this copy, and the verifier ran again. Your original file is untouched.";
    }
    return h("div", { class: "supplied" },
      h("div", { class: "bytes-head" }, h("h3", null, name), h("div", { class: "tools" }, buttons)),
      body, hint === null ? null : h("p", { class: "hint" }, hint));
  }

  function fact(label, value, className) {
    return [h("dt", null, label), h("dd", { class: className }, value)];
  }

  function drawDetail(item, row) {
    const { rule } = row;
    return h("section", { class: "detail", "aria-label": `Selected record: ${row.title}` },
      h("div", null,
        h("h2", null, row.title),
        h("p", { class: "why" }, row.explanation),
        row.status === "satisfied" || row.status === "not_assessed" || !row.action ? null : h("p", { class: "todo" }, row.action),
        h("dl", { class: "facts" },
          row.source === "" ? null : fact("Source", row.source),
          rule?.windowStart ? fact("Must be captured", windowText(rule.windowStart, rule.windowEnd)) : null,
          rule?.mediaTypes ? fact("Accepted format", rule.mediaTypes.join(", ")) : null,
          rule?.minEnvelopes > 1 ? fact("Records needed", String(rule.minEnvelopes)) : null),
        row.records.map((record) => {
          const differs = record.suppliedDigest !== null && record.suppliedDigest !== record.expectedDigest;
          return h("dl", { class: "facts" },
            row.records.length > 1 ? fact("Record", record.envelopeId) : null,
            row.records.length > 1 ? fact("Result", RECORD_RESULT[record.status], `tone-${record.status}`) : null,
            fact("Captured", moment(record.capturedAt) + (record.afterAssessment ? ", after the review date" : "")),
            fact("Size", record.suppliedBytes === null || record.suppliedBytes === record.expectedBytes
              ? `${record.expectedBytes.toLocaleString("en")} bytes`
              : `${record.suppliedBytes.toLocaleString("en")} bytes supplied, ${record.expectedBytes.toLocaleString("en")} sealed`),
            fact("Sealed digest", record.expectedDigest, "digest mono"),
            fact("Supplied digest", record.suppliedDigest ?? "No file supplied",
              differs ? "digest mono differs" : "digest mono"),
            record.nativePaths.length === 0 ? null : fact("Used in", record.nativePaths.join(", ")));
        })),
      h("div", null, row.records.length === 0
        ? h("p", { class: "hint" }, "No record to show. Ask the source for it, then add it to the case.")
        : row.records.map((record) => drawFile(item, record,
          row.records.length === 1 ? "Supplied file" : `File for ${record.envelopeId}`))));
  }

  // The whole case

  function save(name, body, type) {
    const url = URL.createObjectURL(new Blob([body], { type }));
    const link = h("a", { href: url, download: name });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  }
  const fileName = (item) => (item.view.report.casePackId ?? "case").replace(/[^A-Za-z0-9._-]+/gu, "-").slice(0, 80);

  async function downloadReport(item, button) {
    button.disabled = true;
    try {
      save(`${fileName(item)}.report.html`, await (await post("/v1/casepacks/report", invocation(item))).text(), "text/html");
      say(null);
    } catch (error) { say(error.message); } finally { button.disabled = false; }
  }

  function changed(item) { return item.asOf !== null || item.files.size > 0; }

  function drawTools(item) {
    const undo = changed(item) ? h("button", { type: "button", class: "button", key: "reset",
      onclick: () => recheck(item, (next) => { next.asOf = null; next.files.clear(); }) }, "Undo changes") : null;
    if (recorded !== null) return undo === null ? null : h("div", { class: "tools" }, undo);
    // Typing a date passes through years such as 0002, so nothing runs until the reader asks.
    const shown = (item.asOf ?? item.originalAsOf).slice(0, 16);
    const applyDate = () => {
      if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d/u.test(input.value) || input.value.slice(0, 16) === shown) return;
      const value = `${input.value.slice(0, 16)}:00.000Z`;
      recheck(item, (next) => { next.asOf = value === item.originalAsOf ? null : value; });
    };
    const input = h("input", { type: "datetime-local", key: "as-of", max: "9999-12-31T23:59",
      oninput: () => { apply.disabled = input.value.slice(0, 16) === shown; },
      onkeydown: (event) => { if (event.key === "Enter") applyDate(); } });
    const apply = h("button", { type: "button", class: "button", key: "apply-date", disabled: true, onclick: applyDate }, "Re-check");
    input.value = shown;
    const report = h("button", { type: "button", class: "button primary", key: "report",
      onclick: () => downloadReport(item, report) }, "Download report");
    return h("div", { class: "tools" },
      h("label", { class: "asof" }, "Review date (UTC)", input), apply, undo,
      h("button", { type: "button", class: "button", key: "save",
        onclick: () => save(`${fileName(item)}.json`, invocation(item), "application/json") }, "Save case"),
      report);
  }

  function drawChecks(view) {
    const { report } = view;
    const special = {};
    if (report.casePackDigest === undefined) special.integrity = "The case file itself failed its integrity checks.";
    else if (report.findings.some((item) => item.code === "MBCP_RAW_DIGEST_MISMATCH")) {
      special.integrity = "At least one supplied file differs from what was sealed.";
    }
    if (!view.rulesAccepted) special.coverage = "Not assessed, because the case's evidence rules were not accepted for this review.";
    return h("section", null, h("h2", null, "What was checked"), h("ul", { class: "checks" },
      CHECKS.map(([area, label, text]) => {
        const status = view.report.status[area];
        const task = view.assuranceTasks.find((item) => item.area === area);
        return h("li", null, mark(status), h("div", null, h("strong", null, label),
          h("p", null, special[area] ?? text[status] ?? task?.action ?? RESULT[status])));
      })));
  }

  function command(item) {
    if (samples.includes(item) && !changed(item)) {
      return `mandatebound sample ${item.id} | mandatebound case-report - --format text`;
    }
    const name = samples.includes(item) || changed(item) ? `${fileName(item)}.json` : item.title;
    return `mandatebound case-report "${name.replace(/["$`\\]/gu, "\\$&")}" --format text`;
  }

  function draw() {
    const item = current;
    const focused = document.activeElement?.dataset?.key;
    const { view } = item;
    const { report } = view;
    const rows = rowsOf(view);
    const selected = rows.find((row) => row.id === item.selected)
      ?? rows.find(needsReview) ?? rows[0];
    if (selected !== undefined) item.selected = selected.id;
    drawRail();
    byId("case").replaceChildren(
      h("div", { class: "head" },
        h("div", null, h("h1", null, view.headline),
          h("p", { class: "lede" }, changed(item) || !item.summary
            ? `${changed(item) ? "Edited copy of " : ""}${report.casePackId ?? item.title}, reviewed as of ${moment(report.assessedAt)}.`
            : item.summary)),
        drawTools(item)),
      ...(rows.length === 0 ? [] : [h("div", { class: "panel" }, drawTimeline(item, rows, selected), drawDetail(item, selected))]),
      h("div", { class: "lower" }, drawChecks(view),
        h("section", null, h("h2", null, "Findings"),
          report.findings.length === 0 ? h("p", { class: "lede" }, "None.")
            : h("ul", { class: "findings" }, report.findings.map((finding) =>
              h("li", null, finding.message, h("code", null, `${finding.code} at ${finding.path}`)))),
          h("div", { class: "limits" }, h("h2", null, "What this cannot tell you"),
            h("p", null, "Who is liable, whether a source told the truth, or whether other records exist outside this case.")),
          h("div", { class: "command" }, h("h2", null, "Same check in a terminal"), h("pre", null, command(item))))));
    byId("where").textContent = recorded === null ? "Runs on this computer. Files stay here." : "Recorded results from the real verifier";
    byId("loading").hidden = true;
    byId("case").hidden = false;
    document.title = `${view.headline.replace(/\.$/u, "")}, MandateBound`;
    const tab = document.querySelector('.cases [aria-current="true"]');
    const strip = tab.closest(".cases");
    if (strip.scrollWidth > strip.clientWidth) strip.scrollLeft = tab.offsetLeft - strip.offsetLeft - 16;
    if (focused !== undefined) {
      [...document.querySelectorAll("[data-key]")].find((element) => element.dataset.key === focused)?.focus({ preventScroll: true });
    }
  }

  // Opening files

  async function openFiles(files) {
    say(null);
    let last = null;
    for (const file of files) {
      try {
        if (file.size > MAX_CASE_BYTES) throw new Error("It is larger than the desk can check.");
        const text = await file.text();
        let parsed;
        try { parsed = JSON.parse(text); } catch { throw new Error("It is not valid JSON."); }
        if (Array.isArray(parsed?.cases)) {
          throw new Error("It holds many cases. List them with: mandatebound operator queue FILE --format csv");
        }
        const view = await (await post("/v1/casepacks/assess", text)).json();
        const item = addCase(own, { id: `file-${own.length + 1}`, title: file.name, text });
        item.view = view;
        last = item;
      } catch (error) { say(`${file.name} could not be opened. ${error.message}`); }
    }
    if (last !== null) {
      const problem = byId("notice").textContent;
      open(last);
      say(problem);
    }
  }

  function acceptFiles() {
    const input = byId("file");
    input.addEventListener("change", () => { openFiles([...input.files]); input.value = ""; });
    let depth = 0;
    const carriesFiles = (event) => event.dataTransfer?.types.includes("Files");
    addEventListener("dragenter", (event) => { if (carriesFiles(event)) { depth += 1; document.body.classList.add("dropping"); } });
    addEventListener("dragleave", (event) => {
      if (carriesFiles(event) && --depth <= 0) { depth = 0; document.body.classList.remove("dropping"); }
    });
    addEventListener("dragover", (event) => { if (carriesFiles(event)) event.preventDefault(); });
    addEventListener("drop", (event) => {
      if (!carriesFiles(event)) return;
      event.preventDefault();
      depth = 0;
      document.body.classList.remove("dropping");
      openFiles([...event.dataTransfer.files]);
    });
  }

  async function start() {
    if (recorded !== null) {
      byId("open").replaceChildren(
        h("p", null, "This page replays recorded results. To check your own files, run the desk on your computer:"),
        h("pre", null, "npx --allow-git=root github:EauDoon/mandatebound desk"));
    }
    try {
      let list = recorded?.samples;
      if (list === undefined) {
        const response = await fetch("/desk/samples.json").catch(() => null);
        if (!response?.ok) throw new Error("The sample cases could not be loaded. Start the desk again with: mandatebound desk");
        list = (await response.json()).samples;
      }
      for (const { name, title, summary, invocation: sample } of list) {
        addCase(samples, { id: name, title, text: JSON.stringify(sample) }).summary = summary;
      }
      drawRail();
      const wanted = samples.find((item) => `#${item.id}` === location.hash)
        ?? samples.find((item) => item.id === "altered-checkout") ?? samples[0];
      wanted.view = await assess(wanted);
      open(wanted);
      for (const item of samples) {
        if (item.view !== null) continue;
        item.view = await assess(item);
        drawRail();
      }
    } catch (error) {
      say(error.message);
      byId("loading").replaceChildren(h("p", null, error.message));
    }
    byId("main").removeAttribute("aria-busy");
    addEventListener("hashchange", () => {
      const item = samples.find((sample) => `#${sample.id}` === location.hash);
      if (item?.view && item !== current) open(item);
    });
    if (recorded === null) acceptFiles();
  }

  start();
})();
