# Local operator workflows

These workflows turn verifier output into review tasks and portable reports. They do not change native decisions, establish source truth, determine legal liability, or authorize payments. No command fetches evidence, contacts a provider, or enables remote service access.

## Assess one case

`mandatebound preview --input evaluation.json` uses the same native evaluation
input and engine as `decide`, but never opens or writes a store. It rejects
`--store`. An unresolved result remains a successful evaluation with
`legalEffect: "not-determined"`; preview neither approves nor executes a transaction.
Like `decide`, preview applies the reference API's complete-case boundary first:
an input without the case identifier, external pins and required artifacts exits
3 with `ALB_EXTERNAL_PINS_REQUIRED` or `ALB_EVALUATION_SHAPE`, and the engine
never runs.

Use the same `{casePack, anchors}` JSON input accepted by `case-report`. Keep coverage policy and contract digests in an independently trusted case record. Encode optional `anchors.rawEvidence` entries as `{referenceId, bytesBase64}` using canonical standard base64.

```bash
mandatebound operator triage --input case-invocation.json
mandatebound operator checklist --input case-invocation.json
mandatebound case-report --input case-invocation.json --format markdown
mandatebound case-report --input case-invocation.json --format csv
mandatebound case-report --input case-invocation.json --format findings-csv
mandatebound case-report --input case-invocation.json --format envelopes-csv
mandatebound case-report --input case-invocation.json --format html
```

Triage prioritizes conflicting assurance dimensions. The checklist includes every declared coverage requirement, its observed envelope count, and an action for review. A missing raw-evidence input can leave integrity unknown even when the declared coverage counts are satisfied. Read assurance tasks alongside coverage rows.

Reports contain metadata and verifier findings, not raw evidence. Treat identifiers and finding metadata as potentially sensitive. HTML is a static offline document with section navigation, keyboard-accessible tables, a review summary, and print styles. Markdown escapes active markup and shows control/invisible Unicode format characters as literal Unicode escape labels, preventing terminal and bidirectional display controls from acting on report text. This presentation-only escaping does not change signed evidence or replay bytes. CSV quotes every cell and prefixes spreadsheet formula-like content with an apostrophe. CSV is a presentation export, not an artifact to re-import for verification.

Use `findings-csv` to hand off verifier codes, paths and messages. Use `envelopes-csv` to compare each envelope's integrity, coverage, upstream validity, eligibility and source truth. Both include assessment metadata and assurance boundaries. An empty collection produces one metadata row with blank detail cells.

When no coverage requirements are reported, CSV still contains one metadata row with the case identifier, assessment time, verification result, and assurance boundaries. Its requirement, status, and matched-envelope cells are empty. An invalid empty report therefore remains visibly invalid in the exported file.

`operator inventory` accepts the same case invocation and lists each protocol
envelope's declared raw reference, expected digest/length and supplied-byte match.
It lists other supplied reference IDs separately; these may belong to external
trust material. It does not fetch missing bytes or expose raw bodies/reference
locations. Invalid CasePack shapes yield no claimed inventory. Duplicate or
malformed supplied raw references fail instead of selecting one copy.

## Assess a queue

`operator batch` accepts `{cases: [{id, casePack, anchors}]}`. Each case carries separate anchors. IDs must be unique ASCII identifiers, at most 128 characters. Batches contain 1 to 100 cases in one document of at most 17 MiB, depth 48 and 250,000 JSON nodes, the limits every operator action reads with (see the [CLI reference](CLI.md#input-limits)). Split larger queues into smaller files.

```bash
mandatebound operator batch --input queue.json
```

The output preserves input order, returns each report, and counts verified cases and cases needing review. Invalid evidence remains visible and makes the batch exit with code 3. The batch does not evaluate liability or write decisions.

`operator queue` consumes the same bounded batch and prioritizes conflicts first,
then other review cases, then cases with no review tasks. ASCII ID order breaks
ties deterministically. Each row retains its digest, assessment time, assurance
tasks and unmet coverage requirements. Invalid cases remain visible and exit 3.
Priority is a work-order suggestion, never a probability or liability ranking.

`operator queue --format csv` exports one row per assurance/coverage task, or a
summary row for a case with no tasks. Each row carries its case digest, assessment
time, validity and nonbinding boundary. It uses the existing formula-neutralized
CSV cells. Redirection is controlled by the caller; the command writes no files.

## Detect assurance regressions

`operator compare` accepts `{before: {casePack, anchors}, after: {casePack, anchors}}`. It re-verifies both inputs. Comparison requires the same case identifier and coverage policy and contract anchors; unrelated or repinned cases are noncomparable. Assessment times may differ and are shown explicitly.

```bash
mandatebound operator compare --input comparison.json
```

A lost satisfied assurance status or a previously valid case becoming invalid is flagged as a regression. This is a comparison of verifier assurance dimensions, not proof that facts improved or worsened. A change between two unresolved dimensions remains a change without an ordinal confidence score. Use `casepack diff` to inspect artifact-level additions, removals, and modifications.
When the current assessment is invalid and no regression is found, for example
because both revisions carry the same tampered evidence, `compare` exits 3 with
`ok: false`, matching the targeted comparisons below.

`operator coverage-diff` accepts the same `{before, after}` invocations and
compares individual requirement statuses and matched-envelope counts. It requires
the same case ID and coverage anchors; noncomparable inputs exit 3. Losing a
previously satisfied requirement exits 5, even if the aggregate coverage status
was already unresolved. Other changes are reported without a confidence score.
Both assessment times and overall verification results remain visible.
If the current assessment is invalid but that specific view shows no regression,
the targeted comparison still exits 3 with `ok: false`.

`operator envelope-diff` uses that same comparison input and boundary to show
added, removed or changed per-envelope integrity, upstream validity and evidence
eligibility. Loss of eligible evidence or satisfied integrity exits 5. This helps
locate individual failures that an already unresolved aggregate status can hide.
It compares verifier results; use `casepack diff` for committed artifact bytes.

`operator finding-diff` compares verifier code/path pairs and their occurrence
counts under the same case and coverage anchors. Repeated findings remain counted;
new occurrences set the review-regression flag and exit 5. Disappearing findings
are not proof of closure or truth. The result excludes evidence bodies and finding
message text. Noncomparable cases exit 3 and never claim findings were resolved.
Compare `beforeAssessedAt` and `afterAssessedAt` when interpreting an expiry.
An unchanged case can gain findings when the later assessment reaches the
end of a coverage or delegation window.

`operator anchor-diff` compares assessment time, coverage pins, external trust
pin and supplied raw-evidence digest/length metadata. Raw bodies never appear.
Input order of unique raw references does not count as drift. The command checks
both cases, rejects invalid or unrelated inputs with exit 3, and reports changed
context with exit 5. It does not authenticate caller pins or rank trust changes.
Use this alongside assurance comparisons to distinguish changed evidence from
changed verification context.

## Audit a persisted snapshot

Provide an existing JSONL file and a JSON input containing `{}` or `{checkpoint: {sequence, headHash}}`. Retain checkpoints independently before an incident. Deriving an anchor from the file currently under investigation cannot establish that historical records were never removed.

```bash
mandatebound operator audit --store snapshot.jsonl --input checkpoint.json
```

Audit opens the existing file read-only. It neither creates a store nor takes a writer lock, repairs records, or appends data. It checks strict JSON, artifact bindings, hash chain, appeal transitions, and optional checkpoint completeness. Missing files fail without creating anything. Detected concurrent changes fail; use a stable snapshot for repeatable results. A file size and modification-time check cannot guarantee atomic reads against a hostile concurrent writer.

Without a checkpoint, completeness is `unproven` even when the local chain is valid. A matching independent checkpoint establishes completeness only relative to that checkpoint. Defaults are 32 MiB, 100,000 records, and 1 MiB per record. The SDK accepts tighter limits. Empty stores are locally valid but have no checkpoint head.

## Store locking

`decide --store`, `appeal --store` and `serve --store` open a JSONL store as its
only writer. Opening creates a `<store>.lock` file next to the store and closing
the store removes it. A second writer that finds the lock exits 6 with
`ALB_STORE_LOCKED`; the API reports the same condition as HTTP 503. `operator
audit` opens a snapshot read-only and never takes the lock.

`serve` runs until it is stopped. SIGINT (Ctrl+C) or SIGTERM closes the server
and its store, removes the lock, and exits 130 or 143. A second signal
terminates immediately. If a process is killed without that chance, for example
by SIGKILL, a crash or a Windows console close, the lock stays behind. Confirm
that no MandateBound process is using the store, then delete the `.lock` file;
the store file itself needs no repair.

## Preserve an assessment receipt

`operator receipt` accepts a case invocation, reruns verification and returns a
`MandateBoundAssessmentReceipt/v1` metadata record. It binds canonical CasePack
input, exact raw-evidence digests, supplied anchor context, derived report and
release/engine/protocol versions. Canonical CasePack input is bounded to 16 MiB,
depth 48 and 250,000 nodes, the CasePack canonical limits. Object-key order and raw-reference order
do not change the receipt; raw-byte or assessment-time changes do.

Receipts can preserve failed assessments: `valid: false` stays false and the CLI
exits 3. The receipt contains no evidence bodies. Retain its `receiptDigest`
independently alongside the reviewed package revision. A digest is not a signature,
permission, proof of source truth or proof that an independent reviewer acted.

`operator receipt-verify --expected-receipt-digest sha256:...` consumes
`{invocation: {casePack, anchors}, receipt}`. Supply the raw receipt object from
the earlier result, not the surrounding CLI envelope. Verification recomputes the
receipt's own digest against the independently retained expected digest, reruns
the assessment and compares source, anchor, report and version pins. It never
reads paths or retrieves evidence from the receipt.

A malformed, unanchored or currently invalid assessment exits 3. A valid current
assessment with changed receipt fields exits 5. A matching failed assessment may
have `matches: true` but retains `valid: false` and exit 3. Replacing a receipt and
its expected digest together cannot establish historical consistency. Archive the
reviewed package revision: future validator releases can deliberately change the
assessment or version pin and require review.

## Exit codes and SDK

| Workflow result | Exit code |
| --- | --- |
| Verified assessment, valid audit, or comparable assessment without regression | 0 |
| Invalid usage or unsupported option | 2 |
| Invalid evidence, input, or noncomparable assessment | 3 |
| Comparable assurance regression | 5 |
| Snapshot cannot be opened | 6 |

An unresolved native policy decision remains a successful evaluation. These operator exit codes report evidence verification, not a change to the existing `decide` contract.

The root package exports `triageCase`, `createEvidenceChecklist`, `assessCases`, `compareCaseAssessments`, and `auditJsonlStore`. The report entry point also exports `renderCaseReportMarkdown` and `renderCaseCoverageCsv`. SDK assessment anchors contain raw `Uint8Array` bytes; base64 conversion applies only to the JSON CLI boundary. Report renderers accept derived reports as presentation data; re-verify the source CasePack before relying on their contents.

Additional root exports are `inventoryCaseEvidence`, `createCaseReviewQueue`,
`renderCaseReviewQueueCsv`, `compareCaseCoverage`, `compareCaseEnvelopes`,
`compareCaseFindings`, `compareCaseAnchorContext`, `createAssessmentReceipt` and
`verifyAssessmentReceipt`. The new raw-reference metadata views accept at most
1,024 unique ASCII reference IDs (1 to 128 characters), 16 MiB per byte array and
64 MiB total in memory. Through the JSON CLI, each `bytesBase64` value is at
most 8 MiB of base64 text and the whole document at most 17 MiB.

Run the self-cleaning persistence demonstration from a source checkout:

```bash
npm run build
node examples/operator-workflow.mjs
```

It stores a synthetic unresolved decision, checks an unanchored and demonstration-anchored snapshot, prints bounded metadata, and removes its temporary directory.
