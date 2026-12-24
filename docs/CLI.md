# CLI reference

The package installs two equivalent binaries, `mandatebound` and `alb`. From a
source checkout, run `npm run build` and then `node dist/cli.js`. This page
covers every command, its input shape, its output and its exit codes. Task
guides with worked examples are linked from each section.

## Input conventions

- A JSON command reads exactly one document: `--input PATH`, a single
  positional path, or stdin. `-` names stdin explicitly. Passing both a
  positional path and `--input` is a usage error.
- An interactive terminal never supplies implicit stdin: without a path the
  command exits 2 and asks for one.
- A path must name a regular file, not a symbolic link or directory, within the
  size limit below. An empty or whitespace-only document is rejected.
- Parsing is strict: UTF-8 only, no duplicate keys, no `__proto__`,
  `constructor` or `prototype` keys, at most 10,000 array items and 10,000
  object keys, and a string may use the whole document budget. A parse error
  reports its code and UTF-16 `offset`, never the offending text.
- Output is one JSON line on stdout: `{"ok": true|false, "result": ...}`, or
  `{"ok": false, "error": {"code", "message"}}` on failure. The same diagnostic
  is written to stderr as one JSON line with `"level": "error"`. Messages never
  reflect paths, input values or exception text.
- `--format json` is accepted everywhere JSON is the output. Only
  `case-report`, `simulate`, `desk`, `help`, `ap2-dispute render`, `ap2-dispute packet`,
  `operator queue` and [`operator bottlenecks`](EVIDENCE_OPERATIONS.md#cross-case-collection-bottlenecks) offer other formats.
- `--format text` prints a plain-language summary for a person to read. On an
  interactive terminal `help` and `desk` use it without being asked. Color
  appears only on a terminal and never when `NO_COLOR` is set. Scripts that read
  stdout through a pipe always get JSON unless they ask for something else.
- A reader that closes the pipe early, such as `head`, ends the command quietly.

### Input limits

| Input | Maximum size | Maximum depth | Maximum nodes |
| --- | --- | --- | --- |
| Every JSON command not listed below | 4 MiB | 32 | 100,000 |
| `casepack`, `case-report` and other `operator` actions | 17 MiB | 48 | 250,000 |
| Receipt decision review, registration, explicit register choice and choice verification | 35 MiB | 50 | 510,000 |
| Receiving-desk choice handoff review | 53 MiB | 52 | 770,000 |
| `ap2-dispute` | 17 MiB | 32 | 100,000 |
| Canonical CasePack input bound into an operator receipt | 16 MiB | 48 | 250,000 |

The 17 MiB documents leave room for one CasePack or Pack inside its 16 MiB
canonical bound plus the surrounding JSON. An `ap2-dispute batch` document
holds every Pack it re-verifies, so the cap applies to their total size. External evidence for `review` is
also capped at 1 MiB of decoded bytes. `operator audit` reads a store snapshot
of at most 32 MiB, 100,000 records and 1 MiB per record.

## Try it

### desk

Serves the [evidence desk](DESK.md), a browser page over the same verifier, in
the foreground until it is stopped. It takes the `--host` and `--port` options of
[`serve`](#serve), with the same loopback rules, and keeps no store. Once
listening it prints the address to open. With `--format json` the address is
`result.url`.

### sample

Prints one synthetic input document, so every other command can be tried
without evidence of your own. The keys behind a sample exist only in memory, so
each run prints different digests. The document is printed bare, without the
`{"ok", "result"}` wrapper, and goes straight into the command that reads it:

| Name | Shows | Read by |
| --- | --- | --- |
| `complete` | Every required record present and matching | `case-report`, `casepack verify`, `operator` |
| `missing-receipt` | A required payment receipt that was never supplied | same |
| `altered-checkout` | A checkout file that differs from the sealed digest | same |
| `late-receipt` | A receipt captured after its window closed | same |
| `bytes-not-supplied` | A sealed reference with no file to compare | same |
| `expired-delegation` | Matching records, with the agent's authority ended | same |
| `batch` | All six cases in one document | `operator batch`, `operator queue`, `operator dossier` |
| `evaluation` | A complete evaluation case | `preview`, `decide` |
| `bundle` | A native evidence bundle | `verify` |

An unknown name exits 3 with `ALB_SAMPLE_UNKNOWN`.

```bash
mandatebound sample altered-checkout | mandatebound case-report --format text
mandatebound sample batch | mandatebound operator queue --format csv
```

## Native evidence and policy

### verify

Input: a native `EvidenceBundle` (`.albx.json`). Output: the bundle
verification report. Exit 0 when the bundle verifies, 3 when it does not or the
input is invalid. Verification never evaluates policy.

### decide and preview

Input: a complete evaluation case, the same object the reference API accepts at
`POST /v1/evaluations`: `caseId`, `asOf`, `pins` (`asOf`, `policyDigest`,
`trustSnapshotDigest`, `rulebookDigest`, `schemaDigests`, `engineVersion`),
`policy`, `rulebook`, `trustSnapshot`, and the `runtimeEvents`,
`priorReceipts` and `causationAttestations` arrays, plus optional object-valued
`trustRootJwk`, `mandate`, `executionReceipt`, `incidentReport`,
`evidenceBundle`, `priorDecision` and string `appealId`. No other key is
accepted.

An incomplete case exits 3 with `ALB_EXTERNAL_PINS_REQUIRED`, and an unknown key
or non-object input exits 3 with `ALB_EVALUATION_SHAPE`. Both happen before the
engine runs or a store opens. A complete case exits 0 with the decision, whatever
its outcome: `unresolved` is a successful evaluation and `legalEffect` stays
`not-determined`.

`decide` appends the decision to `--store PATH`, a JSONL store, or to a
throwaway in-memory store when no path is given. It can also exit 5 for a store
state conflict, 6 when the store is unavailable or locked (see
[Store locking](OPERATOR_WORKFLOWS.md#store-locking)), and 3 for a corrupt store
record, with the failing `line` reported. `preview` never opens a store and
rejects `--store` with exit 2.

### explain

Input: a schema-valid native decision. Output:
`{explanation, legalEffect: "not-determined"}`. Exit 0, or 3 for an invalid
decision.

### appeal

Input: an appeal event, or exactly `{event, decision?}` to seed the store with
the decision first. Any other key beside `event` exits 3. Uses `--store PATH`
like `decide`. Exit 0 with the appeal state after appending, 3 for an invalid
event or envelope, 4 when the appealed decision is not in the store, 5 for an
out-of-sequence, forked, duplicate, terminal or superseding conflict, and 6 when
the store is unavailable or locked.

### replay

Input: a bare array of appeal events, or exactly `{events, checkpoint?}`. A
checkpoint is `{sequence, headDigest}`: a safe integer of at least 1 and a
sha256 digest of the last event, retained independently. Exit 0 when the
history replays without issues, 5 for any replay issue including a checkpoint
mismatch, and 3 for an invalid envelope, event or checkpoint. A malformed
checkpoint is rejected without echoing it.

### simulate

Runs one named synthetic scenario, or every scenario with `all` (the default).
Name it positionally or with `--scenario`, not both. Scenarios: `all`,
`principal`, `operator`, `model_vendor`, `unresolved`, `expiry`, `replay`,
`tamper`, `conflict`, `appeal`. Exit 0; an unknown name exits 3 with
`ALB_SCENARIO_UNKNOWN` and the list above.

## review

Binds caller-supplied external source evidence to a deterministic
`MandateBoundExternalEvidenceReview/v1` record. Input, with exactly these keys
at every level:

```json
{
  "source": { "sourceId": "rail-1", "eventClass": "settlement" },
  "evidence": {
    "mediaType": "application/json",
    "bytesBase64": "<canonical base64 of the exact evidence bytes>",
    "digest": "sha256:<hex of those bytes>",
    "byteLength": 1234
  },
  "anchors": { "expectedDigest": "sha256:<independently retained digest>" },
  "upstream": {
    "verifier": "rail-verifier",
    "valid": true,
    "actionId": "<action id the upstream verifier reported>",
    "outcome": "<outcome the upstream verifier reported>",
    "trustedKeyIds": ["key-1"]
  }
}
```

Identifiers are 1 to 128 ASCII characters. `trustedKeyIds` must not repeat an
identifier. The decoded evidence is 1 byte to 1 MiB.

When the evidence is a JSON object, the review extracts `action.action_id` and
the `settlement_receipt` fields `action_id`, `receipt_id`, `outcome`,
`recourse_final_status`, `event_chain_head` and `action_digest`, each a
non-empty string.

| Verdict | When | Exit |
| --- | --- | --- |
| `recorded` | Bytes match both digests and the length, the receipt is bound to the action, and the action ID and outcome equal the upstream assertion | 0 |
| `conflicting` | A length or digest mismatch, a receipt bound to another action, or an action ID or outcome that differs from the upstream assertion | 5 |
| `unsupported` | A media type other than `application/json`, or evidence without the extracted fields | 3 |

Malformed input exits 3 with a message naming the failing field. `upstream.valid`
is recorded as the caller's assertion and never re-verified: no source signature
is checked here. Source truth stays unknown and `legalEffect` stays
`not-determined`.

## serve

Runs the loopback-only reference HTTP API in the foreground until it is
stopped. Options:

- `--host`: a loopback IP literal, `127.0.0.1` by default. Any other value,
  including the name `localhost`, `0.0.0.0` or `::`, exits 2 before a store
  opens. `::1` is accepted where the platform provides IPv6 loopback.
- `--port`: 0 to 65535. The default 0 picks an ephemeral port. A busy,
  unbindable or forbidden port exits 6 with `ALB_SERVE_UNAVAILABLE`.
- `--store PATH`: persist decisions and appeals to a JSONL store, which the
  server holds as its only writer. Without it the store is in memory.

Once listening it prints `{"ok": true, "result": {"status": "listening",
"host", "port"}}`. Every request must come from a loopback peer and carry
exactly one `Host` header equal to `<host>:<port>` (IPv6 in brackets, for
example `[::1]:8787`). An `Origin` header, when present, must equal
`http://<host>:<port>`. Anything else is answered with HTTP 403 before routing.
The routes and their Problem Details errors are specified in
[`openapi/openapi.json`](../openapi/openapi.json).

SIGINT (Ctrl+C) or SIGTERM closes the server and its store, removes the store
lock and exits 130 or 143. A second signal terminates at once. A store whose
lock is already held exits 6; see
[Store locking](OPERATOR_WORKFLOWS.md#store-locking) for recovering a stale
lock.

## CasePack, reports and policy

`casepack` actions: `build` (an unsealed CasePack, bare or as `{casePack}`),
`verify` and `unpack` (`{casePack, anchors}`), and `diff` (`{before, after}`,
each `{casePack, anchors}`). Exit 0 when the CasePack is built, valid, unpacked
or comparable, otherwise 3. Raw evidence in `anchors.rawEvidence` is encoded as
`{referenceId, bytesBase64}` with canonical standard base64 of at most 8 MiB of
text per entry and 1,024 entries. See [V1.1 profile](V1_1.md).

To read just the requirements that need attention, use `--format outstanding`.
It omits satisfied and inapplicable rows. It keeps all case checks, findings
and the assessment limits visible.

To compare coverage, run the following commands on synthetic cases.

```sh
mandatebound sample complete > reference.json
mandatebound sample altered-checkout | mandatebound case-report --format text --compare reference.json
```

The reference must be a file. The comparison lists changes in status or
match count, including IDs appearing in only one report. It uses exact
requirement IDs across potentially different cases. Missing assessment
data and duplicate IDs make a comparison unavailable. Checks, findings
and the exit code describe the current case. Each input uses the same
CasePack limits as a single report.

`case-report` reads `{casePack, anchors}` and renders `--format json`, `text`, `outstanding`, `html`,
`markdown`, `csv`, `findings-csv` or `envelopes-csv`. Exit 0 for a valid report, 3 otherwise; the report is
printed either way. HTML and Markdown include native-bundle verification,
verified-entry counts and whether trust was checked. Both preserve per-envelope
integrity, coverage, upstream-validity and evidence-eligibility results; these
statuses do not establish source truth. If no coverage rows were returned, the
printable formats say so. For an invalid assessment that is missing information,
not proof that zero requirements need review. The `csv` format exports coverage.
`findings-csv` exports verifier codes, paths and messages. `envelopes-csv` exports
envelope integrity, coverage, upstream validity, eligibility and source truth.
Each CSV includes assessment metadata even when its collection is empty.

`policy` actions: `validate` (`{policy, rulebook}`), `test`
(`{policy, rulebook, cases}`) and `diff` (`{before, after}` rulebooks). Exit 0
when valid, 3 when invalid, and 5 when `test` runs but an expectation fails.

## ap2-dispute

Actions: `resolve`, `pack`, `verify`, `render`, `batch`, `reconcile`, `packet`.
`resolve` reads `{transactionId, asOf, verificationPlan, sources}`; `pack` adds
`createdAt`, `checkoutVersions` and `revocations`. `verify`, `render` and
`reconcile` read a Pack, or the `{ok: true, result}` envelope that `pack`
printed, and require an independently retained `--expected-pack-digest`, without
which they exit 2. `render` accepts `--format json`, `html`, `markdown` or
`csv`; the CSV has one row per timeline event and CRLF line endings. A CSV
cell that would start a spreadsheet formula gets a leading `'`, and that
includes the roughly 1 in 64 base64url transaction IDs that begin with `-`, so
strip one leading `'` from `transactionId` before joining it to other records.

Exit 0 for `evidence_verified` or `verified`, 5 for `unresolved`, and 3 for
invalid input or a Pack that is not even well formed. `pack` exits 0 or 3.

`batch` re-verifies retained Packs and reads exactly `{packs: [...]}`: 1 to 100
items of `{id, pack, expectedPackDigest, previousStatus?}`, where `id` is unique
and matches `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`, `pack` is a Pack or its
`{ok: true, result}` envelope, and the optional `previousStatus` is `verified`
or `unresolved`. Each item is verified against its own digest, so `batch` takes
no `--expected-pack-digest`. The whole batch document counts against the
`ap2-dispute` input limits, so 100 Packs fit in one run only when they average
under about 170 KiB each; an oversized batch exits 3 like any oversized input.
Split a larger set across several runs, or call
`verifyAp2DisputeEvidencePacks`, which has no document cap. It exits 3 for a
malformed batch or any Pack that is not well formed, otherwise 5 when any Pack
is `unresolved` or differs from its `previousStatus`, and otherwise 0.

`reconcile` compares the closed Payment Mandate with the merchant-signed
Checkout it is bound to and prints `matched`, `mismatched` or `not_comparable`
for the payee, the currency and the amount against the Checkout `total`. It is
a review signal and never changes `verify`. It exits 0 when the Pack verifies
and every check matches, 5 for an unverified Pack or any mismatched or
noncomparable check, and 3 for a Pack that is not well formed.

`packet` reads a Pack like `reconcile` and also requires `--category` with
`not_authorized`, `not_received` or `not_as_described`; without a valid
category it exits 2. It prints a metadata-only dispute response packet that
marks each fact for that category `supported`, `contradicted`,
`not_established` or `outside_pack`, and accepts `--format json` or
`markdown`. It exits 0 when the Pack verifies and supports every in-Pack fact,
5 for an unverified Pack or a contradicted or unestablished fact, and 3 for a
Pack that is not well formed. See [V1.2 profile](V1_2.md).

## verifiable-intent

Actions: `verify`. It reads one Verifiable Intent v0.1 chain as
`{l1, l2, issuerKeySnapshot, expectedIssuerKeySourceDigest, asOf}` plus the
optional `l2PaymentPresentation`, `l2CheckoutPresentation`, `l3Payment`,
`l3Checkout`, `merchantKeySnapshot`, `expectedMerchantKeySourceDigest` and
`expected` (`l2Audience`, `l2Nonce`, `l3PaymentAudience`, `l3PaymentNonce`,
`l3CheckoutAudience`, `l3CheckoutNonce`). Each presentation is the exact
`~`-separated string the recipient received, and `asOf` is the instant it was
presented. Any other key exits 3.

It prints a `MandateBoundVerifiableIntentChainReport/v1` with gates, the
constraint evaluation and presentation digests, never the presentations. It
exits 0 when the chain is `verified` and its constraints are `satisfied` or not
applicable, 5 when the chain is `ineligible` or verified with `violated` or
`incomplete` constraints, and 3 when the chain is `invalid`. See
[Verifiable Intent](VERIFIABLE_INTENT.md).

## operator

Use `operator queue --round-budgets 5,4,8` to allocate reviews across rounds
or `operator queue --finish-in 3` to find the smallest uniform task budget.
Both require JSON output. See [review work planning](EVIDENCE_OPERATIONS.md#allocate-review-work-and-inspect-changes).

Actions: `triage`, `checklist`, `batch`, `compare`, `audit`, `inventory`,
`queue`, `coverage-diff`, `envelope-diff`, `finding-diff`, `anchor-diff`,
`receipt`, `receipt-verify`, `collect`, `sources`, `timeline`, `lineage`,
`checkpoints`, `windows`, `reuse`, `bottlenecks`, `findings`, `batch-diff`, `dossier`,
`case-open`, `case-act`, `case-refresh`, `case-handoff`, `case-review-changes`,
`case-acknowledge-changes`, `case-verify-acknowledgment`, `custody-init`,
`custody-act`, `custody-refresh`, `custody-review`, `custody-export`, `custody-backup`,
`custody-restore`, `custody-advance`, `custody-recover-prefix`, `reconcile-receipts`,
`decide-receipt`, `review-receipt-decision`, `register-receipt-decision`,
`review-registered-decision`, `compare-register-copies`, `choose-register-copy`,
`verify-register-choice`, `review-choice-handoff`.

Owners can [review an evidence-change interval and verify its acknowledgment](case-governance.md#review-and-acknowledge-an-evidence-change-interval). These commands accept the standard 17 MiB operator input.

The receiving desk can [review a frozen choice against its current case and register](case-governance.md#review-a-choice-at-the-current-desk). The 53 MiB budget allows the two historical evidence sources, the current source, and their surrounding registers and pins.

The comparison accepts two pinned registers within the 17 MiB operator limit. Receipt decision review, registration, registered decision review, sibling choice and choice verification use the 35 MiB decision review budget. A receiving desk can [check which decision was adopted](case-governance.md#select-a-replacement-receipt-decision) or [recover a choice between sibling copies](case-governance.md#choose-between-sibling-register-copies).

The [receipt disposition workflow](case-governance.md#record-and-review-an-owner-disposition) records an owner decision for one receipt and checks its scope on a later export.

For detached custody receipts, `reconcile-receipts` checks the portable case file,
external head, evidence, and participant rows without a store. See [receipt reconciliation](case-governance.md#reconcile-detached-receipts).

The custody commands require `--store DIRECTORY`. They persist one case
locally and arbitrate simultaneous writers. See [local case custody](case-governance.md#local-case-custody), [backup and restore](case-governance.md#back-up-and-restore-local-custody), [updating a lagging store](case-governance.md#advance-a-lagging-custody-directory), and [recovering a historical cutoff](case-governance.md#recover-a-confirmed-historical-prefix).

The [case governance guide](case-governance.md) covers case-file intake,
evidence collection and disputes, decision review, handoff, and recovery.

Input shapes, outputs and the per-action exit rules are in
[Operator workflows](OPERATOR_WORKFLOWS.md) and
[Evidence operations](EVIDENCE_OPERATIONS.md). In short: 0 for a valid result
without regression, 3 for invalid evidence, input or noncomparable cases, 5 for
a regression, changed context or a receipt mismatch, and 6 when an audit
snapshot cannot be opened. `audit` requires `--store`, and `receipt-verify`
requires `--expected-receipt-digest`.

## conformance, help and version

`conformance` takes no input and prints the runtime capability statement. The
published declaration for this release, which a test keeps equal to it, is
described in [the conformance README](../conformance/v2.2/README.md).

`help` (or `--help`, `-h`) and `version` (or `--version`) take no input and exit 0.
Both print `name`, `version`, `protocolVersion`, `releaseVersion`,
`engineVersion` and `ap2PackFormatRelease`. `version` is kept as an alias of
`protocolVersion` for existing callers; `releaseVersion` is the package release
and `ap2PackFormatRelease` the frozen AP2 Pack format release. Help adds
`usage`, `commands` (with each subcommand family's `actions`), `input`,
`scenarios` and `exitCodes`. See [ADR 0003](adr/0003-version-layers.md) for the
version layers.

## Exit codes

| Code | Name | Meaning |
| --- | --- | --- |
| 0 | `SUCCESS` | Completed. An unresolved policy outcome is still a successful evaluation. |
| 2 | `USAGE` | Unknown command, action or option, or an invalid option value. |
| 3 | `INVALID` | Invalid input, evidence or artifact, or a noncomparable or failed verification. |
| 4 | `NOT_FOUND` | A requested stored resource does not exist. |
| 5 | `CONFLICT` | A regression, conflict, mismatch or unresolved verification that needs review. |
| 6 | `UNAVAILABLE` | Storage, a held store lock, or the requested loopback address or port is unavailable. |
| 70 | `INTERNAL` | Unexpected internal failure; the command could not be completed. |

`serve` additionally exits 130 after SIGINT and 143 after SIGTERM.
