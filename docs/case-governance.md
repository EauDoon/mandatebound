# Offline case governance

An operator can start with the same JSON invocation used by `case-report`. Keep the original CasePack, raw bytes, and independently held policy, contract and optional trust anchors. Existing reports alone lack the material needed for intake. The historical assessment receipt includes the engine and package versions. For reproducible handoff retain the version that produced it. Migrating a case to another supported version involves replaying the prior journal and explicitly refreshing the evidence under that version.

## Open and retain a case

Prepare an intake document with `invocation` (the existing `{casePack, anchors}`), an ASCII operator ID in `actor`, and `at`, a canonical UTC timestamp with milliseconds at or after the assessment. Run:

```sh
mandatebound operator case-open --input intake.json > intake-result.json
```

On exit 0 save the response's `result` as the case file. Retain its `head` separately, through the operator's trusted local recordkeeping process. Every subsequent input includes that case file in `caseFile` and the separately held digest in `expectedHead`. Commands write a response to stdout. Keep the last accepted file until the new output and digest have been retained. Use a fresh output path for every command. Concurrent editors can produce competing children from one head. A designated custodian must serialize adoption of a new head or select a branch and reapply the other operator's actions after review.

## Operate on the case

| Command under `mandatebound operator` | Additional input fields | Result |
| --- | --- | --- |
| `case-act` | `event` | Updated case file |
| `case-refresh` | `invocation`, `actor`, `at`, `reason` | Reassessed evidence and changed fields requiring acknowledgment |
| `case-handoff` | `invocation` | Reviewer brief after replay against the independent head and recomputation of the current evidence basis |

Every event has a `kind`, `actor`, and `at`. Time may stay the same or advance. Each event below also requires a single-line `reason` of up to 512 characters. Keep sensitive facts and raw evidence out of the notes.

| Kind | Other fields | Effect |
| --- | --- | --- |
| `transfer` | `to` | Hands case ownership to another operator |
| `request` | `id`, `reference`, `assignee` | Assigns collection for a named incomplete reference |
| `close-request` | `id`, `outcome` | `fulfilled` requires a supplied reference matching the original descriptor. `withdrawn` records why collection stopped. Evidence gaps remain visible. |
| `dispute` | `id`, `reference` | Flags a known reference for examination |
| `resolve` | `id` | Records the operator's resolution while retaining the original challenge |
| `acknowledge` | `receipt` | Records review of changes against the current receipt |
| `propose` | `disposition`, `reviewer`, `receipt` | Freezes a rationale, reviewer and current evidence basis |
| `review` | `outcome` | Designated reviewer records `accepted` or `returned` |
| `reopen` | None | Opens a closed case for another decision cycle |

For example, submit the following document with `case-act` after replacing the illustrative values with the retained file, head, reference and time.

```json
{
  "caseFile": {"format": "MandateBoundGovernanceCase/v1", "events": [], "head": "<retained head>"},
  "expectedHead": "<independent pin>",
  "event": {"kind": "request", "actor": "intake", "at": "2026-11-30T12:00:00.000Z", "id": "r1",
    "reference": "raw.alpha", "assignee": "collector", "reason": "Obtain the missing capture."}
}
```

## Review and recovery

Read `basis.receipt` and `blockers` from the handoff. A successful handoff verifies replay and the supplied assessment. Readiness is reported separately in `readyForEvidenceDisposition`. The disposition `evidence-reviewed` requires all assurance, collection, dispute and drift blockers to clear. `escalate` routes an incomplete case for further investigation and preserves every blocker in the handoff. A changed assessment supersedes a pending proposal. Refreshing a closed case requires reopening it first.

The proposer and designated reviewer must use distinct local IDs, compared case-insensitively for separation. Operators supply their own labels, timestamps and notes. The workflow performs no identity authentication. Hashes bind the records to the independently held head. A new reviewer verifies the current evidence using locally supplied bytes and anchors. Historical evidence can be rechecked using a retained case prefix, its independent head and the input snapshot for that revision.

Malformed inputs return exit 3. A stale head, altered evidence or blocked transition returns exit 5. Recover by replaying the last retained case with its separately saved head and matching evidence. Retain revisions locally with appropriate access controls. The case file contains operator reasons, IDs and evidence metadata. Limits are 512 events and 1 MiB of canonical case JSON. A full journal can be retained and verified, then a new intake opened with a documented reference to the previous head in the operator's local records.

These are non-binding operator dispositions. Source truth remains unknown, global completeness remains unestablished and legal effect remains undetermined.

## Local case custody

For operators sharing one local machine, a custody directory selects one successor for each adopted head. It accepts an existing portable case, including its earlier decisions. The custodian needs the original invocation and a separately retained head. Keep one case per directory on a trusted local filesystem that supports atomic hard links. The operating system controls access to the directory, ancestors, and operator files.

1. Run `mandatebound operator custody-init --store ./case-review --input adoption.json`. The adoption document contains `caseFile`, `expectedHead` and `invocation`. Verification precedes directory creation. An existing case with a different imported head is rejected.
2. Submit `{"expectedHead":"<pinned head>","event":{...}}` with `custody-act --store ./case-review`. Use the event fields above. For new evidence use `custody-refresh` with `expectedHead`, `invocation`, `actor`, `at`, and `reason`. A successful mutation returns `committedHead`. Keep the receipt separately before the next operation.
3. If output was lost, repeat the exact request, including its original timestamp and pin. When its transition already occupies that revision, the response contains the original `committedHead` and `replayed: true`. This applies even if later decisions were recorded. The receipt identifies that transaction and may precede the current tip.
4. A competing proposal for the same revision returns exit 5. Run `custody-review` with the retained ancestor in `expectedHead` and the evidence for the currently observed assessment in `invocation`. Inspect `interveningEvents`, the handoff and `observedHead`. If `requiresHeadConfirmation` is true, confirm the observed digest with the custodian's independent record before adopting it. If evidence changed, obtain the current invocation from the custodian. Re-evaluate the intended action against the confirmed history and submit an updated request.
5. Run `custody-export` with the independently confirmed current `expectedHead` and matching `invocation`. The response contains the complete portable `caseFile` plus its reverified `handoff`. Preserve the output for backup or import it into a fresh directory. Recovery after a missing or damaged revision begins with a verified portable backup and its externally retained digest.

The journal writes and flushes a temporary record, then creates its final numbered link exclusively. Competing actions cannot overwrite that link. Readers ignore incomplete staging files. A killed writer leaves either the earlier verified state or one completely readable committed transition. On POSIX the publisher also flushes the directory. Windows directory flush and hardware power-loss guarantees depend on the host filesystem. For a shared network filesystem use the portable file workflow unless equivalent hard-link and durability semantics have been verified.

A successful review or export describes the snapshot it read. Another writer can advance immediately afterward. Review accepts the imported head or a later ancestor recorded in this directory. Any older history inside an imported case remains available in the portable journal. Missing or malformed revisions block writes when detected. Deletion of a tail can only be detected against an independently held head. Use a private directory and retain the confirmation and source evidence separately. One stored base plus its subsequent events fits the portable case limits above. Partial staging files can be removed offline after every writer has stopped.
