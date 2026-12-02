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

## Review and acknowledge an evidence-change interval

Two refreshes can restore the original assessment receipt after different evidence went missing. The case owner can inspect every refresh since intake or the most recent acknowledgment, including a legacy v1 acknowledgment. Prepare `source.json` with `caseFile`, its independently retained `expectedHead` and the current `invocation` containing evidence and anchors.

```sh
mandatebound operator case-review-changes --input source.json > review.json
jq '.result | {reviewHead, baselineHead, steps, canAcknowledge, otherBlockers, reviewDigest}' review.json
```

Each step identifies the event number, its hash, both assessment receipts and the changes to assessment properties and reference descriptors or statuses. A null reference endpoint means that the reference was added or removed. The report reassesses the evidence supplied for the tip. Earlier steps describe the assessments recorded in the pinned journal. Historical bytes and anchors can be separately reassessed if retained. The report contains no raw evidence bodies.

After reviewing the steps, retain `reviewDigest` separately. An owner can acknowledge an open case with pending refreshes. Supply that reviewed digest, the owner label, a UTC time with milliseconds and a reason. Only the evidence-change acknowledgment clears. `otherBlockers` identifies collection, dispute or assurance work still outstanding.

```sh
jq --arg digest "$reviewed_digest" --arg actor "$case_owner" --arg at "$ack_time" --arg reason "$ack_reason" \
  '. + {expectedReviewDigest:$digest,actor:$actor,at:$at,reason:$reason}' source.json > acknowledge-input.json
mandatebound operator case-acknowledge-changes --input acknowledge-input.json > candidate.json
jq '.result.caseFile' candidate.json > candidate-case.json
jq '.result.acknowledgment' candidate.json > acknowledgment.json
```

The result contains the ordinary v1 `acknowledge` event plus a detached receipt. Preserve the receipt and its `acknowledgmentDigest` separately. The review digest covers the case head, so an intervening action or a sibling with an identical assessment receipt requires another review. A current case with no pending refreshes returns a review with an empty step list and `canAcknowledge: false`. Acknowledging it returns exit 5.

For local custody, submit the candidate's last event through `custody-act` using the independently retained pre-acknowledgment head. Confirm the returned committed head against `acknowledgedHead` before treating the candidate as adopted. Retry the same request after a lost response or inspect the competing revision using `custody-review`. A portable candidate alone establishes no custody adoption.

To verify later, obtain an independently confirmed case export that should contain the acknowledgment. Supply the evidence invocation from the acknowledgment epoch, even when the desk has since refreshed the case. The detached receipt identifies the event to locate. Its digest must come from an independent record.

```sh
jq -n --slurpfile file confirmed-case.json --slurpfile inv acknowledgment-era-invocation.json \
  --slurpfile ack acknowledgment.json --arg head "$confirmed_case_head" --arg digest "$acknowledgment_pin" \
  '{caseFile:$file[0],expectedHead:$head,invocation:$inv[0],acknowledgment:$ack[0],expectedAcknowledgmentDigest:$digest}' > verify-ack.json
mandatebound operator case-verify-acknowledgment --input verify-ack.json
```

The verifier reproduces the historic review from the confirmed case prefix and checks the acknowledgment event. It reports `tip` or `ancestor`, the recorded actor, time and reason, and the number of refreshes after that event. Later refreshes belong to subsequent review. Wrong evidence, an unadopted fork or a mismatched pin yields an error. A valid receipt establishes a reproducible interval and a matching event. It cannot authenticate an operator or show which material a person read. Existing v1 cases, events and custody commands require no conversion.

## Local case custody

For operators sharing one local machine, a custody directory selects one successor for each adopted head. It accepts an existing portable case, including its earlier decisions. The custodian needs the original invocation and a separately retained head. Keep one case per directory on a trusted local filesystem that supports atomic hard links. The operating system controls access to the directory, ancestors, and operator files.

1. Run `mandatebound operator custody-init --store ./case-review --input adoption.json`. The adoption document contains `caseFile`, `expectedHead` and `invocation`. Verification precedes directory creation. An existing case with a different imported head is rejected.
2. Submit `{"expectedHead":"<pinned head>","event":{...}}` with `custody-act --store ./case-review`. Use the event fields above. For new evidence use `custody-refresh` with `expectedHead`, `invocation`, `actor`, `at`, and `reason`. A successful mutation returns `committedHead`. Keep the receipt separately before the next operation.
3. If output was lost, repeat the exact request, including its original timestamp and pin. When its transition already occupies that revision, the response contains the original `committedHead` and `replayed: true`. This applies even if later decisions were recorded. The receipt identifies that transaction and may precede the current tip.
4. A competing proposal for the same revision returns exit 5. Run `custody-review` with the retained ancestor in `expectedHead` and the evidence for the currently observed assessment in `invocation`. Inspect `interveningEvents`, the handoff and `observedHead`. If `requiresHeadConfirmation` is true, confirm the observed digest with the custodian's independent record before adopting it. If evidence changed, obtain the current invocation from the custodian. Re-evaluate the intended action against the confirmed history and submit an updated request.
5. Run `custody-export` with the independently confirmed current `expectedHead` and matching `invocation`. The response contains the complete portable `caseFile` plus its reverified `handoff`. Preserve the output for backup or import it into a fresh directory. Recovery after a missing or damaged revision begins with a verified portable backup and its externally retained digest.

The journal writes and flushes a temporary record, then creates its final numbered link exclusively. Competing actions cannot overwrite that link. Readers ignore incomplete staging files. A killed writer leaves either the earlier verified state or one completely readable committed transition. On POSIX the publisher also flushes the directory. Windows directory flush and hardware power-loss guarantees depend on the host filesystem. For a shared network filesystem use the portable file workflow unless equivalent hard-link and durability semantics have been verified.

A successful review or export describes the snapshot it read. Another writer can advance immediately afterward. Review accepts the imported head or a later ancestor recorded in this directory. Any older history inside an imported case remains available in the portable journal. Missing or malformed revisions block writes when detected. Deletion of a tail can only be detected against an independently held head. Use a private directory and retain the confirmation and source evidence separately. One stored base plus its subsequent events fits the portable case limits above. Partial staging files can be removed offline after every writer has stopped.

## Back up and restore local custody

An ordinary `custody-export` preserves the case journal. Initializing another directory from that export starts a new local custody history at the imported tip. To carry pending request retries and ancestor review to a replacement directory, preserve the original custody boundary with `custody-backup`.

Obtain the original `custody-init` committed head and the head of the revision to back up from your independent records. Supply the current assessment invocation, including the CasePack, raw bytes and anchors. The backup contains the journal and its original import head. Retain the evidence separately. A lost refresh response may also require the invocation used for that original refresh.

```sh
jq -n --slurpfile inv current-invocation.json --arg tip "$current_head" --arg base "$original_import_head" \
  '{invocation:$inv[0],expectedHead:$tip,expectedImportHead:$base}' > backup-input.json
mandatebound operator custody-backup --store ./original-custody --input backup-input.json > backup-response.json &&
  jq '.result' backup-response.json > custody-backup.json
```

Record the returned `backupDigest` separately. Keep the original import and backed-up tip pins. A backup reflects the specified revision. Before moving the active desk, account for later writes and designate the accepting directory. Two writable copies can choose different successors.

At the replacement desk, assemble the saved backup, its independently retained digest, both head pins and the matching tip invocation. Use a new or empty private directory on a local filesystem with hard-link support.

```sh
jq -n --slurpfile b custody-backup.json --slurpfile inv current-invocation.json \
  --arg digest "$retained_backup_digest" --arg tip "$backed_up_head" --arg base "$original_import_head" \
  '{backup:$b[0],expectedBackupDigest:$digest,expectedHead:$tip,expectedImportHead:$base,invocation:$inv[0]}' > restore-input.json
mandatebound operator custody-restore --store ./replacement-custody --input restore-input.json
```

Restore verifies the journal, backup digest, both head pins and tip assessment before publishing a single initial checkpoint. The returned v1 custody receipt names the backed-up head. If a response is lost, retry the same command. A matching destination that has already advanced returns `replayed: true` for the backed-up revision and keeps its later events. A destination with a different import boundary, a competing successor or a shorter history returns conflict. Unexpected directory contents fail validation.

Resume ordinary `custody-act`, `custody-refresh`, `custody-review` and `custody-export` operations. An exact past mutation returns its prior committed receipt, and an ancestor review exposes intervening events from the original local boundary. Earlier events included in the originally imported case remain visible in the portable journal but carry no local retry position. A later backup of the restored directory retains this same boundary.

Existing custody directories remain readable. Restored directories use a checkpoint record in slot zero and require a runtime with backup support. Portable case exports and custody receipts retain their v1 formats. A backup binds the supplied journal and local custody boundary. It does not establish operator identity or synchronize independent directories. The existing Windows directory-flush limitation also applies to restored custody.

## Advance a lagging custody directory

Use `custody-advance` when the directory you already work from needs later decisions from another desk on the same case history. First confirm the current head of your directory independently. Obtain the sending desk's backup, separately confirmed backup digest, original import head, target head and evidence for the target assessment. Review its intervening decisions before accepting that target.

Prepare the same `restore-input.json` used above. Add the separately retained head of the receiving directory:

```sh
jq --arg start "$confirmed_local_head" '. + {expectedLocalHead: $start}' restore-input.json > advance-input.json
mandatebound operator custody-advance --store ./receiving-custody --input advance-input.json
```

The starting head must be at or after the original import and strictly before the target in the backup. Both directories must share the import boundary. The local tip must match the confirmed start before a new write. The command replays the backup, checks its independent pins and target evidence, then atomically publishes every missing event in one new numbered file. Existing revision files keep their original bytes. Receipts and ancestor reviews address each intervening event individually.

The successful v1 receipt identifies the target. An exact retry after a lost response returns `replayed: true` when that target is already in the directory, including after further work. If a writer moved the directory partway or onto another branch, exit 5 leaves its revisions in place. Use `custody-review` with the original ancestor, confirm the observed head separately and inspect the intervening decisions. Retry from a newly confirmed local head only if the sending history extends it. For sibling histories, keep both copies and review the divergence separately.

Existing directories can be advanced directly. Once an advance record has been written, reading that directory requires a runtime supporting `custody-advance`. To move to a runtime that supports ordinary backup and restore, export a v1 custody backup at the confirmed tip and restore it into a fresh directory. The same local-filesystem and Windows durability limits apply.

## Recover a confirmed historical prefix

If a custody directory has lost a later revision, ordinary backup and export stop. Use `custody-recover-prefix` to reconstruct a separately confirmed earlier recovery point into a portable v1 backup. Obtain the original import head, the exact head you need to recover, and the evidence and anchors for the assessment at that head. A head before the original local import cannot be recovered as a local custody position.

```sh
jq -n --arg cutoff "$confirmed_recovery_head" --arg start "$confirmed_import_head" \
  --slurpfile inv historical-invocation.json \
  '{expectedHead:$cutoff,expectedImportHead:$start,invocation:$inv[0]}' > prefix-input.json
mandatebound operator custody-recover-prefix --store ./original-custody --input prefix-input.json > prefix-response.json &&
  jq -e '.result | select(.scope == "confirmed-prefix-only") | .backup' prefix-response.json > prefix-backup.json
```

The command reads consecutive numbered records from the start. It stops after verifying the complete physical record containing the cutoff. This includes the entire starting checkpoint or multi-event advance when the cutoff is inside it. A gap, unreadable record or invalid transition required to reach that point prevents recovery. The output contains the original import boundary and only the case events through the requested head. Later physical records are never opened.

The response scope is `confirmed-prefix-only`. The source directory stays untouched, and the recovered file makes no claim about later decisions or today's tip. Record the recovered backup digest separately. Use your confirmed cutoff and import pins and historical invocation with `custody-restore` in a fresh directory. A runtime that already supports v1 custody backups can perform the restore. Receipts between import and cutoff can be retried there. Keep the original store and reconcile any independently retained later receipts before resuming case work.

## Reconcile detached receipts

An operator who has the exported journal and another operator's v1 receipt can now check whether the claimed head appears anywhere in the adopted history. This works after moving the files to a different machine. It requires the case evidence used for the current export and a separately confirmed head.

Run `mandatebound operator reconcile-receipts --input reconciliation.json`. Build the input from these four fields:

| Field | Supply |
| --- | --- |
| `caseFile` | The `result.caseFile` from `custody-export`, or a portable file from `case-open` or `case-act` |
| `expectedHead` | The independently confirmed digest of the adopted export |
| `invocation` | The CasePack, verification anchors and evidence for that export |
| `participants` | Between one and 32 uniquely labelled rows, described below |

For example, after saving the CLI responses in `export.json` and `receipt.json`, the original case-report invocation in `evidence.json`, and the independently held head in the shell variable `confirmed_head`:

```sh
jq -n --slurpfile e export.json --slurpfile r receipt.json --slurpfile i evidence.json \
  --arg pin "$confirmed_head" \
  '{caseFile: $e[0].result.caseFile, expectedHead: $pin, invocation: $i[0],
    participants: [{id: "review-desk", receipt: $r[0].result}]}' > reconciliation.json
mandatebound operator reconcile-receipts --input reconciliation.json
```

Each participant row has an ASCII `id` and a `receipt` containing the original `MandateBoundCustodyReceipt/v1` record, or JSON `null` for a missing response. IDs label rows and can identify several receipts from the same person. Confirm identities and pins using the custodian's existing process. The receipt's `replayed` bit records retry behavior and has no bearing on ancestry.

| Observed status | Operator interpretation |
| --- | --- |
| `adopted-tip`, `adopted-ancestor` | The receipt names the pinned tip or a verified earlier revision. `eventsBehindTip` counts later adopted actions. An older receipt remains valid historical evidence. Use the independently confirmed tip for subsequent writes. |
| `unlocated` | The digest is absent from the export. Ask for its comparison journal before classifying a fork. |
| `ahead-of-export` | A supplied comparison journal contains the receipt after the pinned tip. Obtain a newer independently confirmed export before accepting subsequent revisions. |
| `divergent` | Both journals share the reported `sharedHead`, then contain different successor events. Review both histories. |
| `unrelated` | The supplied journal has a different intake history. This can happen with the same human case ID. |
| `receipt-missing`, `base-unlocated` | Obtain the original submission or locate its original base. |
| `prior-request-adopted` | The submitted action reconstructs the exact adopted successor. `proposedHead` records the matched transition, even if the case advanced again. |
| `competing-successor`, `no-adopted-successor` | Another transition occupies the slot, or the pinned snapshot ends at the submitted base. Confirm the live custodian's latest head before retrying. |

To locate an off-path receipt, add `alternate: {caseFile, expectedHead}` to that row. Supply a separate confirmation pin for this comparison journal. The command replays its event chain and requires it to contain the participant's receipt. Lineage is evaluated only as far as that receipt. The comparison journal's evidence bodies are not reassessed. At most eight comparison journals and 8 MiB of canonical participant JSON are accepted.

For a lost ordinary `custody-act` response, supply `receipt: null` and `attempt: {expectedHead, event}` with the exact original timestamp, actor and fields. The original request is checked against its adopted base. Recover a lost evidence-refresh response by retrying the original `custody-refresh` with its evidence at the custodian. An event alone cannot reconstruct that assessment.

Exit 0 means all receipt claims or original actions matched the supplied history. Exit 5 carries a reconciliation report when a row still needs attention. A bad pin or a mismatched primary assessment produces an error without a report. Malformed inputs, including an alternate journal that omits the receipt it was supplied to locate, return 3. Rows are sorted by ID. Reports include digests, relations and next actions. Keep the original journals and receipts for their sensitive evidence and review notes.

`assessmentValid` and `readyForEvidenceDisposition` describe the verified evidence and decision readiness separately from receipt reconciliation. Independent identity authentication, legal effect and a live store tip are outside this report. It does not write to local custody.

## Record and review an owner disposition

After reconciling a receipt, the owner can record what to do with that specific claim. A demonstrated fork or displaced action can be left outside the adopted journal with a recorded reason. An unlocated digest, missing response, or other unresolved claim can be assigned for continued investigation. The disposition is a portable companion to the original export and receipts. Preserve the original files and its independent digest.

1. Prepare `source.json` with `caseFile`, its independently confirmed `expectedHead`, the matching `invocation`, and one `participant` in the same shape used by receipt reconciliation. Include the separately pinned comparison journal when claiming a fork.
2. Create a `decision` with the current case owner's exact `actor` label, canonical UTC `at`, an `outcome` and a single-line `reason` (up to 512 characters). Use `retain-adopted-history` only for a proven `divergent` or `competing-successor` finding. Use `investigate` for any unresolved finding. The case must be open. Decision time must be at or after the latest event.
3. Run `mandatebound operator decide-receipt --input decision-input.json`, where the input contains `source` and `decision`. Save the response's `result` as the disposition record. Record its `decisionDigest` independently. The record binds the exact participant submission, finding, evidence assessment receipt, primary journal head, owner label, outcome and reason. Treat the reason as sensitive.

For example, these commands assemble the decision input and extract a record. Set the operator and timestamp to match the case being reviewed:

```sh
jq -n --slurpfile s source.json --arg owner "$case_owner" --arg at "$decision_time" \
  '{source:$s[0],decision:{actor:$owner,at:$at,outcome:"retain-adopted-history",
    reason:"The confirmed successor assigned the case to the designated reviewer."}}' > decision-input.json
mandatebound operator decide-receipt --input decision-input.json > decision-response.json
jq '.result' decision-response.json > decision-record.json
```

For later review, supply `original` (the retained source), `current` (a freshly pinned source with the same participant label), `record`, and `expectedDecisionDigest` from the independent record. Both source documents require the evidence corresponding to their own primary export. Run `mandatebound operator review-receipt-decision --input review.json`. The CLI reproduces the historical decision before testing whether it carries forward. It accepts two original-size operator inputs in a 35 MiB review document.

| Verdict | Consequence for the operator |
| --- | --- |
| `applicable` | The later export is the same or a descendant. The disposition still applies to the same submission and finding in an open case. For `retain-adopted-history`, the branch choice needs no further owner action on this evidence. For `investigate`, follow-up remains outstanding. |
| `reassess` | Review the returned `changes` and make a fresh decision if the claim still needs one. Adding a witness, replacing the participant submission, or reaching a new finding changes the basis. |
| `not-descendant` | Obtain the correct export. The report distinguishes an older prefix, a different intake and a split after shared history. |

Continuity is checked across every hash-replayed intervening event. A transfer away and back, a refresh followed by restoration of the old evidence, or a reopening requires fresh owner review even when values at the two tips match. An unrelated dispute in the same open case can leave the original receipt decision applicable. If a later receipt now matches the adopted journal, the new finding is visible and the former decision stays historical.

A usable verification report returns exit 0 when the decision carries forward and 5 when it needs reassessment or the snapshots lack the required ancestry. Wrong pins, rehashed substitutions and mismatched source evidence return an error. The historical finding and current receipt status remain available separately from the owner's chosen action. Retention does not merge the competing journal, authenticate an operator, alter source evidence, or authorize case closure. Existing v1 receipts and journals require no conversion.

## Select a replacement receipt decision

A receipt decision and its register answer different questions. The original review checks whether the evidence and case history still support a decision. A register records which supported choice the custodian selected for the next desk. Two owners' files can carry equally recent decisions or two decisions can still apply to the same export. A selection requires an explicit predecessor and an independent register pin.

### Start or extend a register

Run `mandatebound operator register-receipt-decision --input selection.json`. Supply the original decision `source`, its complete `record`, and `expectedDecisionDigest` from the external record. At initialization set `register`, `expectedRegisterHead`, and `supersedes` to JSON `null`. To replace the selected decision, supply the saved register, its independently retained head, and the exact digest of the decision being replaced. Save the new `result` and record its `head` separately.

For example, the following assembles a replacement request. The two decision digests identify different v1 records. The custodian supplies all pins from their independent records.

```sh
jq -n --slurpfile s new-source.json --slurpfile d new-decision.json --slurpfile r register.json \
  --arg new "$new_decision_digest" --arg old "$active_decision_digest" --arg head "$selected_register_head" \
  '{source:$s[0], record:$d[0], expectedDecisionDigest:$new, register:$r[0],
    expectedRegisterHead:$head, supersedes:$old}' > selection.json
mandatebound operator register-receipt-decision --input selection.json > selection-response.json
jq '.result' selection-response.json > next-register.json
```

The command reconstructs the new decision from its primary evidence and participant submission. Its source must include every registered case head in its ancestry. Equal decision times are permitted. Earlier timestamps, a stale predecessor, previously selected decision digests and substitutions from another case branch are rejected. A fresh owner decision after a transfer can replace the former owner's choice.

The register follows one participant label and one claimed revision. A v1 custody receipt identifies that revision by its committed head. A lost request can identify it by a proposed head reconstructed at its verified base. This permits a later receipt for the exact action to replace the attempted-action evidence. A missing receipt with no reconstructable request has no stable revision identity. Continue investigating it before choosing succession. Each register accepts up to 128 entries. Retain selected decision records, original evidence, register versions and their external pins. The register contains IDs, digests, timestamps and outcomes. Reasons and raw evidence remain with the original decision materials.

### Check the choice at the receiving desk

Run `mandatebound operator review-registered-decision --input desk-review.json`. Use the same `original`, `current`, `record` and `expectedDecisionDigest` fields as `review-receipt-decision`, plus the selected `register` and its independently obtained `expectedRegisterHead`.

| Selection | Receiving-desk action |
| --- | --- |
| `active` | Use the decision only if `canUse` is true. An intervening transfer, refresh, reopening, or other continuity change can invalidate even the registered choice. An active investigation still requires follow-up. |
| `superseded` | Keep the decision as history. `supersededBy` names its immediate successor and `activeDecisionDigest` names the selected tip. Obtain that decision and its original source for review. |
| `unregistered` | The presented choice does not appear in this register. Obtain the selected decision or seek a new explicit adoption. |

The CLI returns 0 only when the presented record is active, the current export covers the complete register, and the standalone decision review permits carry-forward. Other valid reports return 5. A mismatched external pin or invalid input produces an error. Existing standalone review remains available for historical evidence checks.

Separate copies can acquire competing successors. The custodian must choose a copy and send its head through an independent channel. A hash validates the chosen history against that pin. It cannot discover withheld copies, authenticate an operator or establish a globally latest revision. These read-only CLI transformations create no remote custody or settlement action.

### Choose between sibling register copies

Two desks can register different successors from the same predecessor. Obtain each original register and its head through independent custody records. Compare both copies before deciding which history the receiving desk should follow.

```sh
jq -n --slurpfile a desk-a-register.json --slurpfile b desk-b-register.json \
  --arg ah "$desk_a_pin" --arg bh "$desk_b_pin" \
  '{copies:[{register:$a[0],expectedRegisterHead:$ah},{register:$b[0],expectedRegisterHead:$bh}]}' > copies.json
mandatebound operator compare-register-copies --input copies.json
```

The report replays both registers, identifies their last shared prefix head and lists the decision digests exclusive to each copy in adoption order. Copy summaries are ordered by head for stable output. The five relations are `identical`, `extension` (one copy ends at the shared prefix), `siblings` (both added entries after it), `separate-roots` (same subject, different first adoption), and `different-subject`. Each structurally valid comparison returns 0. Separate roots require evidence of an earlier shared adoption before this sibling workflow can proceed.

For siblings, the open case owner explicitly selects either head and records a reason. The shorter or older history is eligible. The declared choice time must be at or after the latest case event and both presented decisions. These times are operator statements. If a desk disputes a date, resolve that discrepancy before recording a choice. Register comparison establishes the contents and relationship of the two pinned copies. Selection additionally reconstructs the chosen tip decision from its original evidence, checks its continuing applicability and checks every register entry’s case revision against the confirmed journal. The opposing tip’s underlying evidence and outcome remain the responsibility of the presenting desk.

Use a `desk-review.json` containing the original source, current source, selected decision record and its independent digest, as in the previous section. Set the parameters below to the selected register head, the current owner label, the declared UTC choice time and the owner's reason.

```sh
jq -s --arg head "$selected_register_head" --arg actor "$owner" \
  --arg at "$choice_time" --arg reason "$choice_reason" \
  '.[0] + (.[1] | {original,current,record,expectedDecisionDigest}) +
   {choice:{selectedHead:$head,actor:$actor,at:$at,reason:$reason}}' copies.json desk-review.json > choice-input.json
mandatebound operator choose-register-copy --input choice-input.json > choice-response.json
jq '.result' choice-response.json > choice.json
```

Preserve both registers, their external pins, the selected record, its external digest, the original and current source packets, and the choice receipt. Send the choice digest through an independent channel. At the receiving desk, confirm those pins and assemble the same inputs with the retained choice and its independently supplied digest.

```sh
jq --slurpfile receipt choice.json --arg pin "$independent_choice_digest" \
  'del(.choice) + {choiceRecord:$receipt[0],expectedChoiceDigest:$pin}' choice-input.json > verify-choice.json
mandatebound operator verify-register-choice --input verify-choice.json > verified-choice.json &&
  jq '.result.selectedRegister' verified-choice.json > restored-register.json
```

Verification recreates the choice for those two exact histories and the frozen case head. It returns the unchanged selected v1 register on success. A mismatched pin, inapplicable decision, changed snapshot or substituted opposing copy fails verification. Use `review-registered-decision` for the selected decision’s own scope. To decide whether the later desk can rely on the branch choice itself, use the handoff review below. Keep the opposing register for audit. The choice records a local decision between the two supplied histories. Additional copies may exist. The owner label carries no identity authentication, and a choice establishes neither source truth nor legal effect.

### Review a choice at the current desk

A decision can predate the owner's selection between two registers. Suppose both desks have the journal on which the decision was made. One desk appends a dispute and the owner chooses a register at that revision. The other desk appends a different dispute from their common starting point. The original decision can still apply on both branches. Reliance on the owner's later choice requires the receiving desk's case to contain the exact revision where the owner made it.

Retain the complete `verify-register-choice` input as `verify-choice.json`. At the receiving desk obtain the register currently presented for use, its independently recorded head, and a fresh disposition source with the case export, its independent head, the matching evidence invocation and the participant submission. Preserve the frozen packet's two original sources as supplied.

```sh
jq -n --slurpfile handoff verify-choice.json --slurpfile register desk-register.json \
  --slurpfile latest desk-source.json --arg pin "$desk_register_pin" \
  '{handoff:$handoff[0],presented:{register:$register[0],expectedRegisterHead:$pin},latest:$latest[0]}' > desk-handoff.json
mandatebound operator review-choice-handoff --input desk-handoff.json
```

The report names the frozen choice, both presented heads and the digest of the decision at the receiving desk's register tip. Read the three checks together.

| Check | What to inspect |
| --- | --- |
| `caseHistory` | `same` and `descendant` include the revision where the choice was made. `older`, `divergent` and `different-intake` require establishing the correct choice ancestry. The common head and event count locate the last shared revision. |
| `registerRelation` | `selected` identifies the exact chosen history. `selected-advanced` and `opposing-advanced` identify extensions of the respective copies. `opposing` identifies the exact opposing copy. `older` identifies a strict prefix of either known copy. `other` includes a different history that happens to end in the same decision. Inspect the new tip or recover the chosen register before relying on the selection. `presentedRevisionsInCase` reports whether the desk's journal covers each revision cited in the presented register. |
| `decisionReview` | The chosen decision is reviewed against the current case using its frozen selected register. A transfer away and back, evidence change and restoration, closure or reopening can require reassessment. The current case owner and phase appear separately. |

The CLI returns 0 with `canRely: true` when all three checks permit reliance. A valid `investigate` choice still has `ownerFollowUpRequired: true`. A completed review that withholds reliance returns 5 and lists the required actions. Malformed evidence or incorrect pins produce an error envelope. The command reads local inputs and returns a report. Keep the existing v1 journals, choices, registers and external pins.

The result applies to the supplied case and register. It establishes no global register order, operator identity, real-world chronology, legal effect or authority to close the case.
