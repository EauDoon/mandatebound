# Evidence operations

These additive SDK and `operator` commands reverify the supplied CasePack with its
caller-owned anchors. They preserve failed assessments, expose metadata only, and
never retrieve evidence, write a store, establish source truth, or decide legal
effect. Native artifact bytes and policy semantics are unchanged from 1.2.0.

## Collection plan

`mandatebound operator collect --input invocation.json` accepts the same exact
`{casePack, anchors}` document as `casepack verify`. The SDK exports
`planCaseCollection`. Protocol, discovery and delegation references are grouped by
reference ID, with every consumer retained. Status is `missing`, `mismatched`,
`conflicting` (incompatible expected hashes or lengths), or `supplied`.
Delegation references do not declare a byte length. No reference locations or raw
bodies are emitted. Matching bytes do not establish their provenance. Resolve
conflicting descriptors before collecting replacements. Exit 0 means the existing
CasePack verifier passed, 3 means it did not; `needsCollection` is a separate
collection-work flag, including ancillary references the verifier does not require.

## Source collection coverage

`operator sources` (`summarizeCaseSources`) uses a case invocation and retains
every source declared by the coverage contract, even when no envelope was supplied.
It separates received envelope count from verifier-eligible count, and lists each
requirement's actual verifier status, matched count and declared minimum. Use this
view to direct collection to the missing source; counts are not completeness scores.

## Capture chronology

`operator timeline` (`createCaseCaptureTimeline`) orders protocol envelopes by
capture instant, then ASCII envelope ID for ties. Each row retains its verifier
eligibility and integrity, and flags a capture after the explicit assessment time.
`afterAssessment` is `boolean | null` in the SDK and JSON: `null` means the supplied
assessment time is unavailable or invalid under the canonical timestamp profile,
including date strings JavaScript can parse but the verifier rejects. It never
means the capture was on time. The view retains verifier code/path findings and
the CLI still exits 3 for invalid verification; diagnostic bodies remain omitted.
Nonstring SDK assessment inputs are treated as unavailable without date coercion:
`assessedAt` is `null`, timing is unavailable, and invalid-anchor findings remain.
The supplied input is not mutated. The CLI rejects nonstring assessment inputs
before evaluation with `ALB_CLI_INPUT` and exit 3.
Use it to investigate timing gaps without exposing payloads. Capture times are
source assertions, not proof of actual event order, causation, or settlement.

Each event includes its declared `mediaType`. A `null` `coverageFilter` means
no requirement names that source and event class together. Otherwise the filter
identifies the `requirementId`, checks `mediaTypeAccepted` independently, and
reports `timing` as `before_window`, `within_window`, or `after_window`.
`outsideByMilliseconds` measures the distance to the nearest permitted instant,
zero anywhere inside the inclusive window. For example, a capture at midnight
can coincide with assessment and still be one millisecond past the previous
day's window. Matching both filters alone does not establish eligibility.

## Mapping lineage

`operator lineage` (`traceCaseMappings`) connects each protocol envelope's mapping
trace to its named native bundle paths, comparing expected and manifest digests.
It includes the mapper version and policy digest for reproducible investigation,
and lists native entries with no mapping reference. Unreferenced entries are not
automatically defects. Matching links do not prove the mapper's interpretation is
correct; eligibility remains the verifier's result. Artifact bodies are omitted.

## Checkpoint review

`operator checkpoints` (`inspectCaseCheckpoints`) lists checkpoint sequence bounds,
declared gaps, predecessor digests, proof counts and the envelopes that reference
each checkpoint. References to an absent checkpoint remain visible separately.
This helps reviewers find a broken capture chain without printing proofs or raw
evidence. A listed reference or nonzero proof count is not an inclusion-verification
result. Even authenticated bounded inclusion cannot establish global completeness.

## Validity windows

`operator windows` (`inspectCaseValidityWindows`) shows coverage, delegation,
external discovery and checkpoint-key windows, sorted by expiry. It compares each
window to the caller's explicit `asOf`, never the machine clock. Starts are inclusive,
ends exclusive. States are `not_yet_valid`, `within_window`, `expired`, or `unknown`
for an unusable assessment instant. As with the timeline, parseable noncanonical
dates remain unknown; `remainingSeconds` is `null`, and verifier code/path findings
are retained. Remaining seconds are whole seconds rounded down, so a window in
its final second reports `0` while still `within_window`, and are clamped to zero
after expiry. Window membership grants no authority and does not validate a key or proof.

## Reused content

`operator reuse` (`findCaseContentReuse`) groups protocol envelopes that declare the
same raw-evidence digest under distinct references. It retains each expected size,
source, reference, and supplied-byte match result. Use this to recognize duplicated
material during review. Shared hashes do not establish independent corroboration,
fraud, or truth; missing bytes remain missing and no evidence is deduplicated away.

## Cross-case collection bottlenecks

`operator bottlenecks` (`findBatchCollectionBottlenecks`) accepts `{cases}` with
1 to 100 unique named `{id, casePack, anchors}` entries, like `operator batch`.
It groups unmet requirements by source ID and event class, retaining each case,
requirement status, count and coverage-contract digest. Every case remains listed;
structurally rejected packs also appear under `unassessableCaseIds`. Source names
are caller-scoped labels, not authenticated cross-case identities. Grouping work
does not combine policies or establish evidence completeness.

Each JSON group includes `commonCapture`. Its `window` spans the latest
start through the earliest end, including both endpoints. A single instant
can qualify. A null window means there is no shared time. `mediaTypes`
lists formats accepted by every requirement. If either constraint has
no overlap, `requiresSeparateSearches` is true. Otherwise the common
filters can narrow a search. Check every case separately for identity,
counts and the remaining criteria. Matching filters alone cannot show
that one record satisfies several cases.

If separate searches are needed, `largestSharedSearch` identifies the
largest subset of at least two cases sharing a capture window and one
accepted media type. Its `caseIds` can use those filters together. Review
`remainingCaseIds` separately. For equal counts, the earliest shared
start wins, then the first media type in lexical order. A null result
means either the whole group already shares filters or no pair does.
Use `searchPlan` to work through the whole group. Each entry lists case
IDs, their shared inclusive window and all formats they have in common.
The plan starts with the largest compatible group and repeats on the
remaining cases. When no pair can share a search, each remaining case
gets its own entry. A group that already shares filters needs one entry.

When all cases accept at least one common format, `minimumSearchPlan`
gives a second option with the fewest searches. Start with the earliest
window end and collect every case covering that instant. Repeat for the
remaining cases. Windows include both endpoints. With windows 09 to 10,
10 to 11 twice, 11 to 12 twice and 12 to 13, searches at 10 and 12 cover
all six. Starting with the largest group at 11 takes three searches.
Without a common format this option is null. Use `searchPlan` instead.

For example, two cases overlap only at 11:00 and another pair overlap
between 14:00 and 15:00. A fifth case accepts only CSV while the other
four require plain text. The plan gives the reviewer three searches and
lists each case once within this source and event class. This greedy
grouping need not minimize the total number of searches. It leaves each
case assessment and the case-level CSV worksheet unchanged.

Use `mandatebound operator bottlenecks --input queue.json --format csv` for
a collection worksheet. Each unmet requirement retains its own capture
window and accepted media types, even when two cases name the same source.
The media types cell contains a JSON array. Keep the case and contract
digests with each row. These windows describe the original evidence, not
a deadline for a reviewer.

Cases without requirement rows still appear. `unassessable` means the pack
could not be assessed. `no_unmet_requirement_reported` can still accompany
a failed verification. Check the verification column separately. The CLI
returns 3 for an invalid batch assessment even when it prints a worksheet.
The export contains case metadata and no evidence bodies.

## Recurring verifier findings

`operator findings` (`summarizeBatchFindings`) accepts the same named batch and
groups verifier code/path identities, preserving per-case occurrence counts. Groups
sort by affected-case count, then occurrences, then identity. Cases with no findings
remain listed. No diagnostic message or evidence body is copied into this view.
Frequency is a review aid, not severity, proof of a shared cause, or case closure.

## Comparing anchor context

`operator anchor-diff` reports `beforeValid` and `afterValid` for the two
assessments. If the supplied anchors match but a case pack is missing,
`changed` is still false. Check the two validity flags to see which input
needs attention. Two valid assessments can refer to different cases, so
also check `sameCase`.

## Batch revision review

`operator batch-diff` (`compareCaseBatches(before, after)`) accepts exact
`{before, after}` arrays of named cases, each containing 1 to 100 unique IDs. It
matches caller IDs, retains added and removed cases, and runs the existing aggregate
assurance and anchor-context comparisons on retained cases. A removed case requires
review, never silently counts as resolved. Anchor drift includes assessment time,
coverage pins, external-trust pin and supplied raw-evidence hashes. IDs are labels,
not proof of identity.

Check `hasCoverageRegression` when two versions both have missing evidence.
For example, a newer version can supply execution evidence while dropping
the previously satisfied authorization requirement. The aggregate status
can stay unchanged. Each comparable row lists `coverageChanges` with the
previous and current status and matched counts, as in `coverage-diff`.
A regression identifies a previously satisfied requirement that lost that
status. An empty list means no change. A null list means the case was added,
removed or unavailable for comparison.

Check `hasEnvelopeRegression` separately when the same number of envelopes
still meets each requirement. A different eligible envelope can replace an
earlier one. Each comparable row lists `envelopeChanges` by ID, including
additions and losses, using the same criteria as `envelope-diff`. A lost
eligible envelope or lost satisfied integrity raises this flag even if a
replacement preserves coverage. A reorder alone produces an empty list.
Added, removed and noncomparable cases have a null list. This diagnostic
leaves `needsReview`, aggregate regression and exit codes unchanged.

Each comparable retained case also includes `findingChanges`, the same
code, path and before and after counts as `finding-diff`. An empty list
means the counts match. A null value means no comparison was possible.
Disappearance alone cannot establish resolution. Exit codes are unchanged.

The coverage flag counts only observed losses in comparable pairs.
It is independent of the existing aggregate `hasRegression` flag and exit
codes. Check validity and comparability before interpreting it. Use
`envelope-diff` and `finding-diff` for further detail.

If the CLI cannot read a named case or its anchors, the input error points
to the original array and zero-based index. For example, `after[1]` means
the second entry in `after` before sorting. Single-batch commands use
`cases[1]` for the same position. A repeated ID identifies both entries in that
array. For example, `after[2]: duplicate id first used at after[0].`
points to the third and first entries. Reusing an ID across `before`
and `after` is how the comparison matches cases.

A case ID must start with an ASCII letter or digit. The remaining
characters can also include periods, underscores, colons and hyphens.
The limit is 128 characters in total. The CLI identifies the row of
an invalid ID without printing its value.

A retained label can refer to two different underlying cases. When
`comparable` is false, read `assessment.reason` for that row. It identifies
a missing case identifier on either side, differing case identifiers, or
differences in the coverage policy or contract digests. The same reasons
appear in `operator compare`. When a pair cannot be compared,
`coverage-diff`, `envelope-diff` and `finding-diff` include a top-level
`reason` in their result. A comparable pair omits this field in these
three detail reports. The text is for operators. Use the
`comparable` flag for automation.

An added case includes its `after` snapshot and a removed case its `before`
snapshot. Each `snapshot` gives the assessment time (`assessedAt`) and the
`casePackDigest`, which is null if the pack could not be inspected. The
`assessment` comparison stays null for these rows. Retained rows continue
to report both versions under `assessment.before` and `assessment.after`.

Exit 0 means the current batch is valid, all retained cases are comparable, and no
regression or context drift was detected. Exit 3 means invalid or incomparable input;
exit 5 flags removals, aggregate regressions or context drift (including invalid
current cases when a comparable regression was identified). Additions are retained
without being labeled regressions. No command mutates either input or persisted state.

## Plan collection work across cases

Run `mandatebound operator dossier --input cases.json --collection` for one
worksheet entry per expected digest and byte length needing attention.
For each entry, `missing` and `mismatched` identify the affected case,
envelope and reference. The `matching` list names supplied matches for
manual review. No bytes are transferred. A match does not establish origin,
permission to share or case validity. The optional worksheet is outside
the original dossier digest. Keep the original input to regenerate it.

Run `mandatebound operator bottlenecks --input cases.json --max-searches 1`
to plan the first search. The JSON report uses each group's minimum plan
when available and its ordinary search plan otherwise. It selects larger
groups of listed requirements first, breaking ties in report order.
`allListedRequirementsPlanned` identifies cases whose entire listed workload
is in the selection. A case with nothing listed is omitted. Review
`unassessableCaseIds` separately. A zero limit keeps all searches pending.
The limit counts searches, not individual records or completed cases.
No retrieval runs and the original exit status remains in force.

## Allocate review work and inspect changes

Use `operator queue --input batch.json --task-budget 5` for a JSON
`taskBudget` alongside the full queue. Count one task per assurance action
and outstanding requirement. A case needing review without listed tasks
uses one slot for assessment. Ready cases cost nothing. The plan takes
whole cases in queue order and stops at the first case that cannot fit.
Read `deferred` and `additionalTasksForNext` to size the next review.
A budget of zero defers every case needing work. The plan changes neither
verification results nor exit codes. It does not estimate time.

Use `--round-budgets 5,4,8` to plan three rounds with different task
limits. Each round starts with the first waiting review. If it cannot
fit, the round stops. Spare slots expire. The JSON `roundPlan` lists each
round's selected cases, planned tasks, remaining slots and the final
deferred cases.

Use `--finish-in 3` to ask which uniform task limit will cover the queue in
three rounds. The result adds `minimumTasksPerRound`. For cases costing
4, 4, 2, 3 and 2 tasks in that order, five slots per round leave one case
waiting. Six fit the queue in groups of 4, 6 and 5 tasks.

Choose one planning option per command and use JSON. Both round options
accept 1 to 100 rounds. Budgets are comma-separated nonnegative integers.
No plan marks work complete or changes the queue's exit status.

For each comparable retained case, `operator batch-diff` lists
`rawEvidenceChanges` by reference ID. An addition has no earlier metadata,
a removal has no later metadata and a replacement shows both digests and
byte counts. An empty list indicates unchanged supplied bodies. A null
value indicates that the case lacks a comparable pair. This comparison
does not establish the truth or completeness of any submission.
