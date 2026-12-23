<p align="center"><img src=".github/assets/banner.svg" alt="MandateBound. A TypeScript reference toolkit for preserving and verifying signed UCP/AP2 transaction evidence, making evidence gaps explicit, and replaying a bounded policy offline. Every policy result keeps legalEffect not-determined. Shown as a chain of sealed evidence blocks with one amber wireframe gap, crossed by a recording pulse and then by an identical green replay." width="100%"></p>

# MandateBound: Agentic Commerce Evidence Readiness

[![build](https://img.shields.io/github/actions/workflow/status/EauDoon/mandatebound/ci.yml?branch=main)](https://github.com/EauDoon/mandatebound/actions)
[![license](https://img.shields.io/github/license/EauDoon/mandatebound)](https://github.com/EauDoon/mandatebound/blob/main/LICENSE)
[![last commit](https://img.shields.io/github/last-commit/EauDoon/mandatebound)](https://github.com/EauDoon/mandatebound)

When an AI agent buys something and the purchase is disputed, someone has to show what was recorded. MandateBound seals those records, checks them offline against what was sealed, and names what is missing, late or changed. The outcome is **not a ruling on liability**: every result keeps `legalEffect: "not-determined"`.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/desk-dark.png">
  <img src=".github/assets/desk-light.png" alt="The evidence desk. A disputed purchase shows four records on a timeline. Three match. The checkout does not, and the page shows the two digests and the supplied file." width="100%">
</picture>

## Quick start

Requires **Node.js 22.12 or newer**. Start the evidence desk and open the address it prints:

```bash
npx github:EauDoon/mandatebound desk
```

On npm 12 or newer, use `npx --allow-git=root github:EauDoon/mandatebound desk`.

The desk opens on six synthetic purchases. Select a record, press **Change one character**, and watch the check fail. Then open a case file of your own. It runs on your computer and sends nothing out. [How to read it](docs/DESK.md).

The same check works in a terminal:

```bash
git clone https://github.com/EauDoon/mandatebound.git
cd mandatebound
npm ci --ignore-scripts
npm run build
node dist/cli.js sample altered-checkout > case.json
node dist/cli.js case-report case.json --format text
```

```text
sample.altered-checkout  needs review
Assessed as of 2026-07-23T00:00:00.000Z

Checks
  Records match their digests       conflicting
  Required records present          conflicting
  Source checks recorded as passed  satisfied
  Records usable for this case      missing
  Agent authority current           satisfied
  External trust snapshot           not applicable
  Records are true                  unknown

Required records
  requirement.agent-log  satisfied       1 matched
  requirement.checkout   conflicting     1 matched
  requirement.mandate    satisfied       1 matched
  requirement.receipt    satisfied       1 matched

Findings
  Supplied raw evidence does not match its committed bytes
    MBCP_RAW_DIGEST_MISMATCH at $.protocolEvidence[].rawEvidence
```

To use it from your own code, follow the [installed-package guide](docs/ADOPTER_WORKFLOW.md). It imports a signed checkout, assesses readiness and replays the case in a separate offline process.

## Who it is for

| You are | You get | Start with |
| --- | --- | --- |
| Handling a dispute | Which records are missing, late or changed, and a report to print | [Evidence desk](docs/DESK.md) |
| Building an agent checkout on UCP and AP2 | Offline checks of signed checkouts, mandates and receipts | [Interoperability](docs/INTEROPERABILITY.md) |
| Running a review team | Case queues, custody history and handoffs you can replay | [Operator workflows](docs/OPERATOR_WORKFLOWS.md) |

## How evidence changes the policy result

The [worked case](docs/CASE_STUDY.md) is a synthetic $25 purchase under a $100 mandate. The evidence covers five signed events and four passing controls, but includes no vendor-causation attestation. Changing the evidence changes the result:

| Evidence | Policy branch | Reason |
| --- | --- | --- |
| Complete | `principal` | Inside the mandate; no vendor causation shown |
| Missing | `unresolved` | Required evidence absent |
| Tampered | `unresolved` | Invalid evidence |

Run `node examples/case-study.mjs` for that case, or every synthetic scenario at once:

```bash
node dist/cli.js simulate --format text
```

The simulator keeps generated keys in memory. It neither moves funds nor submits disputes.

## How the check works

1. Import the exact supported profile: UCP 2026-04-08 or 2026-08-25 REST with the UCP AP2 Mandates Extension and AP2 v0.2.0.
2. Verify source bytes, signatures and their bindings. A valid upstream artifact can still be ineligible for this case, role, scope or time.
3. Seal a `CasePack` and report which declared requirements were met or missed. Replay with pinned policy, trust, schema and time. There are no live lookups in the evaluator.

Download the [evidence atlas](docs/evidence-atlas.html) using GitHub’s **Download raw file**, then open it locally to trace the evidence and policy decisions. [Architecture](docs/ARCHITECTURE.md) · [Supported interoperability](docs/INTEROPERABILITY.md) · [Trust model](docs/TRUST_MODEL.md).

## Command map

Use `node dist/cli.js` after building, or the installed `mandatebound` binary.

| Area | Commands | Guide |
| --- | --- | --- |
| Try it | `desk`, `sample` | [`docs/DESK.md`](docs/DESK.md) |
| Native evidence and policy | `verify`, `decide`, `preview`, `explain`, `appeal`, `replay`, `simulate` | [`docs/PROTOCOL.md`](docs/PROTOCOL.md) |
| Local review | `operator triage`, `operator checklist`, `operator batch`, `operator queue`, `operator compare`, `operator receipt`, `operator audit` | [`docs/OPERATOR_WORKFLOWS.md`](docs/OPERATOR_WORKFLOWS.md) |
| External evidence review | `review` | [`docs/CLI.md`](docs/CLI.md#review) |
| Reference API server | `serve` | [`docs/CLI.md`](docs/CLI.md#serve) |
| Evidence operations | `operator collect`, `operator sources`, `operator timeline`, `operator lineage`, `operator checkpoints`, `operator windows`, `operator reuse`, `operator bottlenecks`, `operator findings`, `operator batch-diff` | [`docs/EVIDENCE_OPERATIONS.md`](docs/EVIDENCE_OPERATIONS.md) |
| CasePack | `casepack build`, `casepack verify`, `casepack unpack`, `casepack diff`, `case-report` | [`docs/V1_1.md`](docs/V1_1.md) |
| Policy tools | `policy validate`, `policy test`, `policy diff` | [`BRIEF.md`](BRIEF.md) |
| AP2 dispute evidence | `ap2-dispute resolve`, `ap2-dispute pack`, `ap2-dispute verify`, `ap2-dispute render`, `ap2-dispute batch`, `ap2-dispute reconcile`, `ap2-dispute packet` | [`docs/V1_2.md`](docs/V1_2.md) |
| Verifiable Intent chain evidence | `verifiable-intent verify` | [`docs/VERIFIABLE_INTENT.md`](docs/VERIFIABLE_INTENT.md) |
| Capability statement | `conformance` | [`conformance/v2.2/README.md`](conformance/v2.2/README.md) |
| Help and version | `help`, `version` (also `--help`, `-h`, `--version`) | [`docs/CLI.md`](docs/CLI.md#conformance-help-and-version) |

JSON commands take `--input PATH`, a positional file or stdin. When a case declares caller-owned anchors, verification needs those anchors. For limits, input shapes and exit codes see the [CLI reference](docs/CLI.md).

For cross-case review, `mandatebound operator dossier cases.json` accepts the same `{"cases":[...]}` as `operator batch`, up to 100 cases and 2,048 evidence rows. Exit 3 means invalid evidence; exit 5 means valid input with review flags. Reference IDs and digests can be sensitive.

## Offline decision review

[Open a case and track an independent review](docs/case-governance.md). An operator can [acknowledge changed evidence](docs/case-governance.md#review-and-acknowledge-an-evidence-change-interval), [restore custody history](docs/case-governance.md#back-up-and-restore-local-custody), or [reconcile detached receipts](docs/case-governance.md#reconcile-detached-receipts). When records disagree, [record an owner’s disposition](docs/case-governance.md#record-and-review-an-owner-disposition), [select a successor](docs/case-governance.md#select-a-replacement-receipt-decision), [compare competing registers](docs/case-governance.md#choose-between-sibling-register-copies), and [check the handoff at the receiving desk](docs/case-governance.md#review-a-choice-at-the-current-desk).

## Limits

This is **experimental reference software**, not legal advice, adjudication, insurance, a claims service, certification or a hosted production service. A signature authenticates bytes under configured trust, not real identity, consent or the truth of a claim. Evidence readiness is scoped to declared sources; `globalCompleteness` remains `not-established`. No policy branch establishes causation, damages or settlement.

The desk and the reference server are loopback-only. CasePacks can contain sensitive records; deployments would need separate access controls, retention, redaction and security review. Read the [disclaimer](DISCLAIMER.md), [legal boundary](docs/LEGAL_BOUNDARY.md), [threat model](docs/THREAT_MODEL.md) and [privacy model](docs/PRIVACY_MODEL.md).

## Development and verification

```bash
npm run typecheck
npm test
npm run test:coverage
npm run package:check
npm run verify
npm run conformance
```

Run these from the installed source checkout. `npm run verify` is the release gate; passing synthetic tests does not certify a protocol implementation. [Project summary](SUMMARY.md) · [Product brief](BRIEF.md).

## Upstream references and license

- [UCP 2026-04-08 specification](https://ucp.dev/2026-04-08/specification/overview/)
- [UCP 2026-08-25 release](https://github.com/Universal-Commerce-Protocol/ucp/releases/tag/v2026-08-25)
- [UCP AP2 Mandates Extension](https://ucp.dev/specification/ap2-mandates/)
- [AP2 v0.2.0 release](https://github.com/google-agentic-commerce/AP2/releases/tag/v0.2.0)
- [AP2 v0.2.0 immutable specification commit](https://github.com/google-agentic-commerce/AP2/blob/b4587ac1d055888a73b4b21750973cffba961793/docs/ap2/specification.md)
- [RFC 9421 HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421)
- [RFC 9530 Content-Digest](https://www.rfc-editor.org/rfc/rfc9530)

MandateBound is published by EauDoon under the [Apache License 2.0](LICENSE). It is not affiliated with or endorsed by UCP, AP2, a payment network, regulator, insurer, or model provider.
