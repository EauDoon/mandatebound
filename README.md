<p align="center"><img src=".github/assets/banner.svg" alt="MandateBound. A TypeScript reference toolkit for preserving and verifying signed UCP/AP2 transaction evidence, making evidence gaps explicit, and replaying a bounded policy offline. Every policy result keeps legalEffect not-determined. Shown as a chain of sealed evidence blocks with one amber wireframe gap, crossed by a recording pulse and then by an identical green replay." width="100%"></p>

# MandateBound: Agentic Commerce Evidence Readiness

[![build](https://img.shields.io/github/actions/workflow/status/EauDoon/mandatebound/ci.yml?branch=main)](https://github.com/EauDoon/mandatebound/actions)
[![license](https://img.shields.io/github/license/EauDoon/mandatebound)](https://github.com/EauDoon/mandatebound/blob/main/LICENSE)
[![last commit](https://img.shields.io/github/last-commit/EauDoon/mandatebound)](https://github.com/EauDoon/mandatebound)

A TypeScript toolkit for reviewing disputed agent purchases offline. Given a signed evidence bundle, it checks what was recorded, identifies missing or invalid evidence and replays a stated policy. The outcome is **not a ruling on liability**: every result keeps `legalEffect: "not-determined"`.

## Quick start

Requires **Node.js 22.12 or newer**. To try the synthetic purchase from source:

```bash
git clone https://github.com/EauDoon/mandatebound.git
cd mandatebound
npm ci --ignore-scripts
npm run build
node examples/case-study.mjs
```

The source checkout includes `examples/`; the npm package does not. For an integration, follow the [installed-package guide](docs/ADOPTER_WORKFLOW.md) to import a signed checkout, assess readiness and replay it in a separate offline process.

## What the reviewer sees

The [worked case](docs/CASE_STUDY.md) is a synthetic $25 purchase under a $100 mandate. The evidence covers five signed events and four passing controls, but includes no vendor-causation attestation. Changing the evidence changes the result:

| Evidence | Policy branch | Reason |
| --- | --- | --- |
| Complete | `principal` | Inside the mandate; no vendor causation shown |
| Missing | `unresolved` | Required evidence absent |
| Tampered | `unresolved` | Invalid evidence |

Run `npm run demo` for all synthetic scenarios, or select one after building:

```bash
node dist/cli.js simulate --scenario principal
node dist/cli.js simulate --scenario unresolved
node dist/cli.js simulate --scenario tamper
```

The simulator keeps generated keys in memory. It neither moves funds nor submits disputes.

## How the check works

1. Import the exact supported profile: UCP 2026-04-08 REST with the UCP AP2 Mandates Extension and AP2 v0.2.0.
2. Verify source bytes, signatures and their bindings. A valid upstream artifact can still be ineligible for this case, role, scope or time.
3. Seal a `CasePack` and report which declared requirements were met or missed. Replay with pinned policy, trust, schema and time. There are no live lookups in the evaluator.

Download the [evidence atlas](docs/evidence-atlas.html) using GitHub’s **Download raw file**, then open it locally to trace the evidence and policy decisions. [Architecture](docs/ARCHITECTURE.md) · [Supported interoperability](docs/INTEROPERABILITY.md) · [Trust model](docs/TRUST_MODEL.md).

## Command map

Use `node dist/cli.js` after building, or the installed `mandatebound` binary.

| Area | Commands | Guide |
| --- | --- | --- |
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

The reference server is loopback-only. CasePacks can contain sensitive records; deployments would need separate access controls, retention, redaction and security review. Read the [disclaimer](DISCLAIMER.md), [legal boundary](docs/LEGAL_BOUNDARY.md), [threat model](docs/THREAT_MODEL.md) and [privacy model](docs/PRIVACY_MODEL.md).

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
- [UCP AP2 Mandates Extension](https://ucp.dev/specification/ap2-mandates/)
- [AP2 v0.2.0 release](https://github.com/google-agentic-commerce/AP2/releases/tag/v0.2.0)
- [AP2 v0.2.0 immutable specification commit](https://github.com/google-agentic-commerce/AP2/blob/b4587ac1d055888a73b4b21750973cffba961793/docs/ap2/specification.md)
- [RFC 9421 HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421)
- [RFC 9530 Content-Digest](https://www.rfc-editor.org/rfc/rfc9530)

MandateBound is published by EauDoon under the [Apache License 2.0](LICENSE). It is not affiliated with or endorsed by UCP, AP2, a payment network, regulator, insurer, or model provider.
