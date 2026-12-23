# Interoperability

## Native profile

The v1 core uses JSON Schema 2020-12, strict UTC timestamps, integer minor-unit amounts, [RFC 8785 JSON Canonicalization Scheme](https://www.rfc-editor.org/rfc/rfc8785), SHA-256, and Ed25519.

The native proof profile is intentionally local and domain-separated. A future adapter may project suitable assertions into [W3C Verifiable Credentials Data Model 2.0](https://www.w3.org/TR/vc-data-model-2.0/) and [Data Integrity 1.0](https://www.w3.org/TR/vc-data-integrity/). Such an export would authenticate an assertion, not prove its truth or legal effect.

## UCP

MandateBound v1.1 implements one bounded import target: the [UCP 2026-04-08](https://ucp.dev/2026-04-08/specification/overview/) REST profile with the AP2 Mandates Extension. The adapter pins profile bytes and their caller-owned digest, accepts only the REST shopping service and exact capability version, and preserves request bytes needed for later verification.

The adapter also pins [UCP 2026-08-25](https://github.com/Universal-Commerce-Protocol/ucp/releases/tag/v2026-08-25). That release renamed the AP2 extension from `dev.ucp.shopping.ap2_mandate` to `dev.ucp.common.payment.ap2_mandate`. Merchant authorization and the signed REST components did not change. Name the release you expect:

```js
verifyUcpProfileSnapshot(snapshot, { expectedProfileDigest, asOf, ucpVersion: "2026-08-25" });
verifyUcpRequestEvidence({ ...request, ucpVersion: "2026-08-25" });
```

Without `ucpVersion` the pin stays 2026-04-08. The adapter never chooses a release from the profile bytes, so a profile of one release fails under the pin of the other. The 2026-08-25 release publishes signing keys under `keys` instead of `signing_keys`. The adapter reads neither, because the caller pins each key. Results for AP2 tokens keep the original adapter identifier, since AP2 stays at v0.2.0 in both.

The adapter does not implement UCP over MCP or A2A, operate a checkout service, discover profiles live, or claim general UCP conformance.

## AP2

The [AP2 repository](https://github.com/google-agentic-commerce/AP2) is an upstream mandate source, not the core model. The v1.1 evidence adapter pins [AP2 v0.2.0](https://github.com/google-agentic-commerce/AP2/releases/tag/v0.2.0) and:

- enforce exact versioned `vct` values
- preserve compact JWT, SD-JWT, disclosure, and receipt representations byte for byte where upstream hashes depend on them
- reject unknown constraints
- verify issuer signature, disclosure integrity, key binding, audience, nonce, expiry, and artifact-hash relationships
- keep deterministic validation and trust pins outside agent-generated interpretation

AP2 continues to evolve, so this repository does not silently track its default branch and does not claim general AP2 conformance.

MandateBound v1.2 adds an Evidence Pack and dispute resolver pinned to AP2 v0.2.0 commit [`b4587ac1d055888a73b4b21750973cffba961793`](https://github.com/google-agentic-commerce/AP2/tree/b4587ac1d055888a73b4b21750973cffba961793). It supports direct closed SD-JWT Mandates and AP2 Delegate SD-JWT chains, enforces the required autonomous Checkout and Payment constraints, evaluates the AP2 payment amount-range, allowed-payee, allowed-instrument and allowed-PISP constraints against the closed Payment Mandate, verifies the embedded merchant Checkout JWT, checks open-Checkout and transaction bindings, and verifies Receipt signatures and terminal-Mandate references.

The `pack -> verify -> render` workflow preserves exact artifacts in a sensitive content-addressed Pack, requires an expected Pack digest retained outside that Pack, independently recomputes the evidence, and emits a metadata-only timeline after recomputing verification. Imported revocation snapshots are reported evidence, not authenticated revocation facts. The core has no built-in retrieval or revocation transport; callers may inject authenticated retrieval adapters.

The Receipt reference uses one named SDK-compatible profile, `sha256-terminal-compact-jws`. Alternate AP2 interpretations are not tried opportunistically. The resolver reports evidence integrity under this bounded profile, not a dispute outcome or general AP2 conformance. See [`V1_2.md`](V1_2.md) for the exact contract.

[RFC 9901](https://www.rfc-editor.org/rfc/rfc9901) standardizes base Selective Disclosure for JWTs. Other AP2-adjacent delegation and SD-JWT VC profiles may still be drafts and require separate version pins.

## Verifiable Intent

[Verifiable Intent](https://github.com/agent-intent/verifiable-intent) is a layered SD-JWT format for user and agent purchase intent, maintained by Mastercard. Its v0.1 fields align with AP2 (`checkout_jwt`, `checkout_hash`, `transaction_id`, `payment_amount`), but its credentials, layer bindings and constraint vocabulary are its own, so MandateBound verifies it under a separate profile pinned to commit [`356c29635f1c44df7de02edb58699ca9f29bece6`](https://github.com/agent-intent/verifiable-intent/tree/356c29635f1c44df7de02edb58699ca9f29bece6). The verifier replays one preserved chain against pinned keys, checks signatures over exact segments, and evaluates disclosed constraints without claiming an outcome for those it cannot see. VI does not silently track its default branch either. See [`VERIFIABLE_INTENT.md`](VERIFIABLE_INTENT.md).

## SAFR

The public Singapore framework describes mandate, policy, risk-boundary, validation, and audit checkpoints. It is useful as a conceptual source for runtime evidence, but it is not treated here as a published machine protocol or certification scheme.

A SAFR-oriented adapter should map checkpoint results into vendor-neutral `RuntimeEvent` artifacts while preserving source-version and source-digest references. This repository does not claim SAFR compliance, regulatory approval, or endorsement. See the official [Singapore Government announcement](https://www.sgpc.gov.sg/detail?HomePage=home&page=%2Fdetail&url=%2Fmedia_releases%2Fmas%2Fpress_release%2FP-20260703-2).

## HTTP evidence

The v1.1 REST evidence adapter verifies [RFC 9421 HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421) and [RFC 9530 Content-Digest](https://www.rfc-editor.org/rfc/rfc9530). It binds method, authority, path, query when present, UCP agent profile, idempotency key for state-changing requests, content type, exact body digest, creation, expiry, and a caller-pinned EC key snapshot.

Transport authentication remains separate from evidence-artifact proofs. A valid HTTP signature does not replace the mandate, receipt, incident, or causation artifact inside the bundle.

## Adapter contract

Every external adapter should return:

- source protocol and exact version
- source schema or profile digest
- preserved source artifact digest
- verification status and stable reason codes
- normalized native artifact
- explicit unsupported constraints

The UCP/AP2 implementation returns these fields through typed verification reports and stable issue codes. Any future adapter must meet the same contract and fail closed when a source feature cannot be represented without loss.
