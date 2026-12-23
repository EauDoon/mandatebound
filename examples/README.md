# Examples

The tracked repository does not contain static private keys or production evidence.

Run the simulator to generate ephemeral signed evidence in memory:

```bash
npm run demo
```

Available scenarios cover principal, operator, model-vendor, unresolved, expiry, replay, bundle tampering, causal conflict, and appeal history.

The repository ships no saved case file, because sealed samples would need saved
keys. `sample` prints a fresh one for each kind of input:

```bash
npm run build
node dist/cli.js sample altered-checkout | node dist/cli.js case-report --format text
node dist/cli.js sample bundle | node dist/cli.js verify
node dist/cli.js sample evaluation | node dist/cli.js preview
```

`verify` reports bundle integrity only and never evaluates policy. Use it the
same way on a bundle you saved yourself, such as the JSON of the SDK's
`createEvidenceBundle`.

`decide` and `preview` take a complete evaluation case instead: the case
identifier, `asOf`, external pins, the policy, rulebook and trust snapshot, and
the runtime-event, prior-receipt and causation-attestation arrays. They reject
an incomplete case, including a bare bundle, with exit code 3 before evaluating
it or opening a store. `npm run demo` builds and evaluates complete synthetic
cases for every scenario above.

Do not use real credentials, personal data, prompts, or transaction evidence in a public issue or fixture.
