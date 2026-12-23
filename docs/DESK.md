# Evidence desk

The evidence desk is a browser page over the CasePack verifier. It runs on your computer, sends nothing to another host and stores nothing.

```bash
npx github:EauDoon/mandatebound desk
```

npm 12 and later refuse packages from Git unless you allow them. There, use `npx --allow-git=root github:EauDoon/mandatebound desk`. From a source checkout, run `npm run desk`. Open the address that the command prints, and press Ctrl+C to stop.

## Read a case

The left column holds six synthetic purchases. Each one has a single fault, except the first, which has none.

- **The heading** states the first thing a reviewer has to act on.
- **The timeline** has one row for each record the case requires. The shaded band is the time in which the record had to be captured. The square is when it was captured. A filled square matches its sealed digest, a dashed one is missing or does not count, a split one could not be checked, and a struck one does not match.
- **The selected record** shows the reason, the required window, the sealed digest, the digest of the file you supplied and the file itself.
- **What was checked** lists each assurance area on its own, because one passing area says nothing about another.

## Try to break it

Select a record and press **Change one character**. The page edits its own copy of the file and runs the verifier again. The digest no longer matches and the case fails. **Put it back** restores the original.

Move the **review date** past 22 Aug 2026 on a sample and press **Re-check** to see the agent's authority expire while every record still matches.

## Check your own case

Press **Open a case file**, or drop files on the page. A case file is the same JSON document that `case-report` reads:

```json
{
  "casePack": { "format": "MandateBoundCasePack/v1" },
  "anchors": {
    "asOf": "2026-07-23T00:00:00.000Z",
    "coveragePolicyDigest": "sha256:...",
    "coverageContractDigest": "sha256:...",
    "rawEvidence": [{ "referenceId": "raw.checkout", "bytesBase64": "..." }]
  }
}
```

To see a full one, run `mandatebound sample complete > case.json`. To seal your own, follow the [installed-package guide](ADOPTER_WORKFLOW.md) and the [CasePack profile](V1_1.md). The `anchors` belong to the reviewer. Take the two digests from a source you trust, never from the party that sent the case.

If a record says that its file was not supplied, press **Supply the file** and pick the original. The desk compares its bytes with the sealed digest.

**Save case** downloads the case with your changes. **Download report** gives a self-contained HTML page that prints cleanly and holds no raw evidence.

## What it does not do

The desk reports what the verifier reports. It does not decide who is liable, prove that a source told the truth, or prove that no other record exists. `legalEffect` stays `not-determined` and `globalCompleteness` stays `not-established`.

## Limits and safety

- The page is served only on a loopback address, with the same Host and Origin rules as [`serve`](CLI.md#serve). `serve` itself never exposes the page.
- The page loads no external script, style, font or image, and its content security policy blocks them.
- Text from a case file reaches the page as text and never as markup.
- One case may hold up to 17 MiB of JSON, and one supplied record up to 6 MiB. The timeline draws the first 200 records.
- A batch document holds many cases. List those with `mandatebound operator queue`.
- Case files can hold sensitive records. Read the [privacy model](PRIVACY_MODEL.md) before you share a saved case.

## The hosted copy

[`index.html`](index.html) is the same page with recorded results in place of the local service, so a static host can show it. Rebuild it after a change to `desk/` or to the samples:

```bash
npm run desk:demo
```
