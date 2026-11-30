import assert from "node:assert/strict";
import test from "node:test";
import { createCrossCaseDossier, createMandateBoundCasePack, sealProtocolEvidenceEnvelope } from "../dist/index.js";
import { operatorFixture } from "./fixtures/operator-fixture.mjs";

const { pack, anchors } = operatorFixture();
const named = (id, a=anchors, p=pack) => ({id,casePack:p,anchors:a});
test("dossiers preserve aliases, group declared content, distinguish context and never include bytes", () => {
  const a = named("a"), b=named("b");
  const result=createCrossCaseDossier([b,a]);
  assert.equal(result.valid,true); assert.equal(result.needsReview,false);
  assert.deepEqual(result.identicalPacks[0].caseIds,["a","b"]); assert.equal(result.sharedDeclaredContent.length,2);
  assert.equal(result.anchorCohorts.length,1); assert.equal(result.legalEffect,"not-determined");
  assert.deepEqual(result,createCrossCaseDossier([a,b])); assert.match(result.dossierDigest,/^sha256:/);
  assert.equal(createCrossCaseDossier([a,named("b",{...anchors,asOf:"2026-07-24T00:00:00.000Z"})]).anchorCohorts.length,2);
  const serialized=JSON.stringify(result);
  assert.ok(!serialized.includes('"bytes"') && !serialized.includes("bytesBase64"));
});
test("missing, mismatched, extra, and uninspectable cases remain distinct", () => {
  const result = createCrossCaseDossier([named("missing",{...anchors,rawEvidence:[]}),
    named("mismatch",{...anchors,rawEvidence:[{referenceId:"raw.alpha",bytes:new Uint8Array([0])},anchors.rawEvidence[1],
      {referenceId:"raw.extra",bytes:new Uint8Array([1])}]}), named("invalid",anchors,null)]);
  assert.equal(result.missing.length,2); assert.equal(result.mismatched.length,1);
  assert.ok(result.extra.some(row => row.caseId === "mismatch" && row.referenceId === "raw.extra"));
  assert.deepEqual(result.inventoryUnavailable,["invalid"]); assert.ok(result.invalidCases.includes("invalid"));
  assert.ok(result.needsReview); assert.ok(!result.valid);
});
test("different sealed snapshots under one label are not automatically ordered or selected", () => {
  const revised = createMandateBoundCasePack({ ...pack, createdAt:"2026-07-22T23:59:59.000Z" });
  const r=createCrossCaseDossier([named("old"),named("new",anchors,revised)]);
  assert.equal(r.divergentPacks.length,1); assert.equal(r.identicalPacks.length,0); assert.ok(r.needsReview);
});
test("one reference label with different declared digests in different cases is flagged", () => {
  const [alpha,beta] = pack.protocolEvidence;
  const revised = createMandateBoundCasePack({...pack, casePackId:"casepack.other", protocolEvidence:[
    sealProtocolEvidenceEnvelope({...beta,rawEvidence:{...beta.rawEvidence,reference:{...beta.rawEvidence.reference,
      referenceId:alpha.rawEvidence.reference.referenceId}}})]});
  const result=createCrossCaseDossier([named("old"), named("new",anchors,revised)]);
  assert.equal(result.referenceCollisions[0].referenceId,"raw.alpha");
  assert.equal(result.referenceCollisions[0].occurrences.length,2);
});
