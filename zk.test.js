import test from 'node:test'; import assert from 'node:assert/strict';
import { world, seal } from './helpers.js';
import { TX } from '../src/ledger.js';
import { issueCredential, presentAtLeast, verifyPresentation } from '../src/credentials.js';
import { proveAtLeast, verifyAtLeast, proofSizeBytes } from '../src/zk.js';
import { commit, randomScalar, toHex, fromHex } from '../src/pedersen.js';
import { canonical } from '../src/crypto.js';

const W = world();
const chain = W.mkChain();
const app = W.alice.signTx(TX.DEGREE_APPLICATION, { appId: 'a1', program: 'BSCS', dept: 'deptA' });
seal([chain], W, [app]);
const iss = issueCredential({ issuer: W.facA, holder: W.alice, appId: 'a1', attrs: { program: 'BSCS' }, score: 82, storageCluster: W.storage });
seal([chain], W, [iss.tx]);
const trust = { validatorKeys: Object.fromEntries(W.V.map((v) => [v.id, v.publicKey])), issuerKeys: { [W.facA.id]: W.facA.publicKey } };
const evidence = () => chain.credentialEvidence(iss.credId);

test('completeness: honest holder convinces the verifier (steps 7-12 of Figure 3)', () => {
  const pres = presentAtLeast({ holder: W.alice, credId: iss.credId, score: 82, rho: iss.secrets.rho, threshold: 60, nonce: 'n1', nBits: 7 });
  const r = verifyPresentation({ presentation: pres, evidence: evidence(), nonce: 'n1', threshold: 60, trust });
  assert.deepEqual(r, { ok: true });
});

test('soundness: a holder cannot prove a false predicate (score 82 < 90)', () => {
  assert.throws(() => presentAtLeast({ holder: W.alice, credId: iss.credId, score: 82, rho: iss.secrets.rho, threshold: 90, nonce: 'n2', nBits: 7 }));
});

test('soundness: lying about the committed value (claim 95 for a commitment to 82) fails verification', () => {
  const pres = presentAtLeast({ holder: W.alice, credId: iss.credId, score: 95, rho: iss.secrets.rho, threshold: 90, nonce: 'n3', nBits: 7 });
  assert.equal(verifyPresentation({ presentation: pres, evidence: evidence(), nonce: 'n3', threshold: 90, trust }).ok, false);
});

test('proof is bound to nonce/predicate: replay with another nonce or lower threshold fails', () => {
  const pres = presentAtLeast({ holder: W.alice, credId: iss.credId, score: 82, rho: iss.secrets.rho, threshold: 60, nonce: 'n4', nBits: 7 });
  assert.equal(verifyPresentation({ presentation: pres, evidence: evidence(), nonce: 'n5', threshold: 60, trust }).ok, false);
  assert.equal(verifyPresentation({ presentation: pres, evidence: evidence(), nonce: 'n4', threshold: 50, trust }).ok, false);
});

test('A6 holder binding: another student cannot present Alice\'s credential', () => {
  const pres = presentAtLeast({ holder: W.bob, credId: iss.credId, score: 82, rho: iss.secrets.rho, threshold: 60, nonce: 'n6', nBits: 7 });
  const r = verifyPresentation({ presentation: pres, evidence: evidence(), nonce: 'n6', threshold: 60, trust });
  assert.equal(r.ok, false);
});

test('tampering with the proof or the evidence is detected', () => {
  const pres = presentAtLeast({ holder: W.alice, credId: iss.credId, score: 82, rho: iss.secrets.rho, threshold: 60, nonce: 'n7', nBits: 7 });
  const bad = structuredClone(pres); bad.proof.bitProofs[0].s0 = bad.proof.bitProofs[1].s0;
  assert.equal(verifyPresentation({ presentation: bad, evidence: evidence(), nonce: 'n7', threshold: 60, trust }).ok, false);
  const ev = evidence(); ev.record = { ...ev.record, cid: '0'.repeat(64) };
  assert.equal(verifyPresentation({ presentation: pres, evidence: ev, nonce: 'n7', threshold: 60, trust }).ok, false);
});

test('zero-knowledge (structural): proofs for different hidden scores have identical shape and the score never appears', () => {
  const mk = (m) => { const r = randomScalar(); const C = commit(BigInt(m), r); return { C, pr: proveAtLeast({ m, r, t: 50, nBits: 7, bind: 'b' }) }; };
  const a = mk(55), b = mk(98);
  assert.ok(verifyAtLeast({ C: a.C, proof: a.pr, bind: 'b' }) && verifyAtLeast({ C: b.C, proof: b.pr, bind: 'b' }));
  assert.equal(Object.keys(a.pr).join(), Object.keys(b.pr).join());
  assert.ok(Math.abs(proofSizeBytes(a.pr) - proofSizeBytes(b.pr)) < 64);
  assert.ok(!canonical(a.pr).includes('"m"') && !('score' in a.pr));
});
