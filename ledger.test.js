import test from 'node:test'; import assert from 'node:assert/strict';
import { world, seal } from './helpers.js';
import { TX } from '../src/ledger.js';
import { issueCredential } from '../src/credentials.js';
import { merkleRoot } from '../src/merkle.js';
import { sign, canonical } from '../src/crypto.js';

const W = world();
const apply = (alice = W.alice) => alice.signTx(TX.DEGREE_APPLICATION, { appId: 'app-' + Math.random(), program: 'BSCS', dept: 'deptA' });

test('happy path: application -> issuance -> credential anchored under a Merkle root', () => {
  const chain = W.mkChain(); const a = apply();
  assert.ok(seal([chain], W, [a]).res[0].ok);
  const { tx } = issueCredential({ issuer: W.facA, holder: W.alice, appId: a.payload.appId, attrs: { program: 'BSCS' }, score: 82, storageCluster: W.storage });
  const { block, res } = seal([chain], W, [tx]);
  assert.ok(res[0].ok, res[0].reason);
  assert.equal(chain.state.applications[a.payload.appId].status, 'issued');
  assert.equal(block.header.credRoot, merkleRoot(chain.state.credLeaves));
  assert.equal(Object.keys(chain.state.credentials).length, 1);
});

test('RoleOK: a student cannot issue; a faculty member of another department cannot issue', () => {
  const chain = W.mkChain(); const a = apply(); seal([chain], W, [a]);
  const mk = (issuer) => issueCredential({ issuer, holder: W.alice, appId: a.payload.appId, attrs: {}, score: 70, storageCluster: W.storage }).tx;
  const forged = W.alice.signTx(TX.ISSUE_DOC, mk(W.facA).payload);
  const wrongDept = mk(W.facB);
  const { block } = seal([chain], W, [forged, wrongDept]);
  assert.equal(block.txs.length, 0, 'invalid transactions must be excluded by honest proposers');
  // and a Byzantine proposer that includes them is rejected by every honest validator
  const bad = chain.buildBlock({ proposerId: 'nodeB', privateKey: W.V[1].validatorSigningKey, txs: [], ts: Date.now() });
  bad.txs = [forged]; // tamper after signing
  assert.equal(chain.addBlock(bad).ok, false);
});

test('SigOK: tampered payload invalidates the transaction (Prop. 2)', () => {
  const chain = W.mkChain(); const a = apply();
  const tampered = structuredClone(a); tampered.payload.program = 'MBBS';
  assert.equal(seal([chain], W, [tampered]).block.txs.length, 0);
});

test('Fresh: replays and stale timestamps are rejected', () => {
  const chain = W.mkChain(); const a = apply(); seal([chain], W, [a]);
  assert.equal(seal([chain], W, [a]).block.txs.length, 0, 'replay');
  const stale = W.alice.signTx(TX.DEGREE_APPLICATION, { appId: 'old', program: 'X', dept: 'deptA' }, Date.now() - 3_600_000);
  assert.equal(seal([chain], W, [stale]).block.txs.length, 0, 'stale');
});

test('Prop. 1: modifying any accepted transaction/header breaks the chain (tamper evidence)', () => {
  const chain = W.mkChain(); const a = apply(); const { block } = seal([chain], W, [a]);
  const evil = structuredClone(block); evil.txs[0].payload.program = 'EVIL';
  assert.equal(W.mkChain().addBlock(evil).ok, false);
  const evil2 = structuredClone(block); evil2.header.ts += 1;
  assert.equal(W.mkChain().addBlock(evil2).ok, false);
});

test('audit regression: the legacy "emergency_mining_signature" backdoor does not exist', () => {
  const chain = W.mkChain();
  const b = chain.buildBlock({ proposerId: 'nodeB', privateKey: W.V[1].validatorSigningKey, txs: [], ts: Date.now() });
  b.sig = 'emergency_mining_signature'; b.header.merkleRoot = 'emergency_merkle_root';
  const r = chain.addBlock(b); assert.equal(r.ok, false);
});

test('Merkle: duplicating the last leaf creates a root collision WITHOUT a hash collision; promote mode does not', () => {
  const leaves = ['a', 'b', 'c'].map((x) => x.padEnd(64, '0'));
  assert.equal(merkleRoot(leaves, 'duplicate'), merkleRoot([...leaves, leaves[2]], 'duplicate'));
  assert.notEqual(merkleRoot(leaves, 'promote'), merkleRoot([...leaves, leaves[2]], 'promote'));
});

test('duplicate transaction ids inside a block are rejected', () => {
  const chain = W.mkChain(); const a = apply();
  const b = chain.buildBlock({ proposerId: 'nodeB', privateKey: W.V[1].validatorSigningKey, txs: [a], ts: Date.now() });
  const dup = { ...b, txs: [a, a] };
  assert.equal(chain.addBlock(dup).ok, false);
});
