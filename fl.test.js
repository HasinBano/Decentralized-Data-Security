import test from 'node:test'; import assert from 'node:assert/strict';
import { world, seal } from './helpers.js';
import { TX, fedAvg, modelDigest, l2 } from '../src/ledger.js';
import { FlParticipant, makeDataset, rmse, clip } from '../src/fl.js';

const W = world({ params: { flClipNorm: 0.5, flDim: 4 } });
const parts = W.V.map((v, i) => new FlParticipant(v, makeDataset(300, 10 + i, i * 0.02)));
const test_set = makeDataset(1000, 999);

function round(chain, coordinator, model, r, attacks = {}) {
  const updates = parts.map((p) => p.makeUpdate({ round: r, model, B: 0.5, attack: attacks[p.wallet.id] ?? null }));
  const newModel = fedAvg(model, updates);
  return { updates, newModel, tx: coordinator.signTx(TX.FL_UPDATE, { round: r, prevModelDigest: modelDigest(model), updates, newModel }) };
}

test('verified FedAvg converges and every round is committed on-chain with re-executable aggregation', () => {
  const chain = W.mkChain(); let model = chain.state.flModel; const before = rmse(model, test_set);
  for (let r = 1; r <= 12; r++) { const x = round(chain, W.V[0], model, r); const s = seal([chain], W, [x.tx]); assert.equal(s.block.txs.length, 1, `round ${r} rejected`); model = chain.state.flModel; }
  assert.equal(chain.state.flRound, 12);
  assert.ok(rmse(model, test_set) < before * 0.5, `rmse ${before} -> ${rmse(model, test_set)}`);
});

test('poisoning: an unclipped (scaled x1000) update is rejected by validators', () => {
  const chain = W.mkChain(); const x = round(chain, W.V[0], chain.state.flModel, 1, { nodeC: 'scale' });
  assert.equal(seal([chain], W, [x.tx]).block.txs.length, 0);
});

test('integrity of aggregation: a coordinator that reports a doctored global model is rejected (re-execution)', () => {
  const chain = W.mkChain(); const x = round(chain, W.V[0], chain.state.flModel, 1);
  const evil = structuredClone(x.tx.payload); evil.newModel[0] += 0.3;
  const tx = W.V[0].signTx(TX.FL_UPDATE, evil);
  assert.equal(seal([chain], W, [tx]).block.txs.length, 0);
});

test('forged participant update (bad signature) and replayed/stale round are rejected', () => {
  const chain = W.mkChain(); const x = round(chain, W.V[0], chain.state.flModel, 1);
  const p = structuredClone(x.tx.payload); p.updates[1].delta[0] += 0.01; p.newModel = fedAvg(chain.state.flModel, p.updates);
  assert.equal(seal([chain], W, [W.V[0].signTx(TX.FL_UPDATE, p)]).block.txs.length, 0);
  seal([chain], W, [x.tx]); assert.equal(chain.state.flRound, 1);
  const again = W.V[0].signTx(TX.FL_UPDATE, x.tx.payload);
  assert.equal(seal([chain], W, [again]).block.txs.length, 0);
});

test('Lemma 1: deviation caused by a clipped malicious participant is <= 2 B p_M (and sign-flip attack is bounded)', () => {
  const B = 0.5; const model = new Array(4).fill(0);
  const honest = parts.map((p) => p.makeUpdate({ round: 1, model, B }));
  const attacked = parts.map((p) => p.makeUpdate({ round: 1, model, B, attack: p.wallet.id === 'nodeC' ? 'flip' : null }));
  attacked.forEach((u) => assert.ok(l2(u.delta) <= B * (1 + 1e-9)));
  const dev = l2(fedAvg(model, attacked).map((x, i) => x - fedAvg(model, honest)[i]));
  const n = honest.reduce((a, u) => a + u.nSamples, 0); const pM = 300 / n;
  assert.ok(dev <= 2 * B * pM + 1e-9, `dev ${dev} > bound ${2 * B * pM}`);
  assert.ok(dev > 0);
});
