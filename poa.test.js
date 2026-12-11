import test from 'node:test'; import assert from 'node:assert/strict';
import { world, seal } from './helpers.js';

test('rotation: a validator that is neither in turn nor a valid take-over is rejected', () => {
  const W = world(); const c = W.mkChain();
  const wrong = W.V[0]; // height 1 in-turn is V[1]
  const b = c.buildBlock({ proposerId: wrong.id, privateKey: wrong.validatorSigningKey, txs: [], skip: 0 });
  assert.equal(c.addBlock(b).ok, false);
});

test('take-over after a timeout (skip>0) is accepted but carries lower weight than in-turn (liveness)', () => {
  const W = world(); const c = W.mkChain();
  const r = seal([c], W, [], { skip: 1 }); assert.ok(r.res[0].ok, r.res[0].reason);
  assert.equal(c.blocks.get(c.head).weight, 1);
});

test('signer-recency rule: the same validator cannot seal two consecutive blocks (m=3)', () => {
  const W = world(); const c = W.mkChain();
  const p = W.V[1]; seal([c], W, [], { proposer: p, skip: 0 });
  // try to sign height 2 again: V[(2+skip)%3] === p requires skip=2
  const b = c.buildBlock({ proposerId: p.id, privateKey: p.validatorSigningKey, txs: [], skip: 2 });
  assert.equal(c.addBlock(b).ok, false);
});

test('Prop. 3(ii): with f=1 of m=3 a lone adversary cannot extend a private fork beyond one block', () => {
  const W = world(); const attackerChain = W.mkChain(); const adv = W.V[2];
  const b1 = attackerChain.buildBlock({ proposerId: adv.id, privateKey: adv.validatorSigningKey, txs: [], skip: 1 }); // V[(1+1)%3] = V[2]
  assert.ok(attackerChain.addBlock(b1).ok);
  const b2 = attackerChain.buildBlock({ proposerId: adv.id, privateKey: adv.validatorSigningKey, txs: [], skip: 0 });
  assert.equal(attackerChain.addBlock(b2).ok, false);
});

test('Prop. 3(i): honest majority (m=5, f=2) always out-grows an adversarial branch; fork resolves to the honest chain', () => {
  const W = world({ validators: 5 }); const honest = W.mkChain(); const adversarial = W.mkChain(); const observer = W.mkChain();
  const bad = new Set(['nodeD', 'nodeE']);
  // adversary secretly builds on its own copy using only its two validators
  let advBlocks = 0;
  for (let i = 0; i < 6; i++) {
    const h = adversarial.height + 1;
    let placed = false;
    for (const p of W.V.filter((v) => bad.has(v.id))) for (let skip = 0; skip < 5 && !placed; skip++) {
      const b = adversarial.buildBlock({ proposerId: p.id, privateKey: p.validatorSigningKey, txs: [], skip, ts: Date.now() + i });
      if (adversarial.addBlock(b).ok) { placed = true; advBlocks++; observer.addBlock(b); }
    }
    if (!placed) break;
  }
  assert.ok(advBlocks <= 2, `adversary managed ${advBlocks} blocks; recency caps it at <= f per window`);
  // honest validators (A,B,C) run the real chain, always in turn when possible
  for (let i = 0; i < 6; i++) {
    const h = honest.height + 1; let done = false;
    for (let skip = 0; skip < 5 && !done; skip++) {
      const p = W.V[(h + skip) % 5]; if (bad.has(p.id)) continue;
      const b = honest.buildBlock({ proposerId: p.id, privateKey: p.validatorSigningKey, txs: [], skip, ts: Date.now() + 100 + i });
      if (honest.addBlock(b).ok) { done = true; observer.addBlock(b); }
    }
    assert.ok(done, 'honest validators must always be able to extend the chain');
  }
  assert.equal(observer.head, honest.head, 'fork choice picks the honest branch');
  assert.ok(honest.height >= 6);
});

test('tightness: with f=2 of m=3 (> floor((m-1)/2)=1) the adversary can out-grow the lone honest validator', () => {
  const W = world(); const honest = W.mkChain(); const adversarial = W.mkChain();
  const bad = [W.V[1], W.V[2]];
  for (let i = 0; i < 5; i++) {
    let placed = false;
    for (const p of bad) for (let skip = 0; skip < 3 && !placed; skip++) {
      const b = adversarial.buildBlock({ proposerId: p.id, privateKey: p.validatorSigningKey, txs: [], skip, ts: Date.now() + i });
      if (adversarial.addBlock(b).ok) placed = true;
    }
    assert.ok(placed);
  }
  seal([honest], W, [], { proposer: W.V[0], skip: 2 }); // lone honest node can sign at most 1 block per window of 2
  const second = honest.buildBlock({ proposerId: 'nodeA', privateKey: W.V[0].validatorSigningKey, txs: [], skip: 0 });
  assert.equal(honest.addBlock(second).ok, false);
  assert.ok(adversarial.height > honest.height);
});
