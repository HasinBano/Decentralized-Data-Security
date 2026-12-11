import { Wallet } from '../src/wallet.js';
import { Chain } from '../src/chain.js';
import { StorageCluster, StorageNode } from '../src/storage.js';

export function world({ validators = 3, params = {} } = {}) {
  const V = Array.from({ length: validators }, (_, i) => new Wallet('node' + 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'[i], 'validator', 'dept' + 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'[i]));
  const admin = new Wallet('admin1', 'admin', 'Administration');
  const facA = new Wallet('facA', 'faculty', 'deptA');
  const facB = new Wallet('facB', 'faculty', 'deptB');
  const alice = new Wallet('alice', 'student', 'deptA');
  const bob = new Wallet('bob', 'student', 'deptA');
  const genesis = { ts: 1_000, validators: V.map((v) => v.id), registry: [...V, admin, facA, facB, alice, bob].map((w) => w.registryEntry), params };
  const mkChain = () => new Chain(genesis);
  const storage = new StorageCluster([new StorageNode('s1'), new StorageNode('s2'), new StorageNode('s3')]);
  return { V, admin, facA, facB, alice, bob, genesis, mkChain, storage };
}
/** Seal `txs` with the in-turn validator (or given proposer/skip) and add to every chain given. */
export function seal(chains, w, txs, { proposer = null, skip = 0, ts = Date.now() } = {}) {
  const c0 = chains[0]; const h = c0.height + 1; const m = w.V.length;
  const p = proposer ?? w.V[(h + skip) % m];
  const block = c0.buildBlock({ proposerId: p.id, privateKey: p.validatorSigningKey, txs, skip, ts });
  const res = chains.map((c) => c.addBlock(block));
  return { block, res };
}
