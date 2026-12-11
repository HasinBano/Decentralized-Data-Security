/**
 * Permissioned Proof-of-Authority chain (Sections 3.5, 5, 6.1; Algorithms 2-3; Proposition 3).
 *  - proposer(height, skip) = V[(height + skip) mod m]; skip = 0 is "in turn" (weight 2), skip > 0 is a
 *    timeout take-over (weight 1) -> addresses the liveness caveat of a strictly round-robin schedule.
 *  - signer-recency rule: a validator may not sign within the previous floor(m/2) blocks.
 *  - fork choice: greatest cumulative weight, ties broken by lower block hash (Clique-style).
 *  - NO emergency/backdoor path: every block, whatever its origin, goes through validateBlock().
 */
import { canonical, hashObject, sign, verify as sigVerify } from './crypto.js';
import { merkleRoot, merkleProof } from './merkle.js';
import { genesisState, validate, apply, txDigest } from './ledger.js';

const MAX_FUTURE_DRIFT_MS = 5 * 60_000;

export const headerHash = (h) => hashObject(h);

export class Chain {
  constructor(genesisConfig) {
    const state = genesisState(genesisConfig);
    const header = { height: 0, prevHash: '0'.repeat(64), ts: genesisConfig.ts ?? 0, proposer: 'genesis', skip: 0,
      txRoot: merkleRoot([]), credRoot: merkleRoot([]), stateRoot: hashObject(state) };
    const hash = headerHash(header);
    this.genesisConfig = genesisConfig;
    this.blocks = new Map([[hash, { block: { header, sig: null, txs: [], hash }, weight: 0, state }]]);
    this.genesisHash = hash;
    this.head = hash;
  }
  get height() { return this.blocks.get(this.head).block.header.height; }
  get headBlock() { return this.blocks.get(this.head).block; }
  get state() { return this.blocks.get(this.head).state; }
  has(hash) { return this.blocks.has(hash); }
  getBlock(hash) { return this.blocks.get(hash)?.block; }
  /** Canonical chain (genesis..head). */
  canonicalChain() {
    const out = []; let h = this.head;
    while (h !== this.genesisHash) { const e = this.blocks.get(h); out.push(e.block); h = e.block.header.prevHash; }
    return out.reverse();
  }
  recentProposers(parentHash, count) {
    const out = []; let h = parentHash;
    for (let i = 0; i < count && h !== this.genesisHash; i++) { const b = this.blocks.get(h).block; out.push(b.header.proposer); h = b.header.prevHash; }
    return out;
  }
  eligible(parentHash, height, proposer, skip) {
    const parent = this.blocks.get(parentHash); if (!parent) return false;
    const V = parent.state.validators, m = V.length;
    if (!Number.isInteger(skip) || skip < 0 || skip >= m) return false;
    if (V[(height + skip) % m] !== proposer) return false;
    return !this.recentProposers(parentHash, Math.floor(m / 2)).includes(proposer); // signer-recency rule
  }

  /** Algorithm 2. Returns {ok, reason, state}. Pure with respect to the chain (does not insert). */
  validateBlock(block, now = Date.now()) {
    const { header, sig, txs } = block;
    if (!header || !Array.isArray(txs)) return fail('malformed');
    if (block.hash !== headerHash(header)) return fail('hash mismatch');
    const parent = this.blocks.get(header.prevHash);
    if (!parent) return fail('unknown parent');
    const ph = parent.block.header;
    if (header.height !== ph.height + 1) return fail('bad height');
    if (header.ts < ph.ts) return fail('timestamp before parent');
    if (header.ts > now + MAX_FUTURE_DRIFT_MS) return fail('timestamp too far in the future');
    const proposer = parent.state.registry[header.proposer];
    if (!proposer || proposer.role !== 'validator') return fail('proposer is not a validator');
    if (!sig || !sigVerify(block.hash, sig, proposer.pk)) return fail('bad proposer signature');
    if (!this.eligible(header.prevHash, header.height, header.proposer, header.skip)) return fail('proposer not eligible (rotation / recency rule)');
    if (txs.length > parent.state.params.maxTxPerBlock) return fail('too many transactions');
    const seen = new Set(txs.map((t) => t.id));
    if (seen.size !== txs.length) return fail('duplicate transaction ids');          // closes the duplicate-leaf ambiguity
    if (header.txRoot !== merkleRoot(txs.map(txDigest))) return fail('txRoot mismatch');
    const state = structuredClone(parent.state);
    for (const tx of txs) {
      const v = validate(state, tx, header.ts);
      if (!v.ok) return fail(`invalid tx ${tx.id}: ${v.reason}`);
      apply(state, tx);
    }
    if (header.credRoot !== merkleRoot(state.credLeaves)) return fail('credRoot mismatch');
    if (header.stateRoot !== hashObject(state)) return fail('stateRoot mismatch');
    return { ok: true, state };
  }

  /** Insert a validated block and apply fork choice. Returns {ok, reason, reorg}. */
  addBlock(block, now = Date.now()) {
    if (this.blocks.has(block.hash)) return { ok: true, known: true };
    const v = this.validateBlock(block, now);
    if (!v.ok) return v;
    const parent = this.blocks.get(block.header.prevHash);
    const weight = parent.weight + (block.header.skip === 0 ? 2 : 1);
    this.blocks.set(block.hash, { block, weight, state: v.state });
    const cur = this.blocks.get(this.head);
    const better = weight > cur.weight || (weight === cur.weight && block.hash < this.head);
    let reorg = false;
    if (better) { reorg = block.header.prevHash !== this.head; this.head = block.hash; }
    return { ok: true, reorg };
  }

  /** Build and sign a block on `parentHash`. Invalid candidate transactions are skipped (not an error). */
  buildBlock({ proposerId, privateKey, txs, skip = 0, ts = Date.now(), parentHash = this.head }) {
    const parent = this.blocks.get(parentHash);
    const state = structuredClone(parent.state);
    const chosen = [];
    for (const tx of txs) {
      if (chosen.length >= state.params.maxTxPerBlock) break;
      if (validate(state, tx, ts).ok) { apply(state, tx); chosen.push(tx); }
    }
    const header = { height: parent.block.header.height + 1, prevHash: parentHash, ts: Math.max(ts, parent.block.header.ts),
      proposer: proposerId, skip, txRoot: merkleRoot(chosen.map(txDigest)), credRoot: merkleRoot(state.credLeaves), stateRoot: hashObject(state) };
    const hash = headerHash(header);
    return { header, sig: sign(hash, privateKey), txs: chosen, hash };
  }

  /** Evidence a verifier needs for a credential (record, Merkle proof, signed header carrying credRoot). */
  credentialEvidence(credId) {
    const s = this.state; const rec = s.credentials[credId]; if (!rec) return null;
    const idx = s.credOrder.indexOf(credId);
    return { record: rec, merkleProof: merkleProof(s.credLeaves, idx), header: this.headBlock.header, headerSig: this.headBlock.sig, hash: this.head,
      issuer: s.registry[rec.issuer] };
  }
}
const fail = (reason) => ({ ok: false, reason });

/** Light-client check: header signature by a known validator key. */
export function verifyHeaderSignature(header, sig, validatorPk) {
  return sigVerify(headerHash(header), sig, validatorPk);
}
