/** A department node: chain + mempool + (optional) validator key. Transport-agnostic (see server.js). */
import { Chain } from './chain.js';
import { validate } from './ledger.js';

export class Node {
  constructor({ id, wallet = null, genesis, skipTimeoutMs = 3000 }) {
    this.id = id; this.wallet = wallet; this.chain = new Chain(genesis); this.mempool = new Map();
    this.skipTimeoutMs = skipTimeoutMs; this.lastHeadChange = Date.now(); this.genesis = genesis;
  }
  /** Admission check against the current head state; transactions are re-validated when sealed. */
  submitTx(tx, now = Date.now()) {
    if (this.chain.state.usedTx[tx?.id] || this.mempool.has(tx?.id)) return { ok: true, known: true };
    const v = validate(this.chain.state, tx, now);
    if (v.ok) this.mempool.set(tx.id, tx);
    return v;
  }
  receiveBlock(block) {
    const before = this.chain.head;
    const r = this.chain.addBlock(block);
    if (r.ok && !r.known) {
      if (this.chain.head !== before) this.lastHeadChange = Date.now();
      for (const tx of block.txs) this.mempool.delete(tx.id);
      for (const [id] of this.mempool) if (this.chain.state.usedTx[id]) this.mempool.delete(id);
    }
    return r;
  }
  /** Seal a block if this node is a validator and is eligible now (in turn, or after skip timeouts). */
  tryMine(now = Date.now()) {
    if (!this.wallet || this.mempool.size === 0) return null;
    const m = this.chain.state.validators.length; const h = this.chain.height + 1;
    for (let skip = 0; skip < m; skip++) {
      if (skip > 0 && now - this.lastHeadChange < this.skipTimeoutMs * skip) break;     // liveness: take over only after timeouts
      if (!this.chain.eligible(this.chain.head, h, this.id, skip)) continue;
      const block = this.chain.buildBlock({ proposerId: this.id, privateKey: this.wallet.validatorSigningKey, txs: [...this.mempool.values()], skip, ts: now });
      if (block.txs.length === 0) { this.mempool.clear(); return null; }
      const r = this.receiveBlock(block); return r.ok ? block : null;
    }
    return null;
  }
  blocksFrom(height) { return this.chain.canonicalChain().filter((b) => b.header.height >= height); }
}
