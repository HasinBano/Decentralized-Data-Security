/**
 * Encrypted, content-addressed, replicated off-chain storage (Section 5.4/5.6, Table 6, Sec. 7.5).
 *  - Documents are encrypted CLIENT-SIDE with AES-256-GCM; storage nodes only ever see ciphertext.
 *  - CID = SHA-256(ciphertext): any bit-flip is detected on retrieval.
 *  - Replica placement by rendezvous hashing; replication factor R = min(N, ceil(log2 N) + 1).
 *  - "Right to erasure" is realised by deleting every ciphertext copy and discarding the key/salt.
 * (The legacy prototype recorded `encryption: false` and a single local replica.)
 */
import fs from 'node:fs';
import path from 'node:path';
import { sha256, encrypt, decrypt, newDocumentKey } from './crypto.js';

export class StorageNode {
  constructor(id, dir = null) { this.id = id; this.dir = dir; this.mem = new Map(); this.online = true; if (dir) fs.mkdirSync(dir, { recursive: true }); }
  put(cid, blob) {
    if (!this.online) throw new Error(`${this.id} offline`);
    if (sha256(blob) !== cid) throw new Error('cid does not match content');
    this.dir ? fs.writeFileSync(path.join(this.dir, cid), blob) : this.mem.set(cid, Buffer.from(blob));
  }
  get(cid) {
    if (!this.online) return null;
    if (this.dir) { const f = path.join(this.dir, cid); return fs.existsSync(f) ? fs.readFileSync(f) : null; }
    return this.mem.get(cid) ?? null;
  }
  has(cid) { return this.online && (this.dir ? fs.existsSync(path.join(this.dir, cid)) : this.mem.has(cid)); }
  delete(cid) { this.dir ? fs.rmSync(path.join(this.dir, cid), { force: true }) : this.mem.delete(cid); }
}

export const replicationFactor = (n) => Math.min(n, Math.ceil(Math.log2(Math.max(n, 2))) + 1);

export class StorageCluster {
  constructor(nodes) { this.nodes = nodes; }
  placement(cid, r = replicationFactor(this.nodes.length)) {
    return [...this.nodes].sort((a, b) => (sha256(cid + a.id) < sha256(cid + b.id) ? -1 : 1)).slice(0, r);
  }
  /** Stores a ciphertext blob; returns its cid and the nodes that acknowledged it. */
  putCiphertext(blob) {
    const cid = sha256(blob); const acks = [];
    for (const n of this.placement(cid)) { try { n.put(cid, blob); acks.push(n.id); } catch { /* node down: repaired later */ } }
    if (acks.length === 0) throw new Error('no replica accepted the object');
    return { cid, acks };
  }
  /** Convenience for tests/demo: encrypt then store. The key stays with the caller (holder/issuer). */
  putPlaintext(plaintext) { const key = newDocumentKey(); const r = this.putCiphertext(encrypt(Buffer.from(plaintext), key)); return { ...r, key }; }
  getCiphertext(cid) {
    for (const n of this.nodes) { const b = n.get(cid); if (b && sha256(b) === cid) return b; } // skip corrupted copies
    return null;
  }
  getPlaintext(cid, key) { const b = this.getCiphertext(cid); if (!b) throw new Error('object unavailable'); return decrypt(b, key); }
  /** Re-replicate up to the target factor from any intact replica. Returns number of copies created. */
  repair(cid) {
    const src = this.getCiphertext(cid); if (!src) return -1; let created = 0;
    for (const n of this.placement(cid)) if (n.online && !(n.has(cid) && sha256(n.get(cid)) === cid)) { n.put(cid, src); created++; }
    return created;
  }
  erase(cid) { for (const n of this.nodes) n.delete(cid); }
}

/** Closed-form unavailability (Eq. 13/14 of the article). */
export const unavailabilityReplication = (R, q) => q ** R;
export function unavailabilityErasure(n, k, q) {
  const C = (a, b) => { let r = 1; for (let i = 1; i <= b; i++) r = (r * (a - b + i)) / i; return r; };
  let u = 0; for (let i = 0; i < k; i++) u += C(n, i) * (1 - q) ** i * q ** (n - i); return u;
}
