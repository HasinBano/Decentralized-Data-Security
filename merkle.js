/**
 * Merkle trees (Eq. 2, Algorithm 1) with two hardening changes relative to the article's Algorithm 1:
 *  1. Domain separation (0x00 leaf / 0x01 node) prevents leaf/inner-node confusion.
 *  2. Odd nodes are PROMOTED, not duplicated. Duplication makes [a,b,c] and [a,b,c,c] share a root
 *     without any hash collision (the CVE-2012-2459 ambiguity), which would invalidate the
 *     "a different transaction list implies a hash collision" argument of Proposition 1.
 *     The 'duplicate' mode is kept only so the test-suite can demonstrate the ambiguity.
 */
import crypto from 'node:crypto';
const H = (...parts) => crypto.createHash('sha256').update(Buffer.concat(parts)).digest();
const leafHash = (hex) => H(Buffer.from([0]), Buffer.from(hex, 'hex'));
const nodeHash = (l, r) => H(Buffer.from([1]), l, r);
export const EMPTY_ROOT = crypto.createHash('sha256').update('HEC-empty').digest('hex');

function levels(leavesHex, mode) {
  if (leavesHex.length === 0) return [[Buffer.from(EMPTY_ROOT, 'hex')]];
  let level = leavesHex.map(leafHash);
  const all = [level];
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) next.push(nodeHash(level[i], level[i + 1]));
      else next.push(mode === 'duplicate' ? nodeHash(level[i], level[i]) : level[i]); // promote
    }
    all.push(level = next);
  }
  return all;
}
export const merkleRoot = (leavesHex, mode = 'promote') => levels(leavesHex, mode).at(-1)[0].toString('hex');

/** Membership proof: list of {side, hash}; O(log n) hashes (32*ceil(log2 n) bytes). */
export function merkleProof(leavesHex, index, mode = 'promote') {
  const lv = levels(leavesHex, mode); const proof = []; let i = index;
  for (let d = 0; d < lv.length - 1; d++) {
    const level = lv[d];
    if (i % 2 === 1) proof.push({ side: 'L', hash: level[i - 1].toString('hex') });
    else if (i + 1 < level.length) proof.push({ side: 'R', hash: level[i + 1].toString('hex') });
    i = Math.floor(i / 2);
  }
  return proof;
}
export function verifyMerkleProof(leafHex, proof, rootHex) {
  let cur = leafHash(leafHex);
  for (const { side, hash } of proof) {
    const sib = Buffer.from(hash, 'hex');
    cur = side === 'L' ? nodeHash(sib, cur) : nodeHash(cur, sib);
  }
  return cur.toString('hex') === rootHex;
}
