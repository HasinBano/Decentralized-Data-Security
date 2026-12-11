/** Pedersen commitments (Eq. 3) in the order-q subgroup of Z_p^*:  C = g^m h^r mod p. */
import crypto from 'node:crypto';
import { GROUP } from './group.js';
export const { p: P, q: Q, g: G, h: Hh } = GROUP;

export function modpow(b, e, m = P) {
  let r = 1n; b %= m;
  while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; }
  return r;
}
export const mulP = (a, b) => (a * b) % P;
export function invP(a) { // extended Euclid
  let [r0, r1, s0, s1] = [P, ((a % P) + P) % P, 0n, 1n];
  while (r1 !== 0n) { const k = r0 / r1; [r0, r1] = [r1, r0 - k * r1]; [s0, s1] = [s1, s0 - k * s1]; }
  return ((s0 % P) + P) % P;
}
export function invQ(a) {
  let [r0, r1, s0, s1] = [Q, ((a % Q) + Q) % Q, 0n, 1n];
  while (r1 !== 0n) { const k = r0 / r1; [r0, r1] = [r1, r0 - k * r1]; [s0, s1] = [s1, s0 - k * s1]; }
  return ((s0 % Q) + Q) % Q;
}
export const modQ = (x) => ((x % Q) + Q) % Q;
export function randomScalar() {
  for (;;) { const x = BigInt('0x' + crypto.randomBytes(40).toString('hex')) % Q; if (x !== 0n) return x; }
}
export const toHex = (x) => x.toString(16);
export const fromHex = (s) => BigInt('0x' + s);
export function isInGroup(x) { return x > 1n && x < P && modpow(x, Q) === 1n; }

export function commit(m, r) { return mulP(modpow(G, modQ(m)), modpow(Hh, r)); }
export function openCommitment(C, m, r) { return C === commit(m, r); }
