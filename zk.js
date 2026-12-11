/**
 * Zero-knowledge predicate proofs over Pedersen commitments (Section 5.4 / Eq. 8, Prop. 4).
 *
 * Statement (public):  commitment C and threshold t.
 * Witness (private):   attribute m and randomness r with C = g^m h^r and m >= t.
 *
 * Construction: prove d = m - t lies in [0, 2^n) by bit decomposition. For each bit b_i we publish
 * a commitment C_i = g^{b_i} h^{r_i} and a Fiat-Shamir OR-proof that b_i in {0,1}; randomness is
 * chosen so that  prod_i C_i^{2^i} = C * g^{-t}  holds, which the verifier checks directly.
 * Soundness follows from the binding of Pedersen commitments and special soundness of the OR-proofs;
 * zero-knowledge holds in the random-oracle model (honest-verifier simulatable sigma protocols).
 *
 * IMPORTANT LIMITATION (documented in AUDIT.md): C is public, so the verifier can link a
 * presentation to the on-chain credential record; it hides the attribute, not WHICH credential.
 * The article's full relation R_cred (membership hidden inside a SNARK) needs a circuit backend;
 * see ZkBackend below for the plug-in point.
 */
import crypto from 'node:crypto';
import { canonical } from './crypto.js';
import { P, Q, G, Hh, modpow, mulP, invP, modQ, randomScalar, toHex, fromHex, isInGroup, commit } from './pedersen.js';

const challenge = (ctx, ...elems) => {
  const h = crypto.createHash('sha256').update('HEC-zk-v1|' + ctx);
  for (const e of elems) h.update('|' + toHex(e));
  return BigInt('0x' + h.digest('hex')) % Q;
};

/** Proof that C' = h^x for known x (b=0) OR C'/g = h^x (b=1): Cramer-Damgard-Schoenmakers OR proof. */
function proveBit(ci, bit, ri, ctx) {
  const Y = [ci, mulP(ci, invP(G))];
  const real = bit, sim = 1 - bit;
  const w = randomScalar(), cSim = randomScalar(), sSim = randomScalar();
  const a = [0n, 0n];
  a[real] = modpow(Hh, w);
  a[sim] = mulP(modpow(Hh, sSim), invP(modpow(Y[sim], cSim)));
  const c = challenge(ctx, ci, a[0], a[1]);
  const cReal = modQ(c - cSim);
  const sReal = modQ(w + cReal * ri);
  const cs = [0n, 0n], ss = [0n, 0n];
  cs[real] = cReal; cs[sim] = cSim; ss[real] = sReal; ss[sim] = sSim;
  return { a0: toHex(a[0]), a1: toHex(a[1]), c0: toHex(cs[0]), s0: toHex(ss[0]), s1: toHex(ss[1]) };
}
function verifyBit(ci, pr, ctx) {
  const a0 = fromHex(pr.a0), a1 = fromHex(pr.a1), c0 = fromHex(pr.c0), s0 = fromHex(pr.s0), s1 = fromHex(pr.s1);
  if (!isInGroup(a0) || !isInGroup(a1) || c0 >= Q || s0 >= Q || s1 >= Q) return false;
  const c = challenge(ctx, ci, a0, a1);
  const c1 = modQ(c - c0);
  const Y0 = ci, Y1 = mulP(ci, invP(G));
  return modpow(Hh, s0) === mulP(a0, modpow(Y0, c0)) && modpow(Hh, s1) === mulP(a1, modpow(Y1, c1));
}

/**
 * @param {bigint|number} m attribute value, @param {bigint} r Pedersen randomness
 * @param {number} t threshold, @param {number} nBits range bits for m - t
 * @param {string} bind transcript binding string (credential id, verifier nonce, holder key digest)
 */
export function proveAtLeast({ m, r, t, nBits = 8, bind = '' }) {
  m = BigInt(m); t = BigInt(t);
  const d = m - t;
  if (d < 0n || d >= (1n << BigInt(nBits))) throw new Error('predicate not satisfied');
  const C = commit(m, r);
  const bits = Array.from({ length: nBits }, (_, i) => Number((d >> BigInt(i)) & 1n));
  const rs = Array.from({ length: nBits }, () => randomScalar());
  // choose the last randomness so that sum 2^i r_i = r (mod q)
  let acc = 0n; for (let i = 0; i < nBits - 1; i++) acc = modQ(acc + (1n << BigInt(i)) * rs[i]);
  const top = 1n << BigInt(nBits - 1);
  let invTop = 1n; { let e = Q - 2n, b = top % Q; invTop = 1n; while (e > 0n) { if (e & 1n) invTop = (invTop * b) % Q; b = (b * b) % Q; e >>= 1n; } }
  rs[nBits - 1] = modQ((r - acc) * invTop);
  const ctx = `${bind}|t=${t}|n=${nBits}|C=${toHex(C)}`;
  const Cs = bits.map((b, i) => mulP(b ? G : 1n, modpow(Hh, rs[i])));
  const proofs = Cs.map((ci, i) => proveBit(ci, bits[i], rs[i], ctx + `|i=${i}`));
  return { t: t.toString(), nBits, bitCommitments: Cs.map(toHex), bitProofs: proofs };
}

export function verifyAtLeast({ C, proof, bind = '' }) {
  try {
    const t = BigInt(proof.t), n = proof.nBits;
    if (!Number.isInteger(n) || n < 1 || n > 64 || proof.bitCommitments.length !== n || proof.bitProofs.length !== n) return false;
    if (!isInGroup(C)) return false;
    const Cs = proof.bitCommitments.map(fromHex);
    if (!Cs.every(isInGroup)) return false;
    const ctx = `${bind}|t=${t}|n=${n}|C=${toHex(C)}`;
    for (let i = 0; i < n; i++) if (!verifyBit(Cs[i], proof.bitProofs[i], ctx + `|i=${i}`)) return false;
    // prod C_i^{2^i} == C * g^{-t}
    let prod = 1n; for (let i = 0; i < n; i++) prod = mulP(prod, modpow(Cs[i], 1n << BigInt(i)));
    const rhs = mulP(C, modpow(G, modQ(-t)));
    return prod === rhs;
  } catch { return false; }
}

export const proofSizeBytes = (proof) => Buffer.byteLength(canonical(proof));

/**
 * Pluggable backend interface. 'sigma-range' (above) is the shipped, dependency-free backend.
 * A Groth16/PLONK circuit implementing R_cred (hidden Merkle membership, Poseidon commitments,
 * in-circuit EdDSA) would be registered here; it is NOT bundled because it requires circom/snarkjs.
 */
export const ZkBackend = {
  'sigma-range': { prove: proveAtLeast, verify: verifyAtLeast },
  groth16: {
    prove() { throw new Error('groth16 backend not installed (needs circom + snarkjs); see AUDIT.md'); },
    verify() { throw new Error('groth16 backend not installed'); },
  },
};
