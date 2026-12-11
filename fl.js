/**
 * Verified federated learning (Algorithm 4-5, Lemma 1). Dependency-free linear-regression workers.
 * Each department trains locally, CLIPS its update to norm <= B, signs it and sends it to the coordinator.
 * Validators re-execute the weighted FedAvg on the signed updates (see ledger.js FL_UPDATE) so a
 * forged or inflated aggregate cannot be committed. NOTE: "proof of correct local training" is NOT
 * provided cryptographically here (that needs a SNARK); the guarantees are signature + norm bound +
 * aggregation re-execution, which is what Lemma 1 actually relies on.
 */
import { l2, roundVec, updateMessage, modelDigest, fedAvg } from './ledger.js';

export function rng(seed) { let a = seed >>> 0; return () => { a |= 0; a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
const gauss = (r) => Math.sqrt(-2 * Math.log(r() || 1e-12)) * Math.cos(2 * Math.PI * r());

/** Synthetic student records: features [1, attendance, assignments, midterm] -> final score (all scaled to ~[0,1]). */
export function makeDataset(n, seed, shift = 0) {
  const r = rng(seed), truth = [0.10, 0.25, 0.20, 0.45]; const X = [], y = [];
  for (let i = 0; i < n; i++) {
    const f = [1, Math.min(1, Math.max(0, 0.75 + shift + 0.15 * gauss(r))), Math.min(1, Math.max(0, 0.7 + 0.2 * gauss(r))), Math.min(1, Math.max(0, 0.6 + 0.2 * gauss(r)))];
    X.push(f); y.push(truth.reduce((a, w, j) => a + w * f[j], 0) + 0.03 * gauss(r));
  }
  return { X, y };
}
export const predict = (w, x) => w.reduce((a, wi, i) => a + wi * x[i], 0);
export const rmse = (w, { X, y }) => Math.sqrt(X.reduce((a, x, i) => a + (predict(w, x) - y[i]) ** 2, 0) / X.length);

export function localTrain(w0, { X, y }, { epochs = 20, lr = 0.1 } = {}) {
  const w = w0.slice(); const n = X.length;
  for (let e = 0; e < epochs; e++) {
    const g = new Array(w.length).fill(0);
    for (let i = 0; i < n; i++) { const err = predict(w, X[i]) - y[i]; for (let j = 0; j < w.length; j++) g[j] += (2 / n) * err * X[i][j]; }
    for (let j = 0; j < w.length; j++) w[j] -= lr * g[j];
  }
  return w.map((v, j) => v - w0[j]);
}
export function clip(delta, B) { const n = l2(delta); return n > B ? delta.map((x) => (x * B) / n) : delta; }

export class FlParticipant {
  constructor(wallet, data) { this.wallet = wallet; this.data = data; }
  makeUpdate({ round, model, B, attack = null }) {
    let delta = localTrain(model, this.data);
    if (attack === 'scale') delta = delta.map((x) => x * 1e3);          // unbounded poisoning attempt
    if (attack === 'flip') delta = delta.map((x) => -x * 1e3);          // sign-flip, then clipped like an honest one
    if (attack !== 'scale') delta = clip(delta, B);                      // an attacker that skips clipping is rejected by validators
    delta = roundVec(delta);
    const body = { round, prevModelDigest: modelDigest(model), participant: this.wallet.id, nSamples: this.data.X.length, delta };
    return { ...body, sig: this.wallet.sign(updateMessage(body)) };
  }
}
export { fedAvg, modelDigest };
