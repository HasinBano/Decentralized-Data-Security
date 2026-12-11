/**
 * Replicated state machine (Section 5.3, Eq. 5-6):
 *     Upsilon(sigma, tx) = sigma'  if Valid(sigma, tx)   else  bottom
 *     Valid = SigOK  AND  RoleOK  AND  PreOK  AND  Fresh
 * Every handler is a pure, deterministic function of (state, tx): the "protocol-level smart
 * contract" of the article. There are no external calls, so reentrancy is structurally impossible.
 */
import { canonical, hashObject, verify as sigVerify, sha256 } from './crypto.js';
import { isInGroup, fromHex } from './pedersen.js';

export const TX = Object.freeze({
  REGISTER_USER: 'REGISTER_USER',           // governance extension (assumption A5), admin only
  DEGREE_APPLICATION: 'DEGREE_APPLICATION',
  ISSUE_DOC: 'ISSUE_DOC',
  FL_UPDATE: 'FL_UPDATE',
  // BLOCK_MINE is realised as block proposal/validation in chain.js (proposer signature + PoA rules)
});
const ROLE_RULES = {
  [TX.REGISTER_USER]: ['admin'],
  [TX.DEGREE_APPLICATION]: ['student'],
  [TX.ISSUE_DOC]: ['faculty', 'admin'],
  [TX.FL_UPDATE]: ['validator'],
};
const HEX64 = /^[0-9a-f]{64}$/;

export const txBody = (tx) => ({ id: tx.id, type: tx.type, sender: tx.sender, payload: tx.payload, ts: tx.ts });
export const txDigest = (tx) => hashObject(tx);

// ------------------------------------------------------------------ FL helpers (deterministic)
export const roundVec = (v) => v.map((x) => Number(x.toPrecision(12)));
export const l2 = (v) => Math.sqrt(v.reduce((a, x) => a + x * x, 0));
export const modelDigest = (w) => sha256(canonical(roundVec(w)));
export const updateMessage = ({ round, prevModelDigest, participant, nSamples, delta }) =>
  canonical({ round, prevModelDigest, participant, nSamples, delta: roundVec(delta) });
export function fedAvg(prev, updates) {
  const n = updates.reduce((a, u) => a + u.nSamples, 0);
  const out = prev.slice();
  for (const u of updates) for (let i = 0; i < out.length; i++) out[i] += (u.nSamples / n) * u.delta[i];
  return roundVec(out);
}

export function genesisState({ validators, registry, params }) {
  const reg = {};
  for (const u of registry) reg[u.id] = { role: u.role, pk: u.pk, dept: u.dept ?? null };
  const p = { freshWindowMs: 5 * 60_000, flClipNorm: 1.0, flDim: 4, maxTxPerBlock: 1000, ...params };
  return {
    registry: reg, validators: [...validators], params: p,
    applications: {}, credentials: {}, credOrder: [], credLeaves: [],
    usedTx: {}, flRound: 0, flModel: new Array(p.flDim).fill(0), models: {},
  };
}

/** Returns {ok:true} or {ok:false, reason}. `now` is the block (or admission) timestamp. */
export function validate(state, tx, now) {
  if (!tx || typeof tx !== 'object' || !tx.id || !tx.type || !tx.sender || !tx.sig || tx.payload === undefined) return no('malformed');
  const sender = state.registry[tx.sender];
  // --- SigOK
  if (!sender) return no('unknown sender');
  if (!sigVerify(canonical(txBody(tx)), tx.sig, sender.pk)) return no('bad signature');
  // --- RoleOK
  const roles = ROLE_RULES[tx.type];
  if (!roles) return no('unknown type');
  if (!roles.includes(sender.role)) return no(`role ${sender.role} may not submit ${tx.type}`);
  // --- Fresh
  if (state.usedTx[tx.id]) return no('replay');
  if (typeof tx.ts !== 'number' || Math.abs(now - tx.ts) > state.params.freshWindowMs) return no('stale timestamp');
  // --- PreOK
  return PRE[tx.type](state, tx, sender);
}
const no = (reason) => ({ ok: false, reason });
const yes = { ok: true };

const PRE = {
  [TX.REGISTER_USER](s, tx) {
    const { id, role, pk } = tx.payload;
    if (!id || !pk || !['student', 'faculty', 'admin'].includes(role)) return no('bad registration');
    if (s.registry[id]) return no('id exists');
    return yes;
  },
  [TX.DEGREE_APPLICATION](s, tx) {
    const { appId, program, dept } = tx.payload;
    if (!appId || !program || !dept) return no('missing fields');
    if (s.applications[appId]) return no('application id exists');
    const dup = Object.values(s.applications).some((a) => a.student === tx.sender && a.program === program && a.status === 'pending');
    return dup ? no('open application exists') : yes;
  },
  [TX.ISSUE_DOC](s, tx, sender) {
    const { credId, appId, holder, cid, commitment, attrCommit } = tx.payload;
    if (!credId || s.credentials[credId]) return no('credential id exists/missing');
    const app = s.applications[appId];
    if (!app) return no('no such application');
    if (app.status !== 'pending') return no('application not pending');
    if (app.student !== holder || !s.registry[holder] || s.registry[holder].role !== 'student') return no('holder mismatch');
    if (sender.role === 'faculty' && sender.dept !== app.dept) return no('issuer not in application department');
    if (!HEX64.test(commitment ?? '') || !HEX64.test(cid ?? '')) return no('bad commitment/cid');
    try { if (!isInGroup(fromHex(attrCommit))) return no('attrCommit not in group'); } catch { return no('bad attrCommit'); }
    return yes;
  },
  [TX.FL_UPDATE](s, tx) {
    const { round, prevModelDigest, updates, newModel } = tx.payload;
    if (round !== s.flRound + 1) return no('wrong round');
    if (prevModelDigest !== modelDigest(s.flModel)) return no('stale model');
    if (!Array.isArray(updates) || updates.length === 0) return no('no updates');
    const seen = new Set();
    for (const u of updates) {
      const part = s.registry[u.participant];
      if (!part || part.role !== 'validator' || seen.has(u.participant)) return no('bad participant');
      seen.add(u.participant);
      if (!Number.isInteger(u.nSamples) || u.nSamples <= 0) return no('bad nSamples');
      if (!Array.isArray(u.delta) || u.delta.length !== s.params.flDim || u.delta.some((x) => !Number.isFinite(x))) return no('bad delta');
      if (l2(u.delta) > s.params.flClipNorm * (1 + 1e-9)) return no('update norm exceeds clipping bound');
      if (!sigVerify(updateMessage({ round, prevModelDigest, participant: u.participant, nSamples: u.nSamples, delta: u.delta }), u.sig, part.pk)) return no('bad update signature');
    }
    const expect = fedAvg(s.flModel, updates);
    return canonical(expect) === canonical(roundVec(newModel ?? [])) ? yes : no('aggregation mismatch (re-execution)');
  },
};

/** Apply a transaction that already passed validate(); mutates `s`. */
export function apply(s, tx, ctx = {}) {
  const p = tx.payload;
  s.usedTx[tx.id] = true;
  switch (tx.type) {
    case TX.REGISTER_USER:
      s.registry[p.id] = { role: p.role, pk: p.pk, dept: p.dept ?? null };
      break;
    case TX.DEGREE_APPLICATION:
      s.applications[p.appId] = { student: tx.sender, program: p.program, dept: p.dept, status: 'pending', txId: tx.id };
      break;
    case TX.ISSUE_DOC: {
      const record = {
        credId: p.credId, holder: p.holder, holderPk: s.registry[p.holder].pk, issuer: tx.sender,
        appId: p.appId, cid: p.cid, commitment: p.commitment, attrCommit: p.attrCommit, tx,
      };
      s.credentials[p.credId] = record;
      s.credOrder.push(p.credId);
      s.credLeaves.push(hashObject(record));
      s.applications[p.appId].status = 'issued';
      break;
    }
    case TX.FL_UPDATE:
      s.flModel = roundVec(p.newModel);
      s.flRound = p.round;
      s.models[p.round] = { digest: modelDigest(p.newModel), participants: p.updates.map((u) => u.participant), txId: tx.id };
      break;
  }
}
