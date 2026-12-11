import test from 'node:test'; import assert from 'node:assert/strict';
import { world } from './helpers.js';
import { createServer } from '../src/server.js';
import { TX } from '../src/ledger.js';
import { issueCredential, presentAtLeast } from '../src/credentials.js';
import { decrypt } from '../src/crypto.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (f, ms = 8000) => { const t = Date.now(); while (Date.now() - t < ms) { if (await f()) return true; await sleep(50); } return false; };

test('3 live nodes: gossip, PoA sealing, encrypted storage, issuance and ZK verification over HTTP', async () => {
  const W = world();
  const servers = W.V.map((v) => createServer({ id: v.id, genesis: W.genesis, wallet: v, blockTimeMs: 100, skipTimeoutMs: 800 }));
  for (const s of servers) await s.listen(0);
  servers.forEach((s) => s.setPeers(servers.filter((o) => o !== s).map((o) => o.url)));
  const A = servers[0].url, C = servers[2].url;
  const post = async (url, path, body) => { const r = await fetch(url + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }); return { status: r.status, body: await r.json() }; };
  try {
    // application via node A
    const app = W.alice.signTx(TX.DEGREE_APPLICATION, { appId: 'net-1', program: 'BSCS', dept: 'deptA' });
    assert.equal((await post(A, '/tx', { tx: app })).status, 202);
    assert.ok(await until(async () => servers.every((s) => s.node.chain.state.applications['net-1'])), 'application sealed on all nodes');

    // issuer encrypts client-side; the node stores ciphertext only
    let captured = null; const local = { putCiphertext: (blob) => { captured = blob; return { cid: require_sha(blob) }; } };
    const iss = issueCredential({ issuer: W.facA, holder: W.alice, appId: 'net-1', attrs: { program: 'BSCS' }, score: 88, storageCluster: local });
    const up = await fetch(A + '/storage', { method: 'POST', body: captured }); assert.equal((await up.json()).cid, iss.secrets.cid);
    assert.ok(await until(async () => (await fetch(`${C}/storage/${iss.secrets.cid}`)).status === 200), 'ciphertext replicated / retrievable from another node');
    const got = Buffer.from(await (await fetch(`${C}/storage/${iss.secrets.cid}`)).arrayBuffer());
    const pkg = JSON.parse(decrypt(got, Buffer.from(iss.secrets.docKey, 'hex')).toString()); assert.equal(pkg.score, 88);
    assert.ok(!got.includes(Buffer.from('BSCS')), 'node only ever holds ciphertext');
    assert.equal((await post(A, '/tx', { tx: iss.tx })).status, 202);
    assert.ok(await until(async () => servers.every((s) => s.node.chain.state.credentials[iss.credId])), 'credential sealed on all nodes');
    assert.equal(new Set(servers.map((s) => s.node.chain.head)).size, 1, 'all nodes agree on the head');

    // verification at a DIFFERENT node than the issuing one
    const pres = presentAtLeast({ holder: W.alice, credId: iss.credId, score: 88, rho: iss.secrets.rho, threshold: 70, nonce: 'net-nonce', nBits: 7 });
    const v = await post(C, '/verify', { presentation: pres, nonce: 'net-nonce', threshold: 70 });
    assert.deepEqual(v.body, { ok: true });
    const bad = await post(C, '/verify', { presentation: pres, nonce: 'other', threshold: 70 });
    assert.equal(bad.body.ok, false);

    // a forged transaction is refused at the door (422) and never gossiped
    const forged = W.alice.signTx(TX.ISSUE_DOC, iss.tx.payload);
    assert.equal((await post(A, '/tx', { tx: forged })).status, 422);
  } finally { for (const s of servers) await s.close(); }
});

import crypto from 'node:crypto';
function require_sha(b) { return crypto.createHash('sha256').update(b).digest('hex'); }

test('liveness: when the in-turn validator is down, another validator takes over after the timeout', async () => {
  const W = world();
  const servers = W.V.map((v) => createServer({ id: v.id, genesis: W.genesis, wallet: v, blockTimeMs: 100, skipTimeoutMs: 400 }));
  for (const s of servers) await s.listen(0);
  servers.forEach((s) => s.setPeers(servers.filter((o) => o !== s).map((o) => o.url)));
  try {
    const inTurn = W.V[1];                            // height 1 in-turn proposer
    await servers.find((s) => s.node.id === inTurn.id).close();     // crash it
    const live = servers.filter((s) => s.node.id !== inTurn.id);
    live.forEach((s) => s.setPeers(live.filter((o) => o !== s).map((o) => o.url)));
    const app = W.alice.signTx(TX.DEGREE_APPLICATION, { appId: 'live-1', program: 'BSCS', dept: 'deptA' });
    await fetch(live[0].url + '/tx', { method: 'POST', body: JSON.stringify({ tx: app }) });
    assert.ok(await until(async () => live.every((s) => s.node.chain.state.applications['live-1']), 10000), 'chain made progress without the crashed validator');
    assert.equal(live[0].node.chain.headBlock.header.skip > 0, true);
  } finally { for (const s of servers) await s.close().catch(() => {}); }
});
