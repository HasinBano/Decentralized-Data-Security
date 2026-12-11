/**
 * HTTP transport for a department node (no external dependencies).
 *   node src/server.js --id nodeA --port 9001 --genesis network/genesis.json --wallet network/wallets/nodeA.json \
 *        --peers http://127.0.0.1:9002,http://127.0.0.1:9003 --data data/nodeA
 * Security notes: all state-changing endpoints take SIGNED objects (transactions/blocks) that are validated
 * by the same rules as consensus; private keys never transit the API; storage endpoints accept ciphertext only.
 */
import http from 'node:http';
import fs from 'node:fs';
import { Node } from './node.js';
import { Wallet } from './wallet.js';
import { StorageNode, replicationFactor } from './storage.js';
import { verifyPresentation } from './credentials.js';
import { sha256 } from './crypto.js';

const MAX_BODY = 8 * 1024 * 1024;
const readBody = (req) => new Promise((res, rej) => {
  const chunks = []; let n = 0;
  req.on('data', (c) => { n += c.length; if (n > MAX_BODY) { rej(new Error('body too large')); req.destroy(); } else chunks.push(c); });
  req.on('end', () => res(Buffer.concat(chunks))); req.on('error', rej);
});
const json = (res, code, obj) => { const b = JSON.stringify(obj); res.writeHead(code, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(b) }); res.end(b); };

export function createServer({ id, genesis, wallet = null, peers = [], dataDir = null, blockTimeMs = 500, skipTimeoutMs = 3000 }) {
  const node = new Node({ id, wallet, genesis, skipTimeoutMs });
  const store = new StorageNode(id, dataDir ? dataDir + '/objects' : null);
  const trust = { validatorKeys: Object.fromEntries(genesis.registry.filter((u) => u.role === 'validator').map((u) => [u.id, u.pk])) };
  const post = (url, path, body) => fetch(url + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }).catch(() => null);
  const gossip = (path, body) => peers.forEach((p) => post(p, path, body));

  async function sync(peerUrl) {
    try {
      const r = await fetch(`${peerUrl}/blocks?from=1`); const { blocks } = await r.json();
      for (const b of blocks) node.receiveBlock(b);
    } catch { /* peer unreachable */ }
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://x'); const route = `${req.method} ${url.pathname}`;
      if (route === 'GET /health') return json(res, 200, { id, height: node.chain.height, head: node.chain.head, mempool: node.mempool.size });
      if (route === 'GET /blocks') return json(res, 200, { blocks: node.blocksFrom(Number(url.searchParams.get('from') ?? 1)) });
      if (route === 'POST /tx') {
        const { tx } = JSON.parse(await readBody(req)); const r = node.submitTx(tx);
        if (r.ok && !r.known) gossip('/tx', { tx });
        return json(res, r.ok ? 202 : 422, r);
      }
      if (route === 'POST /block') {
        const { block, from } = JSON.parse(await readBody(req)); let r = node.receiveBlock(block);
        if (!r.ok && r.reason === 'unknown parent' && from) { await sync(from); r = node.receiveBlock(block); }
        if (r.ok && !r.known) gossip('/block', { block, from: self.url });
        return json(res, r.ok ? 200 : 422, r);
      }
      if (route === 'GET /credential') return json(res, 200, node.chain.credentialEvidence(url.searchParams.get('id')) ?? { error: 'not found' });
      if (route === 'POST /verify') {
        const { presentation, nonce, threshold } = JSON.parse(await readBody(req));
        const evidence = node.chain.credentialEvidence(presentation?.credId);
        if (!evidence) return json(res, 404, { ok: false, reason: 'unknown credential' });
        return json(res, 200, verifyPresentation({ presentation, evidence, nonce, threshold, trust }));
      }
      if (req.method === 'POST' && url.pathname === '/storage') {                      // ciphertext only
        const blob = await readBody(req); const cid = sha256(blob); store.put(cid, blob);
        const R = replicationFactor(peers.length + 1);
        peers.slice(0, R - 1).forEach((p) => fetch(`${p}/storage/replica`, { method: 'POST', body: blob }).catch(() => null));
        return json(res, 201, { cid });
      }
      if (req.method === 'POST' && url.pathname === '/storage/replica') { const blob = await readBody(req); store.put(sha256(blob), blob); return json(res, 201, { ok: true }); }
      if (req.method === 'GET' && url.pathname.startsWith('/storage/')) {
        const cid = url.pathname.split('/')[2]; let b = /^[0-9a-f]{64}$/.test(cid) ? store.get(cid) : null;
        for (const p of peers) { if (b) break; try { const r = await fetch(`${p}/storage/${cid}?local=1`); if (r.ok) { const x = Buffer.from(await r.arrayBuffer()); if (sha256(x) === cid) b = x; } } catch { /* next */ } }
        if (!b) return json(res, 404, { error: 'not found' });
        res.writeHead(200, { 'content-type': 'application/octet-stream' }); return res.end(b);
      }
      json(res, 404, { error: 'no such route' });
    } catch (e) { json(res, 400, { error: String(e.message ?? e) }); }
  });

  const self = { url: null, node, server, store };
  const timer = wallet ? setInterval(() => { const b = node.tryMine(); if (b) gossip('/block', { block: b, from: self.url }); }, blockTimeMs) : null;
  self.listen = (port = 0) => new Promise((resolve) => server.listen(port, '127.0.0.1', () => { self.url = `http://127.0.0.1:${server.address().port}`; resolve(self); }));
  self.close = () => { if (timer) clearInterval(timer); return new Promise((r) => { server.close(() => r()); server.closeAllConnections?.(); }); };
  self.setPeers = (list) => { peers = list; };
  self.sync = () => Promise.all(peers.map(sync));
  return self;
}

// ----------------------------------------------------------------------------- CLI
if (import.meta.url === `file://${process.argv[1]}`) {
  const arg = (k, d) => { const i = process.argv.indexOf('--' + k); return i > -1 ? process.argv[i + 1] : d; };
  const genesis = JSON.parse(fs.readFileSync(arg('genesis', 'network/genesis.json'), 'utf8'));
  const wallet = Wallet.load(arg('wallet'));
  const s = createServer({ id: wallet.id, genesis, wallet, peers: (arg('peers', '') || '').split(',').filter(Boolean), dataDir: arg('data', null),
    blockTimeMs: Number(arg('block-ms', 1000)) });
  s.listen(Number(arg('port', 9001))).then(async () => { console.log(`${wallet.id} listening on ${s.url}`); await s.sync(); });
}
