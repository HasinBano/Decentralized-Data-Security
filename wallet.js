/** Client-side key custody. Private keys NEVER leave the wallet (the legacy prototype stored them in MongoDB). */
import crypto from 'node:crypto';
import fs from 'node:fs';
import { generateKeyPair, sign, canonical } from './crypto.js';
import { txBody } from './ledger.js';

export class Wallet {
  constructor(id, role, dept = null, keys = generateKeyPair()) { this.id = id; this.role = role; this.dept = dept; this.publicKey = keys.publicKey; this.#sk = keys.privateKey; }
  #sk;
  get registryEntry() { return { id: this.id, role: this.role, pk: this.publicKey, dept: this.dept }; }
  signTx(type, payload, ts = Date.now()) {
    const tx = { id: crypto.randomUUID(), type, sender: this.id, payload, ts };
    tx.sig = sign(canonical(txBody(tx)), this.#sk);
    return tx;
  }
  sign(message) { return sign(message, this.#sk); }
  /** Raw private key export is only for validator nodes that must sign blocks. */
  get validatorSigningKey() { return this.#sk; }
  save(file) { fs.writeFileSync(file, JSON.stringify({ id: this.id, role: this.role, dept: this.dept, publicKey: this.publicKey, privateKey: this.#sk }), { mode: 0o600 }); }
  static load(file) { const j = JSON.parse(fs.readFileSync(file, 'utf8')); return new Wallet(j.id, j.role, j.dept, { publicKey: j.publicKey, privateKey: j.privateKey }); }
}
