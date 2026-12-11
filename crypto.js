/**
 * Cryptographic primitives (Section 3 of the article), built only on node:crypto.
 *  - SHA-256 hashing                               (Eq. 1)
 *  - RSASSA-PSS (RSA-2048) signatures              (EUF-CMA secure padding, see Prop. 2)
 *  - AES-256-GCM authenticated encryption          (G3 confidentiality)
 *  - Salted hash commitment c = H(id || pk_S || a || r)   (Eq. 4, Prop. 5)
 */
import crypto from 'node:crypto';

export const sha256 = (data) => crypto.createHash('sha256').update(data).digest('hex');
export const randomHex = (bytes = 32) => crypto.randomBytes(bytes).toString('hex');

/** Deterministic JSON (sorted keys) so that every node hashes/signs identical bytes. */
export function canonical(value) {
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'bigint') return JSON.stringify(value.toString());
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value instanceof Map) return canonical(Object.fromEntries([...value.entries()].sort()));
  return '{' + Object.keys(value).sort().filter((k) => value[k] !== undefined)
    .map((k) => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}
export const hashObject = (obj) => sha256(canonical(obj));

// ---------------------------------------------------------------- signatures
export function generateKeyPair() {
  return crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}
const PSS = { padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 };
export function sign(message, privateKeyPem) {
  return crypto.sign('sha256', Buffer.from(message), { key: privateKeyPem, ...PSS }).toString('base64');
}
export function verify(message, signatureB64, publicKeyPem) {
  try {
    return crypto.verify('sha256', Buffer.from(message), { key: publicKeyPem, ...PSS }, Buffer.from(signatureB64, 'base64'));
  } catch { return false; }
}

// ---------------------------------------------------------------- AES-256-GCM
export const newDocumentKey = () => crypto.randomBytes(32);
/** returns Buffer = iv(12) || tag(16) || ciphertext */
export function encrypt(plaintext, key) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]);
}
export function decrypt(blob, key) {
  const iv = blob.subarray(0, 12), tag = blob.subarray(12, 28), ct = blob.subarray(28);
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]); // throws if tampered
}

// ---------------------------------------------------------------- commitments
/** Salted commitment (Eq. 4). `salt` is a 256-bit secret kept OFF-chain. */
export function commitCredential({ id, holderPk, attrs }, saltHex) {
  return sha256('HEC-commit-v1|' + canonical({ id, holderPk, attrs }) + '|' + saltHex);
}
/** The UNSALTED anchor used by the legacy prototype (kept only to demonstrate Prop. 5). */
export const unsaltedAnchor = ({ id, holderPk, attrs }) => sha256(canonical({ id, holderPk, attrs }));
