/**
 * Credential lifecycle (Figure 3): issuance (steps 1-6) and privacy-preserving verification (steps 7-12).
 *  anchor   c      = H(id || pk_S || a || r)       salted, so low-entropy attributes cannot be brute-forced (Prop. 5)
 *  attrCommit C    = g^score h^rho                  Pedersen, used for zero-knowledge predicates (Prop. 4)
 *  holder binding: the presentation is signed with the holder's key over (credId, nonce, predicate, proof digest)
 */
import { canonical, sha256, randomHex, commitCredential, newDocumentKey, encrypt, verify as sigVerify } from './crypto.js';
import { commit, randomScalar, toHex, fromHex } from './pedersen.js';
import { proveAtLeast, verifyAtLeast } from './zk.js';
import { merkleRoot, verifyMerkleProof } from './merkle.js';
import { hashObject } from './crypto.js';
import { TX, txBody } from './ledger.js';
import { verifyHeaderSignature } from './chain.js';

/** Issuer side. Returns the signed ISSUE_DOC tx and the secrets handed (encrypted) to the holder. */
export function issueCredential({ issuer, holder, appId, attrs, score, storageCluster, credId = 'cred-' + randomHex(8) }) {
  const salt = randomHex(32);
  const rho = randomScalar();
  const anchor = commitCredential({ id: credId, holderPk: holder.publicKey, attrs: { ...attrs, score } }, salt);
  const attrCommit = toHex(commit(BigInt(score), rho));
  const docKey = newDocumentKey();
  const pkg = Buffer.from(JSON.stringify({ credId, attrs, score, salt, rho: toHex(rho), issuer: issuer.id }));
  const blob = encrypt(pkg, docKey);
  const { cid } = storageCluster.putCiphertext(blob);
  const tx = issuer.signTx(TX.ISSUE_DOC, { credId, appId, holder: holder.id, cid, commitment: anchor, attrCommit });
  return { tx, credId, secrets: { docKey: docKey.toString('hex'), salt, rho: toHex(rho), score, attrs, cid } };
}

/** Holder side (steps 8-9). */
export function presentAtLeast({ holder, credId, score, rho, threshold, nonce, nBits = 8 }) {
  const bind = `${credId}|${nonce}|${sha256(holder.publicKey)}`;
  const proof = proveAtLeast({ m: score, r: fromHex(rho), t: threshold, nBits, bind });
  const proofDigest = hashObject(proof);
  const holderSig = holder.sign(canonical({ credId, nonce, threshold, proofDigest }));
  return { credId, nonce, threshold, proof, holderSig };
}

/**
 * Verifier side (steps 10-12). `evidence` comes from a node (Chain.credentialEvidence); `trust` holds the
 * validator keys the verifier knows. Returns {ok, reason}.
 */
export function verifyPresentation({ presentation, evidence, nonce, threshold, trust }) {
  const { record, merkleProof, header, headerSig, issuer } = evidence;
  if (presentation.nonce !== nonce || presentation.threshold !== threshold) return no('nonce/predicate mismatch (replay?)');
  if (presentation.credId !== record.credId) return no('credential id mismatch');
  const proposerPk = trust.validatorKeys[header.proposer];
  if (!proposerPk || !verifyHeaderSignature(header, headerSig, proposerPk)) return no('untrusted header');
  if (!verifyMerkleProof(hashObject(record), merkleProof, header.credRoot)) return no('credential not in published Merkle root');
  if (!issuer || !['faculty', 'admin'].includes(issuer.role)) return no('issuer not authorised');
  if (trust.issuerKeys && trust.issuerKeys[record.issuer] !== issuer.pk) return no('issuer key not trusted');
  if (!sigVerify(canonical(txBody(record.tx)), record.tx.sig, issuer.pk)) return no('issuer signature invalid');
  const bind = `${record.credId}|${nonce}|${sha256(record.holderPk)}`;
  if (String(presentation.proof.t) !== String(threshold)) return no('threshold mismatch');
  if (!verifyAtLeast({ C: fromHex(record.attrCommit), proof: presentation.proof, bind })) return no('zero-knowledge proof invalid');
  const proofDigest = hashObject(presentation.proof);
  if (!sigVerify(canonical({ credId: record.credId, nonce, threshold, proofDigest }), presentation.holderSig, record.holderPk)) return no('holder binding failed');
  return { ok: true };
}
const no = (reason) => ({ ok: false, reason });
