/**
 * Post-quantum identity signatures (PCP-0013) — the twin of
 * `packages/identity/pqsig.go`.
 *
 * Every identity derives an ML-DSA-65 key from its master seed. A `pq_sig`
 * statement in `id.json`, outside the canonical bytes like `kem`, carries the
 * key and is signed by both the Ed25519 and the ML-DSA key; the ML-DSA
 * signature also covers a hash of the document and of its X-Wing key.
 */

import { sha256 } from "@noble/hashes/sha2.js";

import { parseEd25519PublicKey, verifyBytes } from "./crypto/index.js";
import type { Signer } from "./crypto/keys.js";
import { PQ_KEY_PREFIX, PQ_PUBLIC_KEY_SIZE, pqPublicKey, pqSign, pqVerify } from "./crypto/mldsa.js";
import { canonicalDocument, verifyDocument } from "./document.js";
import { fromBase64, rfc3339, toBase64Std, toBase64url, utf8 } from "./encoding.js";
import { PoweurError } from "./errors.js";
import { kemKeyHash, verifiedKEMKey } from "./kem.js";
import type { IdentityDocument, PQStatement } from "./types.js";

export { derivePQSeed, PQ_KEY_PREFIX, PQ_PUBLIC_KEY_SIZE, PQ_SIGNATURE_SIZE, pqPublicKey, pqSign, pqVerify, SEED_INFO_PQ_SIGN } from "./crypto/mldsa.js";

export const PQ_SIG_ALG = "ml-dsa-65";
const PQ_STATEMENT_DOMAIN = "poweur/pq-sig/v1";
export const PQ_CONTEXT_DOCUMENT = "poweur/identity/v1";
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

/** The text form "mldsa65:<base64url>". */
export function formatPQPublicKey(key: Uint8Array): string {
  return PQ_KEY_PREFIX + toBase64url(key);
}

export function parsePQPublicKey(text: string): Uint8Array {
  if (!text.startsWith(PQ_KEY_PREFIX)) throw new PoweurError("invalid_document", "pq public key must start with mldsa65:");
  const raw = fromBase64(text.slice(PQ_KEY_PREFIX.length));
  if (raw.length !== PQ_PUBLIC_KEY_SIZE) throw new PoweurError("invalid_document", `ml-dsa-65 public key must be ${PQ_PUBLIC_KEY_SIZE} bytes`);
  return raw;
}

/** The text both signatures cover (lines joined by `\n`). */
export function pqStatementSigningString(identity: string, st: Omit<PQStatement, "signature" | "pq_signature" | "previous_pq_signature">): string {
  return [PQ_STATEMENT_DOMAIN, identity.toLowerCase(), st.alg, st.public_key, st.created_at, st.document_hash, st.kem_hash ?? ""].join("\n");
}

function documentBinding(doc: IdentityDocument): { document_hash: string; kem_hash?: string } {
  const document_hash = toBase64url(sha256(utf8(canonicalDocument(doc))));
  if (!doc.kem) return { document_hash };
  const kem = verifiedKEMKey(doc);
  if (!kem) throw new PoweurError("invalid_document", "the document's kem statement does not verify");
  return { document_hash, kem_hash: kemKeyHash(kem) };
}

/**
 * Sign a statement over `doc`, which must already carry its final `kem`,
 * with both of `signer`'s keys. `previous` signs too when it holds a
 * different ML-DSA key that is being replaced.
 */
export async function createPQStatement(
  doc: IdentityDocument,
  signer: Signer,
  createdAt: Date = new Date(),
  previous?: Signer,
): Promise<PQStatement> {
  if (!signer.pqPublicKey || !signer.pqSign) throw new PoweurError("invalid_argument", "this signer holds no post-quantum key");
  const body = { alg: PQ_SIG_ALG, public_key: signer.pqPublicKey, created_at: rfc3339(createdAt), ...documentBinding(doc) };
  const text = pqStatementSigningString(doc.identity, body);
  const st: PQStatement = {
    ...body,
    signature: await signer.sign(text, "base64url"),
    pq_signature: toBase64url(await signer.pqSign(utf8(text), PQ_CONTEXT_DOCUMENT)),
  };
  if (previous?.pqSign && previous.pqPublicKey && previous.pqPublicKey !== signer.pqPublicKey) {
    st.previous_pq_signature = toBase64url(await previous.pqSign(utf8(text), PQ_CONTEXT_DOCUMENT));
  }
  return st;
}

/**
 * The document's ML-DSA-65 key when its statement verifies with both keys and
 * binds this document and X-Wing key; `null` when there is none. Throws when
 * one is present but invalid: a contact pinned to a PQ key treats that as a
 * downgrade.
 */
export function verifiedPQKey(doc: IdentityDocument): Uint8Array | null {
  const st = doc.pq_sig;
  if (!st) return null;
  if (st.alg !== PQ_SIG_ALG) throw new PoweurError("invalid_document", `unsupported pq statement algorithm "${st.alg}"`);
  if (typeof st.created_at !== "string" || !RFC3339.test(st.created_at)) {
    throw new PoweurError("invalid_document", "pq statement created_at is not RFC 3339");
  }
  const key = parsePQPublicKey(st.public_key);
  const binding = documentBinding(doc);
  if (st.document_hash !== binding.document_hash) throw new PoweurError("invalid_signature", "pq statement covers a different document");
  if ((st.kem_hash ?? "") !== (binding.kem_hash ?? "")) throw new PoweurError("invalid_signature", "pq statement covers a different kem key");
  const text = utf8(pqStatementSigningString(doc.identity, st));
  let edSig: Uint8Array, pqSig: Uint8Array;
  try {
    edSig = fromBase64(st.signature);
    pqSig = fromBase64(st.pq_signature);
  } catch (cause) {
    throw new PoweurError("invalid_signature", "pq statement signature is malformed", { cause });
  }
  if (edSig.length !== 64 || !verifyBytes(parseEd25519PublicKey(doc.public_key), text, edSig)) {
    throw new PoweurError("invalid_signature", "pq statement ed25519 signature invalid");
  }
  if (!pqVerify(key, text, PQ_CONTEXT_DOCUMENT, pqSig)) throw new PoweurError("invalid_signature", "pq statement ml-dsa signature invalid");
  return key;
}

/** Like {@link verifiedPQKey}, but an invalid statement is simply absent. */
export function pqKeyOf(doc: IdentityDocument): Uint8Array | null {
  try {
    return verifiedPQKey(doc);
  } catch {
    return null;
  }
}

/** The `pinned_pq_sig_key` form of an ML-DSA key: `sha256:<base64url>`. */
export function pqPin(pqPublicKey: Uint8Array): string {
  return `sha256:${toBase64url(sha256(pqPublicKey))}`;
}

/**
 * The ML-DSA pin rule (PCP-0013), twin of Go `CheckContactPQSig`: first seen
 * is pinned, a changed key re-pinned (its relay took it only with the
 * previous key's signature), and a document that loses its valid statement
 * throws `pq_downgrade`. A document built from DNS alone (unsigned) is not
 * judged.
 */
export function checkContactPQSig<C extends { identity: string; pinned_pq_sig_key?: string }>(
  contact: C,
  doc: IdentityDocument,
): { contact: C; change: "unchanged" | "first_seen" | "key_changed" } {
  if (!doc.signature) return { contact, change: "unchanged" };
  const key = pqKeyOf(doc);
  if (!key) {
    if (contact.pinned_pq_sig_key) {
      throw new PoweurError(
        "pq_downgrade",
        `${contact.identity} signed with a post-quantum key before but its identity no longer carries a valid post-quantum signature`,
      );
    }
    return { contact, change: "unchanged" };
  }
  const pin = pqPin(key);
  if (!contact.pinned_pq_sig_key) return { contact: { ...contact, pinned_pq_sig_key: pin }, change: "first_seen" };
  if (contact.pinned_pq_sig_key !== pin) return { contact: { ...contact, pinned_pq_sig_key: pin }, change: "key_changed" };
  return { contact, change: "unchanged" };
}

/** ML-DSA context string for message envelopes (PCP-0013 §6). */
export const PQ_CONTEXT_MESSAGE = "poweur/message/v1";

/**
 * The envelope's `pq_signature`: ML-DSA-65 over the canonical message string,
 * base64 (standard) like `signature`. `undefined` when the signer has no
 * ML-DSA key. The relay drops it while the identity has not published its
 * statement, so signing early costs only bytes.
 */
export async function signEnvelopePQ(signer: Signer, canonical: string): Promise<string | undefined> {
  if (!signer.pqSign || !signer.pqPublicKey) return undefined;
  return toBase64Std(await signer.pqSign(utf8(canonical), PQ_CONTEXT_MESSAGE));
}

/** Check an envelope `pq_signature` against a raw ML-DSA key. */
export function verifyEnvelopePQ(key: Uint8Array, canonical: string, pqSignature: string): boolean {
  let sig: Uint8Array;
  try {
    sig = fromBase64(pqSignature);
  } catch {
    return false;
  }
  return pqVerify(key, utf8(canonical), PQ_CONTEXT_MESSAGE, sig);
}

/**
 * The recipient rule (PCP-0013 §6), twin of Go `CheckEnvelopePQ`: an envelope
 * from a contact with a pinned ML-DSA key needs a `pq_signature` that
 * verifies under the key the sender's current document publishes. Throws
 * `pq_signature_missing`, `pq_downgrade` (no valid statement, or an unsigned
 * DNS-only document) or `invalid_pq_signature`. Unpinned contacts pass.
 */
export function checkEnvelopePQ(
  contact: { identity: string; pinned_pq_sig_key?: string },
  doc: IdentityDocument,
  canonical: string,
  pqSignature: string | undefined,
): void {
  if (!contact.pinned_pq_sig_key) return;
  if (!pqSignature) {
    throw new PoweurError("pq_signature_missing", "envelope has no pq_signature, but the sender's ML-DSA key is pinned");
  }
  const key = doc.signature ? pqKeyOf(doc) : null;
  if (!key) {
    throw new PoweurError(
      "pq_downgrade",
      `${contact.identity} signed with a post-quantum key before but its identity no longer carries a valid post-quantum signature`,
    );
  }
  if (!verifyEnvelopePQ(key, canonical, pqSignature)) {
    throw new PoweurError("invalid_pq_signature", "pq_signature does not verify under the sender's ML-DSA key");
  }
}

/**
 * Twin of Go `AdoptSignedDocument`: a document built from DNS alone is
 * unsigned, so it cannot carry a PCP-0013 statement. The relay's signed copy
 * stands in when it is signed by the key DNS confirmed and any `pq_sig` in it
 * verifies; `null` otherwise.
 */
export function adoptSignedDocument(dnsDoc: IdentityDocument, other: IdentityDocument): IdentityDocument | null {
  if (dnsDoc.signature) return null;
  try {
    verifyDocument(other);
    if (other.identity.toLowerCase() !== dnsDoc.identity.toLowerCase()) return null;
    if (stripPrefix(other.public_key) !== stripPrefix(dnsDoc.public_key)) return null;
    verifiedPQKey(other);
  } catch {
    return null;
  }
  return other;
}

function stripPrefix(key: string): string {
  return key.replace(/^ed25519:/, "");
}
