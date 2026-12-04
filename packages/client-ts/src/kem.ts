/**
 * Post-quantum key statements (PCP-0012 §3) — the twin of
 * `packages/identity/kem.go`.
 *
 * An identity publishes its X-Wing key in `id.json` as a `kem` statement,
 * signed by the document's Ed25519 key and kept outside the document's
 * canonical bytes, so old verifiers never see it. A statement that does not
 * verify is treated as absent: its key is never used.
 */

import { sha256 } from "@noble/hashes/sha2.js";

import { parseEd25519PublicKey, verifyBytes } from "./crypto/index.js";
import type { Signer } from "./crypto/keys.js";
import { formatXWingPublicKey, parseXWingPublicKey, XWING_KEY_PREFIX, XWING_PUBLIC_KEY_SIZE } from "./crypto/xwing.js";
import { fromBase64, rfc3339, toBase64url, utf8 } from "./encoding.js";
import { PoweurError } from "./errors.js";
import type { IdentityDocument, KEMStatement } from "./types.js";

export const KEM_ALG_XWING = "xwing";
const KEM_STATEMENT_DOMAIN = "poweur/kem/v1";
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

/** The text a statement's signature covers (lines joined by `\n`). */
export function kemStatementSigningString(identity: string, st: Pick<KEMStatement, "alg" | "public_key" | "created_at">): string {
  return [KEM_STATEMENT_DOMAIN, identity.toLowerCase(), st.alg, st.public_key, st.created_at].join("\n");
}

/** Build and sign a statement through the Signer seam (browser vault, agents). */
export async function createKEMStatement(
  identity: string,
  kemPublicKey: Uint8Array,
  signer: Signer,
  createdAt: Date = new Date(),
): Promise<KEMStatement> {
  if (kemPublicKey.length !== XWING_PUBLIC_KEY_SIZE) {
    throw new PoweurError("invalid_argument", "x-wing public key must be 1216 bytes");
  }
  const body = { alg: KEM_ALG_XWING, public_key: formatXWingPublicKey(kemPublicKey), created_at: rfc3339(createdAt) };
  const signature = await signer.sign(kemStatementSigningString(identity, body), "base64url");
  return { ...body, signature };
}

/** Verify a statement against the identity and the key that must have signed it. */
export function verifyKEMStatement(identity: string, st: KEMStatement, signingPublicKey: Uint8Array): Uint8Array {
  if (st.alg !== KEM_ALG_XWING) {
    throw new PoweurError("invalid_document", `unsupported kem statement algorithm "${st.alg}"`);
  }
  if (typeof st.created_at !== "string" || !RFC3339.test(st.created_at) || Number.isNaN(Date.parse(st.created_at))) {
    throw new PoweurError("invalid_document", "kem statement created_at is not RFC 3339");
  }
  if (typeof st.public_key !== "string" || !st.public_key.startsWith(XWING_KEY_PREFIX)) {
    throw new PoweurError("invalid_document", "kem statement public_key must start with xwing:");
  }
  let key: Uint8Array;
  try {
    key = parseXWingPublicKey(st.public_key);
  } catch (cause) {
    throw new PoweurError("invalid_document", "kem statement public_key is not an x-wing key", { cause });
  }
  let sig: Uint8Array;
  try {
    sig = fromBase64(st.signature);
  } catch (cause) {
    throw new PoweurError("invalid_signature", "kem statement signature is malformed", { cause });
  }
  if (sig.length !== 64 || !verifyBytes(signingPublicKey, utf8(kemStatementSigningString(identity, st)), sig)) {
    throw new PoweurError("invalid_signature", "kem statement signature invalid");
  }
  return key;
}

/**
 * The document's X-Wing key when its statement is valid; `null` when there
 * is none. Throws when a statement is present but invalid — callers treat
 * that as absent and report it.
 */
export function verifiedKEMKey(doc: IdentityDocument): Uint8Array | null {
  if (!doc.kem) return null;
  return verifyKEMStatement(doc.identity, doc.kem, parseEd25519PublicKey(doc.public_key));
}

/** Like {@link verifiedKEMKey}, but an invalid statement is simply absent. */
export function kemKeyOf(doc: IdentityDocument): Uint8Array | null {
  try {
    return verifiedKEMKey(doc);
  } catch {
    return null;
  }
}

/** DNS commitment: base64url SHA-256 of the raw key (`poweur-kemhash=`). */
export function kemKeyHash(kemPublicKey: Uint8Array): string {
  return toBase64url(sha256(kemPublicKey));
}

/** The `pinned_kem_key` form of an X-Wing key. Twin of Go `KEMPin`. */
export function kemPin(kemPublicKey: Uint8Array): string {
  return `sha256:${kemKeyHash(kemPublicKey)}`;
}

/** What {@link checkContactPQ} did to the contact. */
export type PQPinChange = "unchanged" | "first_seen" | "key_changed";

/**
 * The downgrade rule (PCP-0012 §4), twin of Go `CheckContactPQ`: returns the
 * contact as it should be stored and what changed, or throws `pq_downgrade`
 * when a contact pinned as post-quantum no longer advertises an X-Wing key.
 * A changed X-Wing key is re-pinned: the statement is signed by the identity
 * key, which the signing-key pin already holds to account.
 */
export function checkContactPQ<C extends { identity: string; pq?: boolean; pinned_kem_key?: string }>(
  contact: C,
  kemPublicKey: Uint8Array | null,
): { contact: C; change: PQPinChange } {
  if (!kemPublicKey) {
    if (contact.pq) {
      throw new PoweurError(
        "pq_downgrade",
        `${contact.identity} used post-quantum encryption before but its identity no longer publishes a post-quantum key`,
      );
    }
    return { contact, change: "unchanged" };
  }
  const pin = kemPin(kemPublicKey);
  if (!contact.pq || !contact.pinned_kem_key) return { contact: { ...contact, pq: true, pinned_kem_key: pin }, change: "first_seen" };
  if (contact.pinned_kem_key !== pin) return { contact: { ...contact, pinned_kem_key: pin }, change: "key_changed" };
  return { contact, change: "unchanged" };
}
