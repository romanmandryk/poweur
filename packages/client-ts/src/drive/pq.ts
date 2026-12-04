/**
 * Post-quantum drive seals (PCP-0012, EPIC-032 E32-T6); twin of Go
 * `packages/identity/drive/pq.go`.
 *
 * A node key stays a random 32-byte secret. Its post-quantum key is the
 * X-Wing key with seed HKDF(node key, "poweur/drive/node-kem/v1"); X-Wing
 * expands that seed one-way. The node's plain X25519 public key must not be
 * published any more: from it a quantum computer recovers the node key.
 *
 * The wire shape does not change: a sealed field's ephemeral key is 32 bytes
 * for seal v1 and the 1120-byte X-Wing encapsulation for seal v2. Seals go to
 * whichever key the sealer holds: 32 bytes (X25519) means v1, 1216 (X-Wing) v2.
 */
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { openWithDomain, sealWithDomain, type SealedPayload } from "../crypto/index.js";
import type { SealDomain } from "../crypto/domains.js";
import {
  openSealV2WithDomain,
  sealV2WithDomain,
  XWING_CIPHERTEXT_SIZE,
  XWING_PUBLIC_KEY_SIZE,
  XWING_SEED_SIZE,
  xwingPublicKey,
} from "../crypto/xwing.js";
import { fromBase64, stripKeyPrefix, utf8 } from "../encoding.js";
import { kemKeyOf } from "../kem.js";
import { resolveIdentity, type ResolveOptions } from "../resolve.js";
import type { IdentityDocument } from "../types.js";

export const NODE_KEM_SEED_INFO = "poweur/drive/node-kem/v1";

export function nodeKEMSeed(nodeKey: Uint8Array): Uint8Array {
  if (nodeKey.length !== 32) throw new Error("node key must be 32 bytes");
  return hkdf(sha256, nodeKey, undefined, utf8(NODE_KEM_SEED_INFO), XWING_SEED_SIZE);
}

/** What children are sealed to and what shares publish as node_public. */
export function nodeKEMPublic(nodeKey: Uint8Array): Uint8Array {
  return xwingPublicKey(nodeKEMSeed(nodeKey));
}

/** The X25519 private key opens v1 fields; the X-Wing seed opens v2. */
export interface Opener {
  x25519: Uint8Array;
  kem?: Uint8Array | null;
}

export function nodeOpener(nodeKey: Uint8Array): Opener {
  return { x25519: nodeKey, kem: nodeKEMSeed(nodeKey) };
}

export function isPostQuantumSeal(payload: SealedPayload): boolean {
  try {
    return fromBase64(payload.ephemeralPublicKey).length === XWING_CIPHERTEXT_SIZE;
  } catch {
    return false;
  }
}

export function sealTo(publicKey: Uint8Array, plaintext: Uint8Array, domain: SealDomain, context: Uint8Array): SealedPayload {
  if (publicKey.length === XWING_PUBLIC_KEY_SIZE) return sealV2WithDomain(publicKey, plaintext, domain, context);
  if (publicKey.length === 32) return sealWithDomain(publicKey, plaintext, domain, context);
  throw new Error("recipient key must be an X25519 or X-Wing public key");
}

export function openWith(opener: Opener, payload: SealedPayload, domain: SealDomain, context: Uint8Array): Uint8Array {
  if (isPostQuantumSeal(payload)) {
    if (!opener.kem || opener.kem.length !== XWING_SEED_SIZE) throw new Error("post-quantum seal but no X-Wing key to open it");
    return openSealV2WithDomain(opener.kem, payload, domain, context);
  }
  return openWithDomain(opener.x25519, payload, domain, context);
}

/** An identity's X-Wing key when it publishes one, else its X25519 key. */
export function recipientPublic(keys: { x25519: Uint8Array; kem?: Uint8Array | null }): Uint8Array {
  return keys.kem && keys.kem.length === XWING_PUBLIC_KEY_SIZE ? keys.kem : keys.x25519;
}

/**
 * The key a share to this identity is sealed to: its verified X-Wing key when
 * the document carries a valid statement, else its X25519 key.
 */
export function shareKeyOf(document: IdentityDocument): Uint8Array {
  const published = document.encryption_public_key;
  if (!published) throw new Error(`${document.identity} has no published encryption key`);
  const x25519 = fromBase64(stripKeyPrefix(published));
  if (x25519.length !== 32) throw new Error(`${document.identity} has no valid encryption key`);
  return recipientPublic({ x25519, kem: kemKeyOf(document) });
}

/** Resolve an identity and return `shareKeyOf` its document. */
export async function resolveShareKey(member: string, options: ResolveOptions = {}): Promise<Uint8Array> {
  const { document } = await resolveIdentity(member, options);
  return shareKeyOf(document);
}
