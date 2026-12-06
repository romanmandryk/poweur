/**
 * Hybrid post-quantum seal, PCP-0012 — the TypeScript twin of
 * `packages/identity/xwing.go` and `seal_v2.go`.
 *
 * X-Wing (draft-connolly-cfrg-xwing-kem-11: ML-KEM-768 + X25519 under
 * SHA3-256) is `ml_kem768_x25519` from @noble/post-quantum, checked against
 * the draft's vectors in `test/xwing.test.ts`. The seal around it is v1's
 * HKDF-SHA256 + ChaCha20-Poly1305, with the algorithm name bound into both
 * the key derivation and the AAD.
 *
 * A v2 payload has v1's three fields: `ephemeralPublicKey` carries the
 * 1120-byte X-Wing encapsulation, so relays, envelope signatures and sealed
 * documents carry it unchanged.
 */

import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";

import { concatBytes, fromBase64, randomBytes, toBase64url, utf8 } from "../encoding.js";
import { PoweurError } from "../errors.js";
import { type SealDomain, validateSealDomain } from "./domains.js";
import type { SealedPayload } from "./index.js";

/** Seal v2 algorithm name, as carried in `encryption.alg`. */
export const SEAL_ALG_V2 = "xwing-chacha20-poly1305";
/** Text prefix for an X-Wing public key, like `x25519:`. */
export const XWING_KEY_PREFIX = "xwing:";

export const XWING_SEED_SIZE = 32;
export const XWING_PUBLIC_KEY_SIZE = 1216;
export const XWING_CIPHERTEXT_SIZE = 1120;

const xwing = ml_kem768_x25519;

export interface KEMKeypair {
  /** The 32-byte X-Wing seed: the private key. */
  seed: Uint8Array;
  /** The 1216-byte X-Wing public key. */
  publicKey: Uint8Array;
}

export function generateKEMKeypair(): KEMKeypair {
  const seed = randomBytes(XWING_SEED_SIZE);
  return { seed, publicKey: xwingPublicKey(seed) };
}

/** Public key for an X-Wing seed (the draft's GenerateKeyPairDerand). */
export function xwingPublicKey(seed: Uint8Array): Uint8Array {
  if (seed.length !== XWING_SEED_SIZE) {
    throw new PoweurError("invalid_argument", "x-wing seed must be 32 bytes");
  }
  return xwing.getPublicKey(seed);
}

export function formatXWingPublicKey(publicKey: Uint8Array): string {
  return XWING_KEY_PREFIX + toBase64url(publicKey);
}

/** Parse `xwing:<b64>` or the bare base64 into the 1216 raw bytes. */
export function parseXWingPublicKey(value: string): Uint8Array {
  let raw: Uint8Array;
  try {
    raw = fromBase64(value.trim().replace(/^xwing:/, ""));
  } catch (cause) {
    throw new PoweurError("invalid_argument", "invalid x-wing public key encoding", { cause });
  }
  if (raw.length !== XWING_PUBLIC_KEY_SIZE) {
    throw new PoweurError("invalid_argument", "x-wing public key must be 1216 bytes");
  }
  // Encapsulating runs FIPS 203's modulus check on the ML-KEM half.
  try {
    xwing.encapsulate(raw);
  } catch (cause) {
    throw new PoweurError("invalid_argument", "invalid x-wing public key: ML-KEM half", { cause });
  }
  return raw;
}

function toKey(recipientPublicKey: Uint8Array | string): Uint8Array {
  const pk = typeof recipientPublicKey === "string" ? parseXWingPublicKey(recipientPublicKey) : recipientPublicKey;
  if (pk.length !== XWING_PUBLIC_KEY_SIZE) {
    throw new PoweurError("invalid_argument", "recipient x-wing public key must be 1216 bytes");
  }
  return pk;
}

function transcript(enc: Uint8Array, recipientPub: Uint8Array): Uint8Array {
  return sha256(concatBytes(enc, recipientPub));
}

function aead(ss: Uint8Array, th: Uint8Array, nonce: Uint8Array, domain: SealDomain, context: Uint8Array) {
  const key = hkdf(sha256, ss, th, utf8(`${SEAL_ALG_V2}\n${domain}`), 32);
  return chacha20poly1305(key, nonce, concatBytes(utf8(`${SEAL_ALG_V2}\n${domain}\n`), th, context));
}

/**
 * Seal with fixed randomness. Exists for the cross-language vectors
 * (`eseed` is the draft's EncapsulateDerand input); it is not re-exported
 * from the package — production code calls {@link sealV2WithDomain}.
 */
export function sealV2WithRandomness(
  recipientPublicKey: Uint8Array | string,
  plaintext: Uint8Array | string,
  domain: SealDomain,
  context: Uint8Array,
  eseed: Uint8Array | undefined,
  nonce: Uint8Array,
): SealedPayload {
  validateSealDomain(domain, context);
  const pk = toKey(recipientPublicKey);
  if (nonce.length !== 12) throw new PoweurError("invalid_argument", "nonce must be 12 bytes");
  const { cipherText: enc, sharedSecret: ss } = eseed ? xwing.encapsulate(pk, eseed) : xwing.encapsulate(pk);
  const message = typeof plaintext === "string" ? utf8(plaintext) : plaintext;
  return {
    ciphertext: toBase64url(aead(ss, transcript(enc, pk), nonce, domain, context).encrypt(message)),
    ephemeralPublicKey: toBase64url(enc),
    nonce: toBase64url(nonce),
  };
}

/** Seal for a recipient's X-Wing public key. Domains and context rules are v1's. */
export function sealV2WithDomain(
  recipientPublicKey: Uint8Array | string,
  plaintext: Uint8Array | string,
  domain: SealDomain,
  context: Uint8Array,
): SealedPayload {
  return sealV2WithRandomness(recipientPublicKey, plaintext, domain, context, undefined, randomBytes(12));
}

/** Open a v2 payload with the recipient's 32-byte X-Wing seed. */
export function openSealV2WithDomain(
  recipientSeed: Uint8Array,
  payload: SealedPayload,
  domain: SealDomain,
  context: Uint8Array,
): Uint8Array {
  validateSealDomain(domain, context);
  const recipientPub = xwingPublicKey(recipientSeed);
  let enc: Uint8Array;
  let nonce: Uint8Array;
  let ciphertext: Uint8Array;
  try {
    enc = fromBase64(payload.ephemeralPublicKey);
    nonce = fromBase64(payload.nonce);
    ciphertext = fromBase64(payload.ciphertext);
  } catch (cause) {
    throw new PoweurError("decrypt_failed", "malformed encrypted payload", { cause });
  }
  if (enc.length !== XWING_CIPHERTEXT_SIZE) {
    throw new PoweurError("decrypt_failed", "x-wing encapsulation must be 1120 bytes");
  }
  if (nonce.length !== 12) throw new PoweurError("decrypt_failed", "nonce must be 12 bytes");
  let ss: Uint8Array;
  try {
    ss = xwing.decapsulate(enc, recipientSeed);
  } catch (cause) {
    throw new PoweurError("decrypt_failed", "x-wing decapsulation failed", { cause });
  }
  try {
    return aead(ss, transcript(enc, recipientPub), nonce, domain, context).decrypt(ciphertext);
  } catch (cause) {
    throw new PoweurError("decrypt_failed", "message authentication failed", { cause });
  }
}
