/**
 * Cryptographic primitives — the TypeScript twin of
 * `apps/cli/internal/crypto/encryption.go`.
 *
 * Ed25519, X25519, HKDF-SHA256 and ChaCha20-Poly1305 come from @noble rather
 * than WebCrypto: WebCrypto's Ed25519/X25519 support is absent on Node 18 and
 * Safari < 17, and this package promises the same behaviour on every runtime.
 * SHA-256 for proof-of-work uses WebCrypto where it exists (it is the hot
 * loop) and falls back to noble.
 */

import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

import {
  concatBytes,
  fromBase64,
  fromUtf8,
  randomBytes,
  toBase64url,
  utf8,
} from "../encoding.js";
import { PoweurError } from "../errors.js";
import { type SealDomain, validateSealDomain } from "./domains.js";
import { SEAL_ALG_V2 as SEAL_ALG_V2_NAME, openSealV2WithDomain, sealV2WithDomain } from "./xwing.js";
import type { Decryptor } from "./keys.js";
import { ENCRYPTION_ALG, type EncryptionMeta } from "../types.js";

export { ENCRYPTION_ALG };

/** HKDF info and AAD prefix — must match Go byte for byte. */
const KDF_INFO = "poweur/msg/v1";
export type { SealDomain };

// ── Ed25519 ──────────────────────────────────────────────────────────────────

export interface SigningKeypair {
  /** 32-byte Ed25519 seed (Go calls the 64-byte seed||public form the "private key"). */
  privateKey: Uint8Array;
  publicKey: Uint8Array;
}

export function generateSigningKeypair(): SigningKeypair {
  const privateKey = ed25519.utils.randomSecretKey();
  return { privateKey, publicKey: ed25519.getPublicKey(privateKey) };
}

/**
 * Accept either the 32-byte seed or Go's 64-byte `seed||public` encoding and
 * return the 32-byte seed noble expects. `~/.poweur/keys/<id>.key` holds the
 * 64-byte form, so CLI parity depends on this.
 */
export function normalizeEd25519Seed(privateKey: Uint8Array): Uint8Array {
  if (privateKey.length === 32) return privateKey;
  if (privateKey.length === 64) return privateKey.subarray(0, 32);
  throw new PoweurError("invalid_argument", `invalid ed25519 private key size ${privateKey.length}`);
}

/** Go's ed25519.PrivateKey wire form: 64 bytes of seed||public. */
export function expandEd25519PrivateKey(privateKey: Uint8Array): Uint8Array {
  const seed = normalizeEd25519Seed(privateKey);
  return concatBytes(seed, ed25519.getPublicKey(seed));
}

export function ed25519PublicKey(privateKey: Uint8Array): Uint8Array {
  return ed25519.getPublicKey(normalizeEd25519Seed(privateKey));
}

export function signBytes(privateKey: Uint8Array, message: Uint8Array): Uint8Array {
  return ed25519.sign(message, normalizeEd25519Seed(privateKey));
}

export function verifyBytes(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  try {
    return ed25519.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

/** Sign a canonical string, returning base64url (no padding). */
export function signCanonical(privateKey: Uint8Array, canonical: string): string {
  return toBase64url(signBytes(privateKey, utf8(canonical)));
}

export function verifyCanonical(
  publicKey: Uint8Array,
  canonical: string,
  signature: string,
): boolean {
  let sig: Uint8Array;
  try {
    sig = fromBase64(signature);
  } catch {
    return false;
  }
  if (sig.length !== 64) return false;
  return verifyBytes(publicKey, utf8(canonical), sig);
}

/** Parse `ed25519:<b64>` or a bare base64 key into 32 raw bytes. */
export function parseEd25519PublicKey(value: string): Uint8Array {
  const raw = fromBase64(value.trim().replace(/^ed25519:/, ""));
  if (raw.length !== 32) {
    throw new PoweurError("invalid_argument", "invalid ed25519 public key length");
  }
  return raw;
}

/** Parse `x25519:<b64>` or a bare base64 key into 32 raw bytes. */
export function parseX25519PublicKey(value: string): Uint8Array {
  const raw = fromBase64(value.trim().replace(/^x25519:/, ""));
  if (raw.length !== 32) {
    throw new PoweurError("invalid_argument", "invalid x25519 public key length");
  }
  return raw;
}

// ── X25519 ───────────────────────────────────────────────────────────────────

export interface EncryptionKeypair {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
}

export function generateEncryptionKeypair(): EncryptionKeypair {
  const privateKey = randomBytes(32);
  return { privateKey, publicKey: x25519.getPublicKey(privateKey) };
}

export function x25519PublicKey(privateKey: Uint8Array): Uint8Array {
  if (privateKey.length !== 32) {
    throw new PoweurError("invalid_argument", "x25519 private key must be 32 bytes");
  }
  return x25519.getPublicKey(privateKey);
}

// ── Sealed message payloads ──────────────────────────────────────────────────

export interface SealedPayload {
  ciphertext: string;
  ephemeralPublicKey: string;
  nonce: string;
}

function deriveKey(shared: Uint8Array, ephemeralPub: Uint8Array, recipientPub: Uint8Array, domain: SealDomain) {
  const salt = concatBytes(ephemeralPub, recipientPub);
  return hkdf(sha256, shared, salt, utf8(domain), 32);
}

function buildAad(ephemeralPub: Uint8Array, recipientPub: Uint8Array, domain: SealDomain, context: Uint8Array) {
  return concatBytes(utf8(domain + "\n"), ephemeralPub, recipientPub, context);
}

/**
 * Seal plaintext for a recipient's X25519 public key: ephemeral ECDH →
 * HKDF-SHA256 → ChaCha20-Poly1305. All outputs are base64url.
 */
export function seal(
  recipientPublicKey: Uint8Array | string,
  plaintext: Uint8Array | string,
): SealedPayload {
  return sealWithDomain(recipientPublicKey, plaintext, KDF_INFO, new Uint8Array());
}

/** Shared construction; drive callers must supply a canonical, nonempty context. */
export function sealWithDomain(
  recipientPublicKey: Uint8Array | string,
  plaintext: Uint8Array | string,
  domain: SealDomain,
  context: Uint8Array,
): SealedPayload {
  validateSealDomain(domain, context);
  const recipientPub =
    typeof recipientPublicKey === "string"
      ? parseX25519PublicKey(recipientPublicKey)
      : recipientPublicKey;
  if (recipientPub.length !== 32) {
    throw new PoweurError("invalid_argument", "recipient public key must be 32 bytes");
  }
  const ephemeralPriv = randomBytes(32);
  const ephemeralPub = x25519.getPublicKey(ephemeralPriv);
  const shared = x25519.getSharedSecret(ephemeralPriv, recipientPub);
  const key = deriveKey(shared, ephemeralPub, recipientPub, domain);
  const nonce = randomBytes(12);
  const aead = chacha20poly1305(key, nonce, buildAad(ephemeralPub, recipientPub, domain, context));
  const message = typeof plaintext === "string" ? utf8(plaintext) : plaintext;
  return {
    ciphertext: toBase64url(aead.encrypt(message)),
    ephemeralPublicKey: toBase64url(ephemeralPub),
    nonce: toBase64url(nonce),
  };
}

/** Open a payload sealed by `seal`, returning raw bytes. */
export function open(recipientPrivateKey: Uint8Array, payload: SealedPayload): Uint8Array {
  return openWithDomain(recipientPrivateKey, payload, KDF_INFO, new Uint8Array());
}

export function openWithDomain(recipientPrivateKey: Uint8Array, payload: SealedPayload, domain: SealDomain, context: Uint8Array): Uint8Array {
  validateSealDomain(domain, context);
  if (recipientPrivateKey.length !== 32) {
    throw new PoweurError("invalid_argument", "recipient private key must be 32 bytes");
  }
  let ephemeralPub: Uint8Array;
  let nonce: Uint8Array;
  let ciphertext: Uint8Array;
  try {
    ephemeralPub = fromBase64(payload.ephemeralPublicKey);
    nonce = fromBase64(payload.nonce);
    ciphertext = fromBase64(payload.ciphertext);
  } catch (cause) {
    throw new PoweurError("decrypt_failed", "malformed encrypted payload", { cause });
  }
  if (ephemeralPub.length !== 32) {
    throw new PoweurError("decrypt_failed", "ephemeral public key must be 32 bytes");
  }
  if (nonce.length !== 12) throw new PoweurError("decrypt_failed", "nonce must be 12 bytes");
  const recipientPub = x25519.getPublicKey(recipientPrivateKey);
  const shared = x25519.getSharedSecret(recipientPrivateKey, ephemeralPub);
  const key = deriveKey(shared, ephemeralPub, recipientPub, domain);
  const aead = chacha20poly1305(key, nonce, buildAad(ephemeralPub, recipientPub, domain, context));
  try {
    return aead.decrypt(ciphertext);
  } catch (cause) {
    throw new PoweurError("decrypt_failed", "message authentication failed", { cause });
  }
}

/** Convenience: seal a UTF-8 string and return the wire-shaped envelope. */
export function encryptMessage(
  recipient: Uint8Array | string | RecipientKeys,
  plaintext: string,
): { payload: string; encryption: EncryptionMeta } {
  // A bare key is X25519 (v1). Keys with an X-Wing key seal v2 (PCP-0012).
  const keys: RecipientKeys = typeof recipient === "string" || recipient instanceof Uint8Array ? { x25519: recipient } : recipient;
  const { alg, payload: sealed } = sealFor(keys, plaintext, KDF_INFO, new Uint8Array());
  return {
    payload: sealed.ciphertext,
    encryption: {
      alg,
      ephemeral_public_key: sealed.ephemeralPublicKey,
      nonce: sealed.nonce,
    },
  };
}

/** The keys a Decryptor opens with: X25519, plus the X-Wing seed when it holds one. */
export interface DecryptionKeys {
  x25519: Uint8Array;
  kem?: Uint8Array;
}

/** Read both keys out of a Decryptor once, for a batch of messages. */
export async function decryptionKeysOf(decryptor: Decryptor): Promise<DecryptionKeys> {
  const x25519 = await decryptor.privateKeyBytes();
  if (!decryptor.kemSeedBytes || !decryptor.kemPublicKey) return { x25519 };
  return { x25519, kem: await decryptor.kemSeedBytes() };
}

/** Convenience: open a wire envelope back into a UTF-8 string. */
export function decryptMessage(
  keys: Uint8Array | DecryptionKeys,
  payload: string,
  encryption: EncryptionMeta,
): string {
  // By algorithm: v1 with the X25519 key, v2 with the X-Wing seed. A v2 seal
  // is never retried as v1.
  const k: DecryptionKeys = keys instanceof Uint8Array ? { x25519: keys } : keys;
  return fromUtf8(
    openSealAny(encryption.alg || ENCRYPTION_ALG, k.x25519, k.kem, {
      ciphertext: payload,
      ephemeralPublicKey: encryption.ephemeral_public_key,
      nonce: encryption.nonce,
    }, KDF_INFO, new Uint8Array()),
  );
}

// ── Hashing ──────────────────────────────────────────────────────────────────

/** SHA-256 over bytes — noble, synchronous, used by the PoW solver. */
export function sha256Bytes(data: Uint8Array): Uint8Array {
  return sha256(data);
}

// ── Master-seed derivation (EPIC-011) ────────────────────────────────────────

export {
  SEED_LEN,
  SEED_INFO_SIGNING,
  SEED_INFO_ENCRYPTION,
  SEED_INFO_VAULT,
  SEED_INFO_KEM,
  newSeed,
  deriveSeedKey,
  deriveSigningKey,
  deriveEncryptionKey,
  deriveVaultKey,
  deriveKEMKey,
  type DerivedKEMKey,
  type DerivedSigningKey,
  type DerivedEncryptionKey,
} from "./seed.js";

// ── Hybrid post-quantum seal (PCP-0012, EPIC-032) ────────────────────────────

export {
  SEAL_ALG_V2,
  XWING_KEY_PREFIX,
  XWING_SEED_SIZE,
  XWING_PUBLIC_KEY_SIZE,
  XWING_CIPHERTEXT_SIZE,
  generateKEMKeypair,
  xwingPublicKey,
  formatXWingPublicKey,
  parseXWingPublicKey,
  sealV2WithDomain,
  openSealV2WithDomain,
  type KEMKeypair,
} from "./xwing.js";

/**
 * Open a payload by its algorithm name: v1 with the X25519 private key, v2
 * with the X-Wing seed. Any other name is refused, and a v2 seal is never
 * retried as v1. Twin of Go `OpenSealAny`.
 */
export function openSealAny(
  alg: string,
  x25519PrivateKey: Uint8Array | undefined,
  kemSeed: Uint8Array | undefined,
  payload: SealedPayload,
  domain: SealDomain,
  context: Uint8Array,
): Uint8Array {
  if (alg === ENCRYPTION_ALG) {
    if (!x25519PrivateKey) throw new PoweurError("decrypt_failed", "no x25519 key to open this seal");
    return openWithDomain(x25519PrivateKey, payload, domain, context);
  }
  if (alg === SEAL_ALG_V2_NAME) {
    if (!kemSeed) throw new PoweurError("decrypt_failed", "no x-wing key to open a post-quantum seal");
    return openSealV2WithDomain(kemSeed, payload, domain, context);
  }
  throw new PoweurError("decrypt_failed", `unsupported seal algorithm "${alg}"`);
}

/** What a sender seals to: the X25519 key and, when advertised, the X-Wing key. */
export interface RecipientKeys {
  x25519?: Uint8Array | string | null;
  kem?: Uint8Array | null;
}

/**
 * Seal v2 when the recipient advertises an X-Wing key, v1 otherwise
 * (PCP-0012 §4 rule 1). Twin of Go `SealFor`.
 */
export function sealFor(
  keys: RecipientKeys,
  plaintext: Uint8Array | string,
  domain: SealDomain,
  context: Uint8Array,
): { alg: string; payload: SealedPayload } {
  if (keys.kem && keys.kem.length === 1216) {
    return { alg: SEAL_ALG_V2_NAME, payload: sealV2WithDomain(keys.kem, plaintext, domain, context) };
  }
  if (!keys.x25519) throw new PoweurError("invalid_argument", "recipient has no usable encryption key");
  return { alg: ENCRYPTION_ALG, payload: sealWithDomain(keys.x25519, plaintext, domain, context) };
}

/** Open by algorithm with a Decryptor (X25519 key, and X-Wing seed when held). */
export async function openWithDecryptor(
  decryptor: Decryptor,
  alg: string,
  payload: SealedPayload,
  domain: SealDomain,
  context: Uint8Array,
): Promise<Uint8Array> {
  if (alg === SEAL_ALG_V2_NAME) {
    if (!decryptor.kemSeedBytes) throw new PoweurError("decrypt_failed", "no x-wing key to open a post-quantum seal");
    return openSealV2WithDomain(await decryptor.kemSeedBytes(), payload, domain, context);
  }
  return openSealAny(alg, await decryptor.privateKeyBytes(), undefined, payload, domain, context);
}

export { derivePQSeed, pqPublicKey, pqSign, pqVerify, PQ_KEY_PREFIX } from "./mldsa.js";
