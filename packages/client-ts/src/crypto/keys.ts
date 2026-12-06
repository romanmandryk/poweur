/**
 * The key-custody seam. Nothing above this file ever sees a raw private key:
 * callers hand the SDK a `Signer`, and a passkey-gated browser key, an
 * OS-keychain key and an unattended agent key on disk all drive the same
 * code paths.
 */

import { randomBytes, toBase64Std, toBase64url, utf8 } from "../encoding.js";
import { PoweurError } from "../errors.js";
import {
  ed25519PublicKey,
  generateEncryptionKeypair,
  generateSigningKeypair,
  signBytes,
  x25519PublicKey,
} from "./index.js";
// Imported from the leaf module, not ./index.js, to keep this file acyclic.
import { derivePQSeed, PQ_KEY_PREFIX, pqPublicKey, pqSign } from "./mldsa.js";
import { deriveEncryptionKey, deriveKEMKey, deriveSigningKey, newSeed } from "./seed.js";
import { XWING_SEED_SIZE, formatXWingPublicKey, xwingPublicKey } from "./xwing.js";

/** Which base64 flavour a signature is rendered in. */
export type SignatureEncoding = "base64url" | "base64std";

/**
 * Signs canonical strings with an identity's (or session's) Ed25519 key.
 *
 * `encoding` exists because the Go CLI emits standard base64 for message,
 * ack and admin-envelope signatures but base64url for identity documents and
 * grants. The relay accepts either; the parameter keeps byte-for-byte parity
 * with the CLI's output where tests compare it.
 */
export interface Signer {
  /** "alice.poweur.net" */
  readonly identity: string;
  /** "ed25519:<base64url>" */
  readonly publicKey: string;
  sign(canonical: string, encoding?: SignatureEncoding): Promise<string>;
  /**
   * Sign raw bytes. Drive manifests are length-prefixed binary, so the UTF-8
   * `sign` path cannot cover them. Absent on signers that only hold a string API.
   */
  signBytes?(data: Uint8Array): Promise<Uint8Array>;
  /** "mldsa65:<base64url>": the ML-DSA-65 key (PCP-0013), when this signer holds one. */
  readonly pqPublicKey?: string;
  /** ML-DSA-65 signature over `data` under the context string `context`. */
  pqSign?(data: Uint8Array, context: string): Promise<Uint8Array>;
}

/** Decrypts inbound payloads with an identity's X25519 key and, when it has one, its X-Wing key. */
export interface Decryptor {
  readonly encryptionPublicKey: string;
  /** Raw 32-byte X25519 private key, handed only to the crypto layer. */
  privateKeyBytes(): Promise<Uint8Array>;
  /** "xwing:<base64url>": the post-quantum key (PCP-0012), when this decryptor holds one. */
  readonly kemPublicKey?: string;
  /** The 32-byte X-Wing seed, handed only to the crypto layer. */
  kemSeedBytes?(): Promise<Uint8Array>;
}

/** Persisted key material for one identity. */
export interface StoredIdentityKeys {
  identity: string;
  /** Ed25519 signing key: 32-byte seed or Go's 64-byte seed||public. */
  signingPrivateKey: Uint8Array;
  /** X25519 encryption key, 32 bytes. Absent for identities without one. */
  encryptionPrivateKey?: Uint8Array;
  /**
   * X-Wing seed, 32 bytes (PCP-0012): derived from the master seed
   * (`poweur/v1/kem`), or random for identities created before seeds.
   */
  kemSeed?: Uint8Array;
  /**
   * ML-DSA-65 seed, 32 bytes (PCP-0013): derived from the master seed
   * (`poweur/v1/pq-sign`), or random for identities created before seeds.
   */
  pqSeed?: Uint8Array;
}

/**
 * Where key material lives. The browser implementation wraps keys with a
 * passkey PRF; the Node implementation is `~/.poweur/keys`, the same
 * directory the Go CLI uses.
 */
export interface KeyStore {
  list(): Promise<string[]>;
  load(identity: string): Promise<StoredIdentityKeys | null>;
  save(keys: StoredIdentityKeys): Promise<void>;
  remove(identity: string): Promise<void>;
}

/** A Signer backed by in-process key bytes. */
export class LocalSigner implements Signer {
  readonly identity: string;
  readonly publicKey: string;
  readonly pqPublicKey?: string;
  readonly #privateKey: Uint8Array;
  readonly #pqSeed: Uint8Array | undefined;

  constructor(identity: string, privateKey: Uint8Array, pqSeed?: Uint8Array) {
    this.identity = identity;
    this.#privateKey = privateKey;
    this.publicKey = `ed25519:${toBase64url(ed25519PublicKey(privateKey))}`;
    if (pqSeed) {
      this.#pqSeed = pqSeed;
      this.pqPublicKey = PQ_KEY_PREFIX + toBase64url(pqPublicKey(pqSeed));
    }
  }

  async pqSign(data: Uint8Array, context: string): Promise<Uint8Array> {
    if (!this.#pqSeed) throw new PoweurError("not_found", "this identity has no post-quantum signing key");
    return pqSign(this.#pqSeed, data, context);
  }

  async sign(canonical: string, encoding: SignatureEncoding = "base64url"): Promise<string> {
    const signature = signBytes(this.#privateKey, utf8(canonical));
    return encoding === "base64std" ? toBase64Std(signature) : toBase64url(signature);
  }

  async signBytes(data: Uint8Array): Promise<Uint8Array> {
    return signBytes(this.#privateKey, data);
  }

  /** Raw key access, for the session manager that must persist it. */
  privateKeyBytes(): Uint8Array {
    return this.#privateKey;
  }
}

/** A Decryptor backed by in-process key bytes. */
export class LocalDecryptor implements Decryptor {
  readonly encryptionPublicKey: string;
  readonly kemPublicKey?: string;
  readonly #privateKey: Uint8Array;
  readonly #kemSeed: Uint8Array | undefined;

  constructor(privateKey: Uint8Array, kemSeed?: Uint8Array) {
    this.#privateKey = privateKey;
    this.encryptionPublicKey = `x25519:${toBase64url(x25519PublicKey(privateKey))}`;
    if (kemSeed) {
      this.#kemSeed = kemSeed;
      this.kemPublicKey = formatXWingPublicKey(xwingPublicKey(kemSeed));
    }
  }

  async privateKeyBytes(): Promise<Uint8Array> {
    return this.#privateKey;
  }

  async kemSeedBytes(): Promise<Uint8Array> {
    if (!this.#kemSeed) throw new PoweurError("not_found", "this identity has no post-quantum key");
    return this.#kemSeed;
  }
}

/** Volatile KeyStore — the default for tests and ephemeral agents. */
export class MemoryKeyStore implements KeyStore {
  readonly #keys = new Map<string, StoredIdentityKeys>();

  async list(): Promise<string[]> {
    return [...this.#keys.keys()].sort();
  }

  async load(identity: string): Promise<StoredIdentityKeys | null> {
    return this.#keys.get(identity) ?? null;
  }

  async save(keys: StoredIdentityKeys): Promise<void> {
    this.#keys.set(keys.identity, keys);
  }

  async remove(identity: string): Promise<void> {
    this.#keys.delete(identity);
  }
}

/** Fresh keys for a new identity, derived from a new seed the caller must keep. */
export function generateSeedIdentity(identity: string): { keys: StoredIdentityKeys; seed: Uint8Array } {
  const seed = newSeed();
  return { keys: identityKeysFromSeed(identity, seed), seed };
}

/** Fresh keys for a new identity (seed-derived; use `generateSeedIdentity` to get the seed too). */
export function generateIdentityKeys(identity: string): StoredIdentityKeys {
  return generateSeedIdentity(identity).keys;
}

/**
 * Reconstruct an identity's keys from its master seed (EPIC-011 E11-T1).
 *
 * This is the recovery path: given the 32 bytes behind a recovery kit or a
 * keystore entry, the identity is whole again — no relay call, no network,
 * nothing else to remember. Derivation is pinned to Go by
 * `test/seed.test.ts`.
 */
export function identityKeysFromSeed(identity: string, seed: Uint8Array): StoredIdentityKeys {
  return {
    identity,
    signingPrivateKey: deriveSigningKey(seed).privateKey,
    encryptionPrivateKey: deriveEncryptionKey(seed).privateKey,
    kemSeed: deriveKEMKey(seed).seed,
    pqSeed: derivePQSeed(seed),
  };
}

/** Build the Signer/Decryptor pair for stored key material. */
export function signerFor(keys: StoredIdentityKeys): {
  signer: LocalSigner;
  decryptor: LocalDecryptor | null;
} {
  return {
    signer: new LocalSigner(keys.identity, keys.signingPrivateKey, keys.pqSeed),
    decryptor: keys.encryptionPrivateKey ? new LocalDecryptor(keys.encryptionPrivateKey, keys.kemSeed) : null,
  };
}

export function requireKeys(keys: StoredIdentityKeys | null, identity: string): StoredIdentityKeys {
  if (!keys) {
    throw new PoweurError("not_found", `no keys stored for ${identity}`);
  }
  return keys;
}

/**
 * Give keys an X-Wing seed if they have none: identities created before
 * PCP-0012 without a master seed get a random one (PCP-0012 §3). `created`
 * tells the caller to persist the result.
 */
export function withKEMSeed(keys: StoredIdentityKeys): { keys: StoredIdentityKeys; created: boolean } {
  if (keys.kemSeed) {
    if (keys.kemSeed.length !== XWING_SEED_SIZE) {
      throw new PoweurError("invalid_argument", "x-wing seed must be 32 bytes");
    }
    return { keys, created: false };
  }
  const kemSeed = randomBytes(XWING_SEED_SIZE);
  return { keys: { ...keys, kemSeed }, created: true };
}
