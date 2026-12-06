/**
 * ML-DSA-65 primitives (FIPS 204) for post-quantum identity signatures
 * (PCP-0013). Twin of the primitive half of `packages/identity/pqsig.go`.
 */

import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

export const SEED_INFO_PQ_SIGN = "poweur/v1/pq-sign";
export const PQ_KEY_PREFIX = "mldsa65:";
export const PQ_PUBLIC_KEY_SIZE = 1952;
export const PQ_SIGNATURE_SIZE = 3309;

const enc = new TextEncoder();

/** HKDF(seed, "poweur/v1/pq-sign"): the identity's ML-DSA-65 seed. */
export function derivePQSeed(masterSeed: Uint8Array): Uint8Array {
  if (masterSeed.length !== 32) throw new Error("master seed must be 32 bytes");
  return hkdf(sha256, masterSeed, undefined, enc.encode(SEED_INFO_PQ_SIGN), 32);
}

/** The raw ML-DSA-65 public key for a 32-byte seed. */
export function pqPublicKey(pqSeed: Uint8Array): Uint8Array {
  return ml_dsa65.keygen(pqSeed).publicKey;
}

/** Deterministic ML-DSA-65 signature under the context string `context`. */
export function pqSign(pqSeed: Uint8Array, message: Uint8Array, context: string): Uint8Array {
  return ml_dsa65.sign(message, ml_dsa65.keygen(pqSeed).secretKey, { context: enc.encode(context), extraEntropy: false });
}

export function pqVerify(publicKey: Uint8Array, message: Uint8Array, context: string, signature: Uint8Array): boolean {
  if (publicKey.length !== PQ_PUBLIC_KEY_SIZE || signature.length !== PQ_SIGNATURE_SIZE) return false;
  try {
    return ml_dsa65.verify(signature, message, publicKey, { context: enc.encode(context) });
  } catch {
    return false;
  }
}
