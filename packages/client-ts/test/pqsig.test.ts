/**
 * Post-quantum identity statements (PCP-0013, EPIC-032 T11). Go is canonical
 * (`packages/identity/pqsig.go`); the vector file pins the signing bytes,
 * the key derivation and the shapes that must be refused.
 */

import { describe, expect, it } from "vitest";

import { fromBase64, toBase64url } from "../src/encoding.js";
import { identityKeysFromSeed, signerFor } from "../src/crypto/keys.js";
import { signDocumentWithKey, newDocument } from "../src/document.js";
import {
  checkContactPQSig,
  createPQStatement,
  derivePQSeed,
  formatPQPublicKey,
  pqKeyOf,
  pqPublicKey,
  pqSign,
  pqStatementSigningString,
  pqVerify,
  verifiedPQKey,
} from "../src/pqsig.js";
import type { IdentityDocument } from "../src/types.js";
import { loadVectors } from "./vectors.js";

interface PQVectorFile {
  document: IdentityDocument;
  pq_seed: string;
  pq_public_key: string;
  signing_bytes: string;
  invalid: { name: string; document: IdentityDocument }[];
}

const file = loadVectors<PQVectorFile>("pq-statements");

describe("pq statements — Go conformance", () => {
  it("derives the published key from the seed", () => {
    expect(formatPQPublicKey(pqPublicKey(fromBase64(file.pq_seed)))).toBe(file.pq_public_key);
    expect(toBase64url(derivePQSeed(new Uint8Array(32).fill(9)))).toBe(toBase64url(fromBase64(file.pq_seed)));
  });

  it("signs the same bytes as Go and verifies Go's statement", () => {
    expect(pqStatementSigningString(file.document.identity, file.document.pq_sig!)).toBe(file.signing_bytes);
    expect(formatPQPublicKey(verifiedPQKey(file.document)!)).toBe(file.pq_public_key);
  });

  it("produces Go's exact ML-DSA signature (deterministic signing)", () => {
    const sig = pqSign(fromBase64(file.pq_seed), new TextEncoder().encode(file.signing_bytes), "poweur/identity/v1");
    expect(toBase64url(sig)).toBe(file.document.pq_sig!.pq_signature);
  });

  for (const bad of file.invalid) {
    it(`refuses: ${bad.name}`, () => {
      expect(() => verifiedPQKey(bad.document)).toThrow();
      expect(pqKeyOf(bad.document)).toBeNull();
    });
  }
});

describe("pq statements — TS signing", () => {
  it("creates a statement Go-shaped verifiers accept, and binds the document", async () => {
    const seed = new Uint8Array(32).fill(3);
    const keys = identityKeysFromSeed("carol.poweur.net", seed);
    const { signer } = signerFor(keys);
    const doc = signDocumentWithKey(newDocument({ identity: "carol.poweur.net", publicKey: signer.publicKey, relay: "relay.example", updatedAt: "2026-12-06T00:00:00Z" }), keys.signingPrivateKey);
    const pqSeed = derivePQSeed(seed);
    expect(signer.pqPublicKey).toBe(formatPQPublicKey(pqPublicKey(pqSeed)));
    const withPQ = { ...doc, pq_sig: await createPQStatement(doc, signer) };
    expect(verifiedPQKey(withPQ)).toEqual(pqPublicKey(pqSeed));
    expect(() => verifiedPQKey({ ...withPQ, relay: "evil.example" })).toThrow("different document");
    const sig = pqSign(pqSeed, new Uint8Array([1]), "ctx");
    expect(pqVerify(pqPublicKey(pqSeed), new Uint8Array([1]), "ctx", sig)).toBe(true);
    expect(pqVerify(pqPublicKey(pqSeed), new Uint8Array([1]), "other", sig)).toBe(false);
  });
});

describe("pq signature pins (PCP-0013)", () => {
  it("pins, keeps, and refuses a downgrade; DNS-only documents are not judged", () => {
    const first = checkContactPQSig({ identity: "alice.poweur.net" }, file.document);
    expect(first.change).toBe("first_seen");
    expect(checkContactPQSig(first.contact, file.document).change).toBe("unchanged");
    const { pq_sig: _gone, ...stripped } = file.document;
    expect(() => checkContactPQSig(first.contact, stripped)).toThrow("no longer carries");
    expect(() => checkContactPQSig(first.contact, file.invalid[0]!.document)).toThrow("no longer carries");
    const { signature: _s, ...dnsOnly } = stripped;
    expect(checkContactPQSig(first.contact, dnsOnly as IdentityDocument).change).toBe("unchanged");
  });
});
