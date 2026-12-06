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
  adoptSignedDocument,
  checkContactPQSig,
  checkEnvelopePQ,
  createPQStatement,
  derivePQSeed,
  formatPQPublicKey,
  pqKeyOf,
  pqPublicKey,
  pqSign,
  pqStatementSigningString,
  pqVerify,
  signEnvelopePQ,
  verifiedPQKey,
  verifyEnvelopePQ,
} from "../src/pqsig.js";
import type { IdentityDocument } from "../src/types.js";
import { loadVectors } from "./vectors.js";

interface PQVectorFile {
  document: IdentityDocument;
  pq_seed: string;
  pq_public_key: string;
  signing_bytes: string;
  envelope: { canonical: string; pq_signature: string };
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

describe("hybrid envelope signatures (PCP-0013 §6)", () => {
  const pinned = { identity: file.document.identity, pinned_pq_sig_key: "sha256:x" };

  it("verifies Go's envelope signature", () => {
    const key = verifiedPQKey(file.document)!;
    expect(verifyEnvelopePQ(key, file.envelope.canonical, file.envelope.pq_signature)).toBe(true);
    expect(verifyEnvelopePQ(key, file.envelope.canonical + "x", file.envelope.pq_signature)).toBe(false);
    expect(verifyEnvelopePQ(key, file.envelope.canonical, "not base64!")).toBe(false);
  });

  it("refuses an envelope with only the Ed25519 signature from a pinned sender", () => {
    expect(() => checkEnvelopePQ(pinned, file.document, file.envelope.canonical, undefined)).toThrow(/pq_signature/);
    expect(() => checkEnvelopePQ(pinned, file.document, file.envelope.canonical, file.envelope.pq_signature)).not.toThrow();
    expect(() => checkEnvelopePQ(pinned, file.document, file.envelope.canonical + "x", file.envelope.pq_signature)).toThrow();
    const { pq_sig: _dropped, ...stripped } = file.document;
    expect(() => checkEnvelopePQ(pinned, stripped, file.envelope.canonical, file.envelope.pq_signature)).toThrow(/post-quantum/);
    const dnsOnly = { ...file.document, signature: "" };
    expect(() => checkEnvelopePQ(pinned, dnsOnly, file.envelope.canonical, file.envelope.pq_signature)).toThrow();
    expect(() => checkEnvelopePQ({ identity: "x" }, stripped, "anything", undefined)).not.toThrow();
  });

  it("signs exactly as Go does", async () => {
    const seed = fromBase64(file.pq_seed);
    const signer = { identity: file.document.identity, pqPublicKey: file.pq_public_key, pqSign: async (d: Uint8Array, c: string) => pqSign(seed, d, c) };
    const sig = await signEnvelopePQ(signer as never, file.envelope.canonical);
    expect(sig).toBe(file.envelope.pq_signature);
    expect(await signEnvelopePQ({ identity: "x" } as never, "s")).toBeUndefined();
  });
});

describe("signed copy for a DNS-only answer", () => {
  it("adopts the relay's signed document only under the DNS-confirmed key", () => {
    const dnsDoc = { version: 1, identity: file.document.identity, public_key: file.document.public_key, relay: "relay.test" } as IdentityDocument;
    expect(adoptSignedDocument(dnsDoc, file.document)).toBe(file.document);
    expect(adoptSignedDocument({ ...dnsDoc, public_key: "ed25519:" + "A".repeat(43) }, file.document)).toBeNull();
    expect(adoptSignedDocument(dnsDoc, { ...file.document, relay: "evil.example" })).toBeNull();
    expect(adoptSignedDocument(file.document, file.document)).toBeNull();
  });
});
