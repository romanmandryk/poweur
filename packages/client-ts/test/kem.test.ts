/**
 * Post-quantum key statements (PCP-0012 §3, EPIC-032 E32-T3).
 *
 * Go is canonical (`packages/identity/kem.go`): the vector file pins the
 * signing bytes, the hash and every invalid shape, so a change on one side
 * turns CI red. The rest covers what only TS has: the Signer seam, the
 * resolver's DNS commitment and the file keystore's `.kem` / `.seed` order.
 */

import { mkdtempSync, readFileSync, existsSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { generateKEMKeypair, parseEd25519PublicKey, xwingPublicKey } from "../src/crypto/index.js";
import { identityKeysFromSeed, signerFor, withKEMSeed } from "../src/crypto/keys.js";
import { deriveKEMKey, newSeed, SEED_INFO_KEM } from "../src/crypto/seed.js";
import { signDocumentWithKey } from "../src/document.js";
import { fromBase64, toBase64Std, toBase64url } from "../src/encoding.js";
import {
  createKEMStatement,
  kemKeyHash,
  kemKeyOf,
  kemStatementSigningString,
  verifiedKEMKey,
  verifyKEMStatement,
} from "../src/kem.js";
import { FileKeyStore } from "../src/node/keystore.js";
import { resolveIdentity } from "../src/resolve.js";
import type { IdentityDocument, KEMStatement } from "../src/types.js";
import { loadVectors } from "./vectors.js";

interface KEMVectorFile {
  document: IdentityDocument;
  kem_seed: string;
  kem_public_key: string;
  kem_hash: string;
  signing_bytes: string;
  invalid: { name: string; statement: KEMStatement }[];
}

const file = loadVectors<KEMVectorFile>("kem-statements");

describe("kem statements — Go conformance", () => {
  it("derives the published key from the seed", () => {
    expect(`xwing:${toBase64url(xwingPublicKey(fromBase64(file.kem_seed)))}`).toBe(file.kem_public_key);
  });

  it("signs the same bytes as Go", () => {
    expect(kemStatementSigningString(file.document.identity, file.document.kem!)).toBe(file.signing_bytes);
  });

  it("verifies Go's statement and hash", () => {
    const key = verifiedKEMKey(file.document);
    expect(key).not.toBeNull();
    expect(`xwing:${toBase64url(key!)}`).toBe(file.kem_public_key);
    expect(kemKeyHash(key!)).toBe(file.kem_hash);
  });

  for (const bad of file.invalid) {
    it(`rejects: ${bad.name}`, () => {
      const doc = { ...file.document, kem: bad.statement };
      expect(() => verifiedKEMKey(doc)).toThrow();
      expect(kemKeyOf(doc)).toBeNull();
    });
  }
});

describe("kem statements — local", () => {
  const identity = "alice.example.org";

  it("creates through the Signer seam and verifies", async () => {
    const keys = identityKeysFromSeed(identity, newSeed());
    const { signer } = signerFor(keys);
    const { publicKey } = generateKEMKeypair();
    const st = await createKEMStatement(identity, publicKey, signer, new Date("2026-12-03T10:00:00Z"));
    expect(st.created_at).toBe("2026-12-03T10:00:00Z");
    const signing = parseEd25519PublicKey(signer.publicKey);
    expect(toBase64url(verifyKEMStatement(identity, st, signing))).toBe(toBase64url(publicKey));
    // Bound to the identity: the same statement does not verify for another name.
    expect(() => verifyKEMStatement("bob.example.org", st, signing)).toThrow(/signature/);
  });

  it("refuses a key of the wrong size", async () => {
    const { signer } = signerFor(identityKeysFromSeed(identity, newSeed()));
    await expect(createKEMStatement(identity, new Uint8Array(32), signer)).rejects.toThrow(/1216/);
  });

  it("derives the KEM key under its own info string", () => {
    expect(SEED_INFO_KEM).toBe("poweur/v1/kem");
    const seed = newSeed();
    const a = deriveKEMKey(seed);
    expect(toBase64url(a.publicKey)).toBe(toBase64url(xwingPublicKey(a.seed)));
    expect(toBase64url(deriveKEMKey(seed).seed)).toBe(toBase64url(a.seed));
    expect(identityKeysFromSeed(identity, seed).kemSeed).toEqual(a.seed);
  });

  it("withKEMSeed keeps an existing seed and adds a random one otherwise", () => {
    const keys = identityKeysFromSeed(identity, newSeed());
    expect(withKEMSeed(keys).created).toBe(false);
    const { kemSeed: _drop, ...legacy } = keys;
    const added = withKEMSeed(legacy);
    expect(added.created).toBe(true);
    expect(added.keys.kemSeed).toHaveLength(32);
  });
});

describe("resolver — DNS commitment to the KEM key", () => {
  const identity = "alice.example.org";

  async function docWithKEM(): Promise<{ document: IdentityDocument; kemPub: Uint8Array; pub: Uint8Array }> {
    const keys = identityKeysFromSeed(identity, newSeed());
    const { signer } = signerFor(keys);
    const base: IdentityDocument = {
      version: 1,
      identity,
      public_key: signer.publicKey,
      relay: "relay.example.org",
      updated_at: "2026-12-01T00:00:00Z",
    };
    const signed = signDocumentWithKey(base, keys.signingPrivateKey);
    const kemPub = generateKEMKeypair().publicKey;
    const kem = await createKEMStatement(identity, kemPub, signer);
    return { document: { ...signed, kem }, kemPub, pub: parseEd25519PublicKey(signer.publicKey) };
  }

  function fetchOf(doc: IdentityDocument): typeof globalThis.fetch {
    return (async () => new Response(JSON.stringify(doc), { status: 200 })) as unknown as typeof globalThis.fetch;
  }

  function txt(records: Record<string, string[]>) {
    return {
      async lookupTxt(name: string): Promise<string[]> {
        const found = records[name];
        if (!found) throw new Error(`no TXT records for ${name}`);
        return found;
      },
    };
  }

  it("accepts a matching commitment", async () => {
    const { document, kemPub, pub } = await docWithKEM();
    const result = await resolveIdentity(identity, {
      fetch: fetchOf(document),
      txt: txt({
        [`_poweur.${identity}`]: [`poweur-pubkey=${toBase64url(pub)}`],
        [`_poweur-enc.${identity}`]: [`poweur-kemhash=${kemKeyHash(kemPub)}`],
      }),
    });
    expect(result.source).toBe("both");
    expect(kemKeyOf(result.document)).toEqual(kemPub);
  });

  it("fails closed when DNS commits to a different key", async () => {
    const { document, pub } = await docWithKEM();
    await expect(
      resolveIdentity(identity, {
        fetch: fetchOf(document),
        txt: txt({
          [`_poweur.${identity}`]: [`poweur-pubkey=${toBase64url(pub)}`],
          [`_poweur-enc.${identity}`]: [`poweur-kemhash=${kemKeyHash(generateKEMKeypair().publicKey)}`],
        }),
      }),
    ).rejects.toMatchObject({ code: "key_mismatch" });
  });

  it("fails closed when DNS commits to a key the document dropped (downgrade)", async () => {
    const { document, kemPub, pub } = await docWithKEM();
    const { kem: _strip, ...stripped } = document;
    await expect(
      resolveIdentity(identity, {
        fetch: fetchOf(stripped),
        txt: txt({
          [`_poweur.${identity}`]: [`poweur-pubkey=${toBase64url(pub)}`],
          [`_poweur-enc.${identity}`]: [`poweur-kemhash=${kemKeyHash(kemPub)}`],
        }),
      }),
    ).rejects.toMatchObject({ code: "key_mismatch" });
  });
});

describe("FileKeyStore — KEM seed", () => {
  const identity = "alice.example.org";

  it("derives from .seed without writing .kem", async () => {
    const dir = mkdtempSync(join(tmpdir(), "poweur-kem-"));
    const seed = newSeed();
    const store = new FileKeyStore(dir);
    writeFileSync(join(dir, `${identity}.seed`), toBase64Std(seed).replace(/=+$/, ""));
    await store.save(identityKeysFromSeed(identity, seed));
    expect(existsSync(join(dir, `${identity}.kem`))).toBe(false);
    expect((await store.load(identity))?.kemSeed).toEqual(deriveKEMKey(seed).seed);
  });

  it("writes and prefers .kem for a key not derived from the seed", async () => {
    const dir = mkdtempSync(join(tmpdir(), "poweur-kem-"));
    const store = new FileKeyStore(dir);
    const { kemSeed: _drop, ...legacy } = identityKeysFromSeed(identity, newSeed());
    const { keys } = withKEMSeed(legacy);
    await store.save(keys);
    expect(readFileSync(join(dir, `${identity}.kem`), "utf8").length).toBeGreaterThan(40);
    expect((await store.load(identity))?.kemSeed).toEqual(keys.kemSeed);
    await store.remove(identity);
    expect(existsSync(join(dir, `${identity}.kem`))).toBe(false);
  });

  it("loads a legacy identity with no KEM key at all", async () => {
    const dir = mkdtempSync(join(tmpdir(), "poweur-kem-"));
    const store = new FileKeyStore(dir);
    const { kemSeed: _drop, ...legacy } = identityKeysFromSeed(identity, newSeed());
    await store.save(legacy);
    expect((await store.load(identity))?.kemSeed).toBeUndefined();
  });
});
