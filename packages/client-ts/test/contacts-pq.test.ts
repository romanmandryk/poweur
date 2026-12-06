/**
 * The post-quantum pin rule on the contacts list (PCP-0012 §4, EPIC-032
 * E32-T13): first X-Wing key pinned, a new one re-pinned, a missing one
 * refused until the user agrees.
 */
import { describe, expect, it } from "vitest";
import { Contacts } from "../src/contacts.js";
import { generateSigningKeypair } from "../src/crypto/index.js";
import { LocalSigner } from "../src/crypto/keys.js";
import { generateKEMKeypair } from "../src/crypto/xwing.js";
import { MemoryDocumentStore } from "../src/document-store.js";
import { signDocumentWithKey } from "../src/document.js";
import { toBase64url } from "../src/encoding.js";
import { createKEMStatement, kemPin } from "../src/kem.js";
import type { SystemFiles } from "../src/systemfiles.js";
import type { Contact, IdentityDocument } from "../src/types.js";

const BOB = "bob.example.org";
const DAY_MS = 24 * 3600 * 1000;
const down = (async () => {
  throw new TypeError("fetch failed");
}) as unknown as typeof globalThis.fetch;

const bobKeys = generateSigningKeypair();

async function bobDocument(kemPublicKey: Uint8Array | null): Promise<IdentityDocument> {
  const document = signDocumentWithKey(
    {
      version: 1,
      identity: BOB,
      public_key: `ed25519:${toBase64url(bobKeys.publicKey)}`,
      encryption_public_key: `x25519:${toBase64url(new Uint8Array(32).fill(7))}`,
      relay: "relay.example.org",
      capabilities: ["messaging"],
      updated_at: "2026-12-01T00:00:00Z",
    } as IdentityDocument,
    bobKeys.privateKey,
  );
  if (!kemPublicKey) return document;
  // The statement sits outside the canonical bytes: attach after signing.
  const kem = await createKEMStatement(BOB, kemPublicKey, new LocalSigner(BOB, bobKeys.privateKey));
  return { ...document, kem } as IdentityDocument;
}

/** Contacts over an in-memory file, resolving Bob from a stored document. */
async function harness(document: IdentityDocument, contact: Contact) {
  const store = new MemoryDocumentStore();
  await store.put(BOB, JSON.stringify(document), Date.now() - DAY_MS);
  let file = JSON.stringify({ version: 1, contacts: [contact] });
  let writes = 0;
  const files = {
    readOptional: async () => file,
    writeJson: async (_path: string, body: unknown) => {
      writes++;
      file = JSON.stringify(body);
    },
  } as unknown as SystemFiles;
  const contacts = new Contacts(files, { fetch: down, store }, 30 * DAY_MS);
  return {
    contacts,
    stored: () => (JSON.parse(file) as { contacts: Contact[] }).contacts[0]!,
    writes: () => writes,
  };
}

const plain: Contact = { identity: BOB, state: "accepted" } as Contact;

describe("Contacts.checkPQPin", () => {
  it("pins the first X-Wing key and then leaves it alone", async () => {
    const kem = generateKEMKeypair().publicKey;
    const h = await harness(await bobDocument(kem), plain);
    expect(await h.contacts.checkPQPin(BOB)).toEqual({ status: "first_seen", postQuantum: true });
    expect(h.stored()).toMatchObject({ pq: true, pinned_kem_key: kemPin(kem) });
    expect(await h.contacts.checkPQPin(BOB)).toEqual({ status: "unchanged", postQuantum: true });
    expect(h.writes()).toBe(1);
  });

  it("re-pins a new X-Wing key signed by the same identity key", async () => {
    const next = generateKEMKeypair().publicKey;
    const pinned = { ...plain, pq: true, pinned_kem_key: kemPin(generateKEMKeypair().publicKey) };
    const h = await harness(await bobDocument(next), pinned);
    expect((await h.contacts.checkPQPin(BOB)).status).toBe("key_changed");
    expect(h.stored().pinned_kem_key).toBe(kemPin(next));
  });

  it("refuses a downgrade until the user accepts it", async () => {
    const pinned = { ...plain, pq: true, pinned_kem_key: kemPin(generateKEMKeypair().publicKey) };
    const h = await harness(await bobDocument(null), pinned);
    expect(await h.contacts.checkPQPin(BOB)).toEqual({ status: "downgrade", postQuantum: false });
    expect(h.writes()).toBe(0);
    expect(await h.contacts.checkPQPin(BOB, { acceptDowngrade: true })).toEqual({ status: "cleared", postQuantum: false });
    expect(h.stored().pq).toBe(false);
    expect(h.stored().pinned_kem_key).toBeUndefined();
  });

  it("treats a statement signed by another key as absent", async () => {
    const forged = await bobDocument(null);
    const other = generateSigningKeypair();
    const kem = await createKEMStatement(BOB, generateKEMKeypair().publicKey, new LocalSigner(BOB, other.privateKey));
    const pinned = { ...plain, pq: true, pinned_kem_key: kemPin(generateKEMKeypair().publicKey) };
    const h = await harness({ ...forged, kem } as IdentityDocument, pinned);
    expect((await h.contacts.checkPQPin(BOB)).status).toBe("downgrade");
  });

  it("classical contacts stay classical", async () => {
    const h = await harness(await bobDocument(null), plain);
    expect(await h.contacts.checkPQPin(BOB)).toEqual({ status: "unchanged", postQuantum: false });
    expect(h.writes()).toBe(0);
  });
});
