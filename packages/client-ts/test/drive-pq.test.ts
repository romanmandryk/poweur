/**
 * Post-quantum drive seals (EPIC-032 E32-T6), twin of Go
 * packages/identity/drive/pq_test.go: the node X-Wing derivation matches Go,
 * seals go v1 or v2 by the recipient key, and opens dispatch on the
 * ephemeral key's length.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";
import { generateKEMKeypair } from "../src/crypto/xwing.js";
import { x25519PublicKey, generateEncryptionKeypair } from "../src/crypto/index.js";
import { driveContext, openKey, openKeyWith, sealKey } from "../src/drive/crypto.js";
import { openName, sealName } from "../src/drive/names.js";
import { isPostQuantumSeal, nodeKEMPublic, nodeKEMSeed, recipientPublic } from "../src/drive/pq.js";
import { openRecordContent, sealRecordContent, type AppendRecord } from "../src/drive/records.js";

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

describe("drive post-quantum seals", () => {
  it("derives the same node X-Wing key as Go", () => {
    const nodeKey = new Uint8Array(32).fill(0x42);
    expect(hex(nodeKEMSeed(nodeKey))).toBe("3482ef36bc209a72c0174d96820e4ad1f052586f015b43056cff2f9e4498c710");
    expect(hex(sha256(nodeKEMPublic(nodeKey)))).toBe("82707b1dec7abf0594a847361d4c1da6c5e21a0609c082ed7ff1d1daa3170115");
    expect(() => nodeKEMSeed(nodeKey.subarray(0, 31))).toThrow();
  });

  it("seals keys, names and records v2 to an X-Wing key and still opens v1", () => {
    const parent = new Uint8Array(32).fill(1);
    const child = new Uint8Array(32).fill(2);
    const ctx = driveContext("alice.test", "node", "node-key", 1);
    const v2 = sealKey(nodeKEMPublic(parent), child, ctx);
    const v1 = sealKey(x25519PublicKey(parent), child, ctx);
    expect(isPostQuantumSeal(v2)).toBe(true);
    expect(isPostQuantumSeal(v1)).toBe(false);
    expect(openKey(parent, v2, ctx)).toEqual(child);
    expect(openKey(parent, v1, ctx)).toEqual(child);
    expect(() => openKey(child, v2, ctx)).toThrow();

    const nameCtx = driveContext("alice.test", "node", "name", 1);
    const name = sealName(nodeKEMPublic(parent), "report.pdf", nameCtx);
    expect(isPostQuantumSeal(name)).toBe(true);
    expect(openName(parent, name, nameCtx)).toBe("report.pdf");

    const record: AppendRecord = {
      format: 1, drive: "alice.test", node: "0123456789abcdef0123456789abcdef", author: "bob.test",
      generation: 1, sequence: 1, previous: "", chunks: [], signature: "",
    } as unknown as AppendRecord;
    const sealed = sealRecordContent(record, nodeKEMPublic(parent), new TextEncoder().encode("guest note"));
    expect(new TextDecoder().decode(openRecordContent(sealed, parent))).toBe("guest note");
  });

  it("seals the root to the identity's own X-Wing key", () => {
    const kem = generateKEMKeypair();
    const x = generateEncryptionKeypair();
    const root = new Uint8Array(32).fill(3);
    const ctx = driveContext("alice.test", "root", "node-key", 1);
    const sealed = sealKey(recipientPublic({ x25519: x.publicKey, kem: kem.publicKey }), root, ctx);
    expect(isPostQuantumSeal(sealed)).toBe(true);
    expect(openKeyWith({ x25519: x.privateKey, kem: kem.seed }, sealed, ctx)).toEqual(root);
    expect(() => openKeyWith({ x25519: x.privateKey }, sealed, ctx)).toThrow(/X-Wing/);
    expect(recipientPublic({ x25519: x.publicKey })).toEqual(x.publicKey);
  });
});
