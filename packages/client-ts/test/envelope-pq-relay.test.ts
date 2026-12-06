/**
 * Hybrid envelope signatures against a real Go relay (EPIC-032 E32-T12,
 * PCP-0013 §6). A sender with an ML-DSA key signs every envelope with it too;
 * a recipient that pinned that key withholds an envelope signed with Ed25519
 * alone, which is all someone who forged the classical key could produce.
 */

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { PoweurClient } from "../src/client.js";
import { identityKeysFromSeed, signerFor, type StoredIdentityKeys } from "../src/crypto/keys.js";
import { newSeed } from "../src/crypto/seed.js";
import { RelayClient } from "../src/http.js";
import { createIdentity, IdentityApi } from "../src/identity.js";
import { MemorySessionStore } from "../src/session.js";
import { localResolveOptions, uniqueIdentity } from "./helpers/identities.js";
import { startRelay, type RunningRelay } from "./helpers/relay.js";

describe("hybrid envelope signatures ↔ real relay", () => {
  let relay: RunningRelay;

  beforeAll(async () => {
    relay = await startRelay();
  }, 180_000);
  afterAll(() => relay?.stop());

  function client(keys: StoredIdentityKeys): PoweurClient {
    const { signer, decryptor } = signerFor(keys);
    return new PoweurClient({
      relayUrl: relay.baseUrl,
      signer,
      decryptor,
      sessionStore: new MemorySessionStore(),
      resolve: localResolveOptions(relay.baseUrl),
    });
  }

  async function seedIdentity(prefix: string): Promise<StoredIdentityKeys> {
    const identity = uniqueIdentity(prefix);
    const keys = identityKeysFromSeed(identity, newSeed());
    await createIdentity(new IdentityApi(new RelayClient(relay.baseUrl)), identity, { hosted: true, keys });
    return keys;
  }

  it("opens hybrid envelopes and withholds classical-only ones from a pinned sender", async () => {
    const aliceKeys = await seedIdentity("pqenva");
    const bobKeys = await seedIdentity("pqenvb");
    const alice = client(aliceKeys);
    const bob = client(bobKeys);
    // Alice without her ML-DSA key: an Ed25519 signature alone.
    const { pqSeed: _dropped, ...classicalKeys } = aliceKeys;
    const forger = client(classicalKeys);

    // Not pinned yet: a classical-only envelope opens as before.
    await forger.send(bobKeys.identity, "before the pin");
    let { messages } = await bob.inbox();
    expect(messages.map((m) => m.plaintext)).toContain("before the pin");

    const contacts = await bob.contacts();
    await contacts.set(aliceKeys.identity, "accepted");
    expect((await contacts.checkPQPin(aliceKeys.identity)).status).toBe("first_seen");

    const sent = await alice.send(bobKeys.identity, "hybrid hello");
    expect(sent.message.pq_signature).toBeTruthy();
    await forger.send(bobKeys.identity, "pay the new account");

    ({ messages } = await bob.inbox());
    const hybrid = messages.find((m) => m.plaintext === "hybrid hello");
    expect(hybrid?.pqRefused).toBeUndefined();
    const forged = messages.find((m) => m.pqRefused);
    expect(forged).toBeDefined();
    expect(forged!.plaintext).toBeNull();
    expect(messages.map((m) => m.plaintext)).not.toContain("pay the new account");
  }, 120_000);
});
