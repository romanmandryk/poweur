/**
 * Post-quantum key statements against a real Go relay (EPIC-032 E32-T3).
 *
 * New identities register with their X-Wing statement; identities from
 * before PCP-0012 publish one on their next unlock through
 * `ensureKEMPublished`, and the relay keeps serving it so resolvers find it.
 */

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { PoweurClient } from "../src/client.js";
import { identityKeysFromSeed, signerFor, withKEMSeed } from "../src/crypto/keys.js";
import { deriveKEMKey, newSeed } from "../src/crypto/seed.js";
import { RelayClient } from "../src/http.js";
import { createIdentity, IdentityApi } from "../src/identity.js";
import { kemKeyOf } from "../src/kem.js";
import { derivePQSeed, pqKeyOf, pqPublicKey } from "../src/pqsig.js";
import { resolveIdentity } from "../src/resolve.js";
import { MemorySessionStore } from "../src/session.js";
import type { StoredIdentityKeys } from "../src/crypto/keys.js";
import { localResolveOptions, uniqueIdentity } from "./helpers/identities.js";
import { startRelay, type RunningRelay } from "./helpers/relay.js";

describe("kem statements ↔ real relay", () => {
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

  it("registers a seed identity with its statement", async () => {
    const identity = uniqueIdentity("kemnew");
    const seed = newSeed();
    const keys = identityKeysFromSeed(identity, seed);
    await createIdentity(new IdentityApi(new RelayClient(relay.baseUrl)), identity, { hosted: true, keys });
    const { document } = await resolveIdentity(identity, localResolveOptions(relay.baseUrl));
    expect(kemKeyOf(document)).toEqual(deriveKEMKey(seed).publicKey);
    // PCP-0013: and with its ML-DSA statement, which binds that KEM key.
    expect(pqKeyOf(document)).toEqual(pqPublicKey(derivePQSeed(seed)));
    expect(await client(keys).ensureKEMPublished()).toBe("current");
  });

  it("publishes both post-quantum statements for an identity that has neither, in one step", async () => {
    const identity = uniqueIdentity("pqold");
    const seed = newSeed();
    const { kemSeed: _k, pqSeed: _p, ...legacy } = identityKeysFromSeed(identity, seed);
    await createIdentity(new IdentityApi(new RelayClient(relay.baseUrl)), identity, { hosted: true, keys: legacy });
    const before = (await resolveIdentity(identity, localResolveOptions(relay.baseUrl))).document;
    expect(kemKeyOf(before)).toBeNull();
    expect(pqKeyOf(before)).toBeNull();
    const c = client(identityKeysFromSeed(identity, seed));
    expect(await c.ensureKEMPublished()).toBe("published");
    expect(await c.ensureKEMPublished()).toBe("current");
    const { document } = await resolveIdentity(identity, localResolveOptions(relay.baseUrl));
    expect(kemKeyOf(document)).toEqual(deriveKEMKey(seed).publicKey);
    expect(pqKeyOf(document)).toEqual(pqPublicKey(derivePQSeed(seed)));
  });

  it("publishes for a pre-PCP-0012 identity on unlock, once", async () => {
    const identity = uniqueIdentity("kemold");
    const { kemSeed: _none, ...legacy } = identityKeysFromSeed(identity, newSeed());
    await createIdentity(new IdentityApi(new RelayClient(relay.baseUrl)), identity, { hosted: true, keys: legacy });
    expect(kemKeyOf((await resolveIdentity(identity, localResolveOptions(relay.baseUrl))).document)).toBeNull();

    expect(await client(legacy).ensureKEMPublished()).toBe("no_key");
    const { keys } = withKEMSeed(legacy);
    const c = client(keys);
    expect(await c.ensureKEMPublished()).toBe("published");
    expect(await c.ensureKEMPublished()).toBe("current");

    const { document } = await resolveIdentity(identity, localResolveOptions(relay.baseUrl));
    expect(kemKeyOf(document)).not.toBeNull();
  });
});
