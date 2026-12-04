import { test, expect } from "@playwright/test";
import { startRelay } from "../helpers/relay.mjs";

import "../helpers/browser-globals.mjs";
import { createWebIdentity, unlock } from "../helpers/identity.mjs";
import { clientFor } from "../../src/lib/client.js";

/**
 * EPIC-032 E32-T5 / E32-T13 through the web app's own modules against a real
 * relay: two current web identities exchange only seal v2, the sender pins the
 * contact as post-quantum, and a recipient policy of require_pq still admits it.
 */
test.describe("post-quantum messaging (web ↔ relay)", () => {
  /** @type {Awaited<ReturnType<typeof startRelay>>} */
  let relay;

  test.beforeAll(async () => {
    relay = await startRelay();
  });

  test.afterAll(() => {
    relay?.stop();
  });

  test("web identities seal v2 both ways and pin each other as post-quantum", async () => {
    const suffix = Date.now().toString(36);
    const alice = await createWebIdentity(relay.baseUrl, `pqalice${suffix}.poweur.net`);
    const bob = await createWebIdentity(relay.baseUrl, `pqbob${suffix}.poweur.net`);

    // Bob only accepts post-quantum mail.
    unlock(bob);
    const bobClient = clientFor(bob.identity);
    await bobClient.setPolicy("open", undefined, undefined, undefined, undefined, { requirePQ: true });
    expect((await bobClient.policy()).policy.require_pq).toBe(true);

    unlock(alice);
    const aliceClient = clientFor(alice.identity);
    const contacts = await aliceClient.contacts();
    await contacts.set(bob.identity, "accepted");
    expect(await contacts.checkPQPin(bob.identity)).toEqual({ status: "first_seen", postQuantum: true });
    const stored = (await contacts.load()).contacts.find((c) => c.identity === bob.identity);
    expect(stored.pq).toBe(true);
    expect(stored.pinned_kem_key).toMatch(/^sha256:/);

    const secret = `pq-${suffix}`;
    const { message } = await aliceClient.send(bob.identity, secret);
    expect(message.encryption.alg).toBe("xwing-chacha20-poly1305");

    unlock(bob);
    const { messages } = await clientFor(bob.identity).inbox();
    expect(messages.find((m) => m.plaintext === secret)?.encryption?.alg).toBe("xwing-chacha20-poly1305");

    const reply = await clientFor(bob.identity).send(alice.identity, `re: ${secret}`);
    expect(reply.message.encryption.alg).toBe("xwing-chacha20-poly1305");
  });
});
