import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, waitFor } from "@testing-library/react";

const holder = vi.hoisted(() => ({ client: null as any, enroll: null as any }));
vi.mock("../../src/lib/client.js", async (importOriginal) => ({
  ...(await importOriginal<object>()),
  clientFor: () => holder.client,
  identityApiFor: () => ({
    root: () => Promise.resolve({ version: "0.1.7", buildTime: "2026-09-15 10:00", versionHash: "abcdef1234" }),
    health: () => Promise.resolve({ status: "ok" }),
  }),
  lookup: vi.fn(() =>
    Promise.resolve({
      source: "well-known",
      document: { identity: "bob.poweur.net", public_key: "ed25519:11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", relay: "https://poweur.net", capabilities: ["messaging"] },
    }),
  ),
}));
vi.mock("../../src/lib/profiles.js", async (importOriginal) => ({
  ...(await importOriginal<object>()),
  resolveProfile: vi.fn((identity: string) => Promise.resolve({ identity, links: [], capabilities: { features: { messaging: "1", files: "1" } } })),
  primeProfile: vi.fn(),
}));
vi.mock("../../src/lib/keystore.js", async (importOriginal) => ({
  ...(await importOriginal<object>()),
  listEnrollments: vi.fn(() =>
    Promise.resolve([
      { enrollment_id: "e1", kind: "native", wrap: "native", current: true, label: "This phone" },
      { enrollment_id: "e2", kind: "passkey", wrap: "prf", has_passkey: true, current: false, label: "Laptop" },
    ]),
  ),
  removeEnrollment: vi.fn(() => Promise.resolve()),
}));
vi.mock("../../src/actions/identity", async (importOriginal) => ({
  ...(await importOriginal<object>()),
  enrollApiForJoin: vi.fn(() => Promise.resolve({ enroll: holder.enroll, relayUrl: "http://127.0.0.1:8080" })),
}));
vi.mock("@poweur/client", async (importOriginal) => ({
  ...(await importOriginal<object>()),
  streamForever: vi.fn(() => new Promise(() => {})),
}));

import { resetContactsForTests } from "../../src/actions/contacts";
import { resetMessagingForTests } from "../../src/actions/messages";
import { removeEnrollment } from "../../src/lib/keystore.js";
import { getActiveIdentity, loadIdentityRecord, saveIdentityRecord, setUnlockedKeys } from "../../src/lib/storage.js";
import { toBase64url } from "../../src/lib/vault.js";
import { App } from "../../src/shell/App";
import { useRoute } from "../../src/state/route";
import { useData } from "../../src/state/data";
import { useSession } from "../../src/state/session";
import { fakeClient } from "../helpers/fake-client";
import { resetStores } from "../helpers/stores";

const ME = "alice.poweur.net";
const SEED = toBase64url(new Uint8Array(32).fill(5));
const $ = <T extends Element = HTMLElement>(selector: string) => document.querySelector<T>(selector);

beforeEach(() => {
  resetStores();
  resetMessagingForTests();
  resetContactsForTests();
  let policy: any = { version: 1, mode: "open" };
  let explicit = false;
  let granted = false;
  holder.client = fakeClient({
    policy: vi.fn(async () => ({ policy, explicit })),
    setPolicy: vi.fn(async (mode: string, anonymous: any, read_receipts: any) => {
      policy = { version: 1, mode, ...(anonymous ? { anonymous } : {}), read_receipts };
      explicit = true;
    }),
    profile: vi.fn(async () => ({ profile: null, explicit: false })),
    setProfile: vi.fn(async (doc: any) => doc),
    analyticsPreference: vi.fn(async () => ({ granted })),
    setAnalyticsConsent: vi.fn(async (value: boolean) => {
      granted = value;
    }),
  });
  holder.client.devices = vi.fn(() => ({ list: async () => ({ devices: [{ id: "d1", name: "CLI on server", kind: "agent" }] }), revoke: vi.fn() }));
  holder.client.system = vi.fn(() => ({ readOptional: vi.fn(async () => null), write: vi.fn(), writeJson: vi.fn() }));
  holder.enroll = {
    begin: vi.fn(async (_signer: unknown, _identity: string, input: string) => ({
      code: "K7QM4XP2", mode: input.includes("#pair=") ? "scan" : "compare", approverNonce: "n", commitment: "c", label: "New phone",
    })),
    wait: vi.fn(async () => ({ state: "revealed", ephemeralPublicKey: "k", sas: "482913", postQuantum: true })),
    approve: vi.fn(async () => {}),
  };
  saveIdentityRecord(ME, {
    identity: ME,
    publicKey: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    encPublicKey: "x25519:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
    relay: "http://127.0.0.1:8080",
    createdAt: "2026-09-15T10:00:00Z",
    encryptedKeys: { kdf: "native" },
    hosted: true,
  });
  // storage.js types `seed = null`; it takes a base64url seed.
  (setUnlockedKeys as unknown as (identity: string, s: unknown, e: unknown, seed: string) => void)(ME, { kty: "OKP" }, { kty: "OKP" }, SEED);
  // Active in storage too: saving config re-reads the session from storage.
  localStorage.setItem("poweur:active", ME);
  useSession.setState({ identity: ME, unlocked: true });
  useRoute.setState({ page: "settings" });
});

describe("Settings destination (E21-T11)", () => {
  it("shows the identity, its custody, and every group", async () => {
    render(<App />);
    expect($(".settings-id-name")!.textContent).toBe("alice");
    expect($(".settings-id-card .chip")!.textContent).toBe("Device keystore");
    for (const id of ["row-switch-id", "row-profile", "row-identity-keys", "row-keys-devices", "row-connected-apps", "row-recovery-kit", "row-analytics", "row-policy", "row-policy-anon", "row-relay", "row-lookup", "row-session", "row-remove-id"]) {
      expect($(`#${id}`), id).toBeTruthy();
    }
    // A hosted identity has no DNS credentials to configure (E15-T10).
    expect($("#row-dns")).toBeNull();
    expect($("#row-session .settings-row-value")!.textContent).toBe("None");
    await waitFor(() => expect($("#row-profile .settings-row-value")!.textContent).toBe("Not set"));
    await waitFor(() => expect($("#about-relay-version")!.textContent).toBe("0.1.7"));
    expect($("#about-app-version")!.textContent).toMatch(/^\d+\.\d+\.\d+$/);
    expect($("#settings-identity")).toBeTruthy();
    expect($("#settings-device")).toBeTruthy();
    expect($("#btn-settings-unlock")).toBeNull();
  });

  it("About links the hosted service's privacy policy, terms and contact", () => {
    render(<App />);
    expect($<HTMLAnchorElement>("#row-privacy")!.href).toBe("https://poweur.org/legal/privacy/");
    expect($<HTMLAnchorElement>("#row-terms")!.href).toBe("https://poweur.org/legal/terms/");
    expect($<HTMLAnchorElement>("#row-legal")!.href).toBe("https://poweur.org/legal/");
    expect($<HTMLAnchorElement>("#row-terms")!.target).toBe("_blank");
  });

  it("Send feedback opens a conversation with the support ID", () => {
    render(<App />);
    fireEvent.click($("#row-feedback")!);
    expect(useRoute.getState().sub).toBe("thread");
    expect(useData.getState().thread?.peer).toBe("support.poweur.net");
  });

  it("while locked, identity settings wait behind unlock and device settings stay usable", async () => {
    useSession.setState({ unlocked: false });
    render(<App />);
    expect($(".settings-id-name")!.textContent).toBe("alice");
    expect($("#btn-settings-unlock")).toBeTruthy();
    expect($("#row-profile")).toBeNull();
    expect($("#row-policy")).toBeNull();
    expect($("#row-keys-devices")).toBeNull();
    expect($("#row-session")).toBeNull();
    expect($("#row-switch-id")).toBeTruthy();
    expect($("#row-relay")).toBeTruthy();
    expect($("#row-lookup")).toBeTruthy();
    expect($("#about-app-version")).toBeTruthy();

    fireEvent.click($("#row-lookup")!);
    await waitFor(() => expect($("#lookup-id")).toBeTruthy());
    fireEvent.click($("#panel-close-btn")!);
    await waitFor(() => expect($("#panel-root")).toBeNull());

    fireEvent.click($("#btn-settings-unlock")!);
    expect(useRoute.getState().sub).toBe("unlock");
  });

  it("saves an inbox policy and the rows report what was saved", async () => {
    render(<App />);
    await waitFor(() => expect($("#row-policy .settings-row-value")!.textContent).toBe("Anyone"));
    fireEvent.click($("#row-policy")!);
    await waitFor(() => expect($("#policy-save")).toBeTruthy());

    fireEvent.click($('[data-mode="contacts_and_requests"]')!);
    fireEvent.click($("#policy-anon-allow")!);
    fireEvent.click($('[data-challenge="pow"]')!);
    fireEvent.change($("#policy-pow-bits")!, { target: { value: "8" } });
    fireEvent.click($("#policy-save")!);

    await waitFor(() => expect($("#panel-root")).toBeNull());
    expect(holder.client.setPolicy).toHaveBeenCalledWith(
      "contacts_and_requests",
      { allow: true, challenge: "pow", pow_bits: 8, max_bytes: 4096, max_per_day: 20 },
      { enabled: true, disabled_for: [] },
    );
    await waitFor(() => expect($("#row-policy .settings-row-value")!.textContent).toBe("Contacts, and requests from others"));
    expect($("#row-policy-anon .settings-row-value")!.textContent).toBe("On · 8 bits");
  });

  it("edits the profile, and shows what the identity speaks", async () => {
    render(<App />);
    fireEvent.click($("#row-profile")!);
    await waitFor(() => expect($("#pe-name")).toBeTruthy());
    await waitFor(() => expect($(".profile-caps")?.textContent).toContain("files"));
    $<HTMLInputElement>("#pe-name")!.value = "Alice Example";
    fireEvent.click($("#pe-save")!);
    await waitFor(() => expect($("#row-profile .settings-row-value")!.textContent).toBe("Alice Example"));
    expect(holder.client.setProfile).toHaveBeenCalledWith(expect.objectContaining({ display_name: "Alice Example" }));
  });

  it("links a Bluesky DID and a Nostr npub, stored as hex", async () => {
    render(<App />);
    fireEvent.click($("#row-handles")!);
    await waitFor(() => expect($("#handles-did")).toBeTruthy());
    fireEvent.change($("#handles-did")!, { target: { value: "did:plc:z72i7hdynmk6r22z27h6tvur" } });
    fireEvent.change($("#handles-nostr")!, { target: { value: "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6" } });
    fireEvent.click($("#handles-save")!);
    await waitFor(() => expect(holder.client.setHandles).toHaveBeenCalledWith(expect.objectContaining({
      atproto_did: "did:plc:z72i7hdynmk6r22z27h6tvur",
      nostr_pubkey: "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d",
    })));
  });

  it("links a Mastodon account after its own server confirms it", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify({
      subject: "acct:alice@mastodon.social",
      links: [{ rel: "self", type: "application/activity+json", href: "https://mastodon.social/users/alice" }],
    })));
    try {
      render(<App />);
      fireEvent.click($("#row-handles")!);
      await waitFor(() => expect($("#handles-fedi")).toBeTruthy());
      fireEvent.change($("#handles-fedi")!, { target: { value: "@alice@mastodon.social" } });
      fireEvent.click($("#handles-save")!);
      await waitFor(() => expect(holder.client.setHandles).toHaveBeenCalledWith(expect.objectContaining({
        fediverse_acct: "alice@mastodon.social", fediverse_actor: "https://mastodon.social/users/alice",
      })));
      expect(String(fetchSpy.mock.calls[0]![0])).toContain("https://mastodon.social/.well-known/webfinger");
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("refuses a Bluesky handle where the DID belongs, and an nsec", async () => {
    render(<App />);
    fireEvent.click($("#row-handles")!);
    await waitFor(() => expect($("#handles-did")).toBeTruthy());
    fireEvent.change($("#handles-did")!, { target: { value: "alice.bsky.social" } });
    fireEvent.click($("#handles-save")!);
    fireEvent.change($("#handles-did")!, { target: { value: "" } });
    fireEvent.change($("#handles-nostr")!, { target: { value: "nsec1abc" } });
    fireEvent.click($("#handles-save")!);
    expect(holder.client.setHandles).not.toHaveBeenCalled();
  });

  it("analytics consent defaults off and survives reopening", async () => {
    render(<App />);
    fireEvent.click($("#row-analytics")!);
    await waitFor(() => expect($<HTMLInputElement>("#analytics-consent")).toBeTruthy());
    expect($<HTMLInputElement>("#analytics-consent")!.checked).toBe(false);
    fireEvent.click($("#analytics-consent")!);
    fireEvent.click($("#analytics-save")!);
    await waitFor(() => expect($("#panel-root")).toBeNull());

    fireEvent.click($("#row-analytics")!);
    await waitFor(() => expect($<HTMLInputElement>("#analytics-consent")?.checked).toBe(true));
  });

  it("keys & devices talks about this device and the OS keystore, and removes another one", async () => {
    render(<App />);
    fireEvent.click($("#row-keys-devices")!);
    await waitFor(() => expect(document.querySelectorAll("#panel-root .enrollment-row")).toHaveLength(3));
    const panel = $("#panel-root")!;
    // The restorability notes sit behind a tap-to-open tip.
    panel.querySelectorAll<HTMLButtonElement>(".info-tip button").forEach((tip) => fireEvent.click(tip));
    expect(panel.textContent).toContain("this device");
    expect(panel.textContent).toContain("the OS keystore");
    expect(panel.textContent).toContain("CLI on server");
    // This device is enrolled, so no backup nag; and its own row cannot be removed.
    expect($("#btn-enroll-this")).toBeNull();
    expect($<HTMLButtonElement>('[data-remove-enrollment="e1"]')!.disabled).toBe(true);

    fireEvent.click($('[data-remove-enrollment="e2"]')!);
    await waitFor(() => expect($("#dialog-confirm")).toBeTruthy());
    fireEvent.click($("#dialog-confirm")!);
    await waitFor(() => expect(removeEnrollment).toHaveBeenCalledWith(holder.client, ME, "e2"));
  });

  it("keys & devices is one list: a device joins its keystore entry, shows client, platform and last use", async () => {
    const revoke = vi.fn(() => Promise.resolve({ device_id: "d2", sessions_revoked: 2 }));
    holder.client.devices = vi.fn(() => ({
      list: async () => ({
        devices: [
          { id: "d2", name: "Chrome on Mac", client: "web", platform: "macOS", browser: "Chrome", enrollment_id: "e2", added_at: "2026-09-01T10:00:00Z", last_seen: "2026-09-30T09:00:00Z" },
          { id: "d3", name: "MBP4.local", client: "cli", platform: "macOS", added_at: "2026-09-30T08:00:00Z", last_seen: "2026-09-30T09:44:22Z" },
        ],
      }),
      revoke,
    }));
    render(<App />);
    fireEvent.click($("#row-keys-devices")!);
    // e1 (this phone, no device row), d2 joined to e2, and the CLI machine.
    await waitFor(() => expect(document.querySelectorAll("#panel-root .enrollment-row")).toHaveLength(3));
    const panel = $("#panel-root")!;
    panel.querySelectorAll<HTMLButtonElement>(".info-tip button").forEach((tip) => fireEvent.click(tip));
    expect(panel.textContent).toContain("Chrome on Mac");
    expect(panel.textContent).toContain("Web · macOS · Chrome");
    expect(panel.textContent).toContain("CLI · macOS");
    expect(panel.textContent).toContain("last used");
    expect(panel.textContent).toContain("Passkey backup");
    expect(panel.textContent).toContain("Keeps its keys on this machine only");
    expect(panel.textContent).not.toContain("Devices using this identity");
    // One verb for every row, with the honest caveat behind a tip.
    expect(panel.textContent).not.toContain("Revoke");
    expect(panel.textContent).toContain("What removing means");
    expect(panel.textContent).toContain("does not change your key");

    // Removing the joined row drops its keystore copy and ends its sessions.
    fireEvent.click($('[data-remove-enrollment="e2"]')!);
    await waitFor(() => expect($("#dialog-confirm")).toBeTruthy());
    fireEvent.click($("#dialog-confirm")!);
    await waitFor(() => expect(revoke).toHaveBeenCalledWith("d2"));
    expect(removeEnrollment).toHaveBeenCalledWith(holder.client, ME, "e2");
  });

  it("a typed code approves a new device only after the digits are compared", async () => {
    render(<App />);
    fireEvent.click($("#row-keys-devices")!);
    await waitFor(() => expect($("#btn-enroll-device")).toBeTruthy());
    fireEvent.click($("#btn-enroll-device")!);
    await waitFor(() => expect($("#pair-code")).toBeTruthy());

    // Typed into the eight cells (EPIC-028): normalized, and sent on the last one.
    fireEvent.change($("#pair-code")!, { target: { value: " k7qm-4xp2 " } });
    await waitFor(() => expect($("#pair-sas")?.textContent).toBe("482 913"));
    expect(holder.enroll.begin).toHaveBeenCalledWith(holder.client.signer, ME, "K7QM4XP2");
    expect($("#pair-compare")!.textContent).toContain("New phone");
    expect(holder.enroll.approve).not.toHaveBeenCalled();

    fireEvent.click($("#btn-pair-approve")!);
    await waitFor(() => expect(holder.enroll.approve).toHaveBeenCalled());
    expect($("#pair-done")!.textContent).toContain("Keys sent");
  });

  it("an older device gets the keys only after the classical-transfer warning is accepted", async () => {
    holder.enroll.wait.mockResolvedValueOnce({ state: "revealed", ephemeralPublicKey: "k", sas: "482913", postQuantum: false } as any);
    render(<App />);
    fireEvent.click($("#row-keys-devices")!);
    await waitFor(() => expect($("#btn-enroll-device")).toBeTruthy());
    fireEvent.click($("#btn-enroll-device")!);
    await waitFor(() => expect($("#pair-code")).toBeTruthy());
    fireEvent.change($("#pair-code")!, { target: { value: "K7QM-4XP2" } });
    await waitFor(() => expect($("#pair-sas")).toBeTruthy());

    fireEvent.click($("#btn-pair-approve")!);
    await waitFor(() => expect($("#pair-confirm-classical")).toBeTruthy());
    expect(document.body.textContent).toContain("older version of Poweur");
    expect(holder.enroll.approve).not.toHaveBeenCalled();
    fireEvent.click($("#pair-confirm-classical")!);
    await waitFor(() => expect(holder.enroll.approve).toHaveBeenCalled());
    expect(holder.enroll.approve.mock.calls.at(-1)?.at(-1)).toEqual({ allowClassical: true });
  });

  it("a code nobody is waiting with is refused rather than half-approved", async () => {
    holder.enroll.begin.mockRejectedValueOnce(new Error("rendezvous not found or expired"));
    render(<App />);
    fireEvent.click($("#row-keys-devices")!);
    await waitFor(() => expect($("#btn-enroll-device")).toBeTruthy());
    fireEvent.click($("#btn-enroll-device")!);
    await waitFor(() => expect($("#pair-code")).toBeTruthy());
    fireEvent.change($("#pair-code")!, { target: { value: "ZZZZ-ZZZZ" } });
    await waitFor(() => expect($("#pair-error")!.textContent).toContain("not found"));
    expect($("#btn-pair-approve")).toBeNull();
  });

  it("shows the recovery kit and checks it typed back", async () => {
    render(<App />);
    fireEvent.click($("#row-recovery-kit")!);
    await waitFor(() => expect(document.querySelectorAll(".mnemonic-word")).toHaveLength(24));
    const words = [...document.querySelectorAll(".mnemonic-word")].map((node) => node.textContent).join(" ");

    fireEvent.click($("#btn-verify-kit")!);
    $<HTMLTextAreaElement>("#kit-input")!.value = "wrong words";
    fireEvent.click($("#btn-check-kit")!);
    expect($("#kit-result")!.textContent).toContain("doesn't match");

    $<HTMLTextAreaElement>("#kit-input")!.value = words;
    fireEvent.click($("#btn-check-kit")!);
    expect($("#kit-result")!.textContent).toContain("That's your kit");
  });

  it("looks up an identity and shows its safety number", async () => {
    render(<App />);
    fireEvent.click($("#row-lookup")!);
    await waitFor(() => expect($("#lookup-id")).toBeTruthy());
    $<HTMLInputElement>("#lookup-id")!.value = "Bob.poweur.net";
    fireEvent.click($("#btn-lookup-run")!);
    await waitFor(() => expect($("#lookup-result")!.textContent).toContain("source: well-known"));
    expect($("#lookup-result")!.textContent).toMatch(/safety number: \d{5} \d{5} \d{5} \d{5}/);
  });

  it("saves a relay URL and the row shows it", async () => {
    render(<App />);
    fireEvent.click($("#row-relay")!);
    await waitFor(() => expect($("#panel-relay-url")).toBeTruthy());
    fireEvent.click($("#panel-test-relay")!);
    await waitFor(() => expect($("#panel-relay-status")!.textContent).toBe("✓ Connected"));
    $<HTMLInputElement>("#panel-relay-url")!.value = "https://relay.example.org";
    fireEvent.click($("#panel-save-relay")!);
    await waitFor(() => expect($("#row-relay .settings-row-value")!.textContent).toBe("https://relay.example.org"));
  });

  it("removes this identity from the device, and only on confirm", async () => {
    render(<App />);
    fireEvent.click($("#row-remove-id")!);
    await waitFor(() => expect($("#panel-confirm-remove")).toBeTruthy());
    expect($("#panel-root")!.textContent).toContain("only removes the local record");

    await act(async () => {
      fireEvent.click($("#panel-confirm-remove")!);
    });
    expect(loadIdentityRecord(ME)).toBeNull();
    expect(getActiveIdentity()).toBeNull();
    expect(useSession.getState().identity).toBeNull();
    expect(useRoute.getState().page).toBe("messages");
    await waitFor(() => expect($("#btn-welcome-start")).toBeTruthy());
  });

  it("has no paste-a-request entry: approvals arrive by link, QR or push (EPIC-028)", async () => {
    render(<App />);
    await waitFor(() => expect($("#row-keys-devices")).toBeTruthy());
    expect($("#row-auth-request")).toBeNull();
  });
});
