/**
 * Conversation and thread grouping (EPIC-009 E09-T3).
 *
 * The tray's rows are what a user actually sees of typed messages and
 * threads, and they are pure functions over decrypted inbox records — so
 * they are tested directly rather than through the shell.
 */
import { describe, it, expect } from "vitest";

import {
  bodyFor, buildConversationRows, conversationPeer, deliveryState, latestWindow, markCovers, previewFor,
  threadLabel, threadMessages, threadsOf, THREAD_PAGE_SIZE, unreadTotal,
} from "../../src/lib/threads.js";

const ME = "alice.poweur.net";

const msg = (overrides) => ({
  id: "m",
  sender: "bob.example.org",
  recipient: ME,
  timestamp: "2026-01-15T09:00:00Z",
  plaintext: "hello",
  ...overrides,
});

describe("previewFor", () => {
  it("shows a chat.text as written, typed or not", () => {
    expect(previewFor(msg({ plaintext: "hi there" }))).toBe("hi there");
    expect(previewFor(msg({ type: "chat.text", plaintext: "hi there" }))).toBe("hi there");
  });

  it("falls back to a generic line for a type the chat UI cannot render", () => {
    expect(previewFor(msg({ type: "net.example.widget.poked", plaintext: '{"w":1}' }))).toBe(
      "app message from bob.example.org (net.example.widget.poked)",
    );
    expect(previewFor(msg({ type: "sys.sync.changed", plaintext: "{}" }))).toBe(
      "app message from bob.example.org (sys.sync.changed)",
    );
  });

  it("shows the padlock for anything we could not open, whatever its type", () => {
    expect(previewFor(msg({ plaintext: null }))).toBe("🔒 Could not decrypt");
    expect(previewFor(msg({ type: "net.example.widget.poked", plaintext: null }))).toBe(
      "🔒 Could not decrypt",
    );
  });
});

describe("threadsOf", () => {
  it("keeps an unthreaded conversation as a single default thread", () => {
    const groups = threadsOf([msg({ id: "m1" }), msg({ id: "m2" })]);
    expect(groups).toHaveLength(1);
    expect(groups[0].threaded).toBe(false);
    expect(groups[0].threadId).toBe("");
    expect(groups[0].messages.map((m) => m.id)).toEqual(["m1", "m2"]);
  });

  it("splits each thread_id into its own group, newest activity first", () => {
    const groups = threadsOf([
      msg({ id: "m1", thread_id: "thr_a", timestamp: "2026-01-15T09:00:00Z" }),
      msg({ id: "m2", timestamp: "2026-01-15T09:05:00Z" }),
      msg({ id: "m3", thread_id: "thr_a", timestamp: "2026-01-15T09:10:00Z" }),
    ]);
    expect(groups.map((g) => g.threadId)).toEqual(["thr_a", ""]);
    expect(groups[0].messages.map((m) => m.id)).toEqual(["m1", "m3"]);
    expect(groups[1].messages.map((m) => m.id)).toEqual(["m2"]);
  });
});

describe("buildConversationRows", () => {
  it("keeps sign-in prompts out of conversations", () => {
    const rows = buildConversationRows([
      { id: "p1", sender: "bridge.poweur.org", recipient: "me.poweur.net", type: "sys.auth.request", timestamp: "2026-01-01T00:00:00Z", plaintext: "{}" },
    ], "me.poweur.net");
    expect(rows).toEqual([]);
  });

  it("renders an unthreaded contact as exactly one row", () => {
    const rows = buildConversationRows(
      [msg({ id: "m1" }), msg({ id: "m2", plaintext: "second" })],
      ME,
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].contact).toBe("bob.example.org");
    expect(rows[0].threaded).toBe(false);
    expect(rows[0].preview).toBe("second");
  });

  it("finds the other side whether we sent or received", () => {
    const rows = buildConversationRows(
      [msg({ id: "m1", sender: ME, recipient: "carol.poweur.net", plaintext: "hi" })],
      ME,
    );
    expect(rows[0].contact).toBe("carol.poweur.net");
  });

  it("files verified fan-outs under the group rather than the speaking member", () => {
    const rows = buildConversationRows([msg({
      id: "m1",
      thread_id: "crew.example.org",
      metadata: { group: "crew.example.org", epoch: "3" },
      group_verified: true,
    })], ME);
    expect(rows[0].contact).toBe("crew.example.org");
    expect(rows[0].group).toBe(true);
  });

  it("does not trust an unverified group label", () => {
    const rows = buildConversationRows([msg({
      id: "m1",
      thread_id: "crew.example.org",
      metadata: { group: "crew.example.org", epoch: "3" },
    })], ME);
    expect(rows[0].contact).toBe("bob.example.org");
    expect(rows[0].group).toBe(false);
  });

  it("gives each thread its own row in the By-subject view, sorted by last activity", () => {
    const rows = buildConversationRows(
      [
        msg({ id: "m1", timestamp: "2026-01-15T09:00:00Z", plaintext: "main" }),
        msg({ id: "m2", thread_id: "thr_x", timestamp: "2026-01-15T09:30:00Z", plaintext: "side" }),
      ],
      ME,
      () => 0,
      { view: "subject" },
    );
    expect(rows.map((r) => r.threadId)).toEqual(["thr_x", ""]);
    expect(rows[0].preview).toBe("side");
    expect(rows[0].threaded).toBe(true);
    expect(rows[1].threaded).toBe(false);
  });

  it("keeps one row per contact in the By-ID view, threads and all", () => {
    const rows = buildConversationRows(
      [
        msg({ id: "m1", timestamp: "2026-01-15T09:00:00Z" }),
        msg({ id: "m2", thread_id: "thr_x", timestamp: "2026-01-15T09:30:00Z" }),
      ],
      ME,
      () => 3,
    );
    expect(rows.map((r) => r.unread)).toEqual([3]);
    expect(rows[0].threadId).toBe(null);
    expect(rows[0].messages).toHaveLength(2);
  });

  it("skips unsigned messages — they belong to the anonymous tray", () => {
    expect(buildConversationRows([msg({ id: "m1", sender: "" })], ME)).toHaveLength(0);
  });

  it("accepts records still held as JSON strings", () => {
    const rows = buildConversationRows([JSON.stringify(msg({ id: "m1" }))], ME);
    expect(rows).toHaveLength(1);
    expect(rows[0].lastMsg.id).toBe("m1");
  });

  it("uses the generic preview for an app message so no raw payload leaks in", () => {
    const rows = buildConversationRows(
      [msg({ id: "m1", type: "net.example.widget.poked", plaintext: '{"secret":"x"}' })],
      ME,
    );
    expect(rows[0].preview).toBe("app message from bob.example.org (net.example.widget.poked)");
    expect(rows[0].preview).not.toContain("secret");
  });

  it("keeps contact request and accept out of the chat list", () => {
    const rows = buildConversationRows(
      [
        msg({ id: "m1", type: "sys.contact.request", plaintext: "hi, it's bob" }),
        msg({ id: "m2", type: "sys.contact.accept", plaintext: "contact request accepted" }),
        msg({ id: "m3", plaintext: "actual chat" }),
      ],
      ME,
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].preview).toBe("actual chat");
  });

  it("keeps share lifecycle actions out of conversations", () => {
    const rows = buildConversationRows(
      ["sys.share.offer", "sys.share.accept", "sys.share.revoked"].map((type, index) =>
        msg({ id: `s${index}`, type, plaintext: "{}" }),
      ),
      ME,
    );
    expect(rows).toEqual([]);
  });
});

describe("threadLabel", () => {
  it("is empty for the default thread and truncates a long id", () => {
    expect(threadLabel("")).toBe("");
    expect(threadLabel("thr_x")).toBe("thr_x");
    expect(threadLabel("t".repeat(40))).toHaveLength(24);
    expect(threadLabel("t".repeat(40)).endsWith("…")).toBe(true);
  });
});

describe("conversationPeer", () => {
  it("is the other side of a direct message, and the group of a verified fan-out", () => {
    expect(conversationPeer(msg({}), ME)).toBe("bob.example.org");
    expect(conversationPeer(msg({ sender: ME, recipient: "bob.example.org" }), ME)).toBe("bob.example.org");
    expect(conversationPeer(msg({ group_verified: true, metadata: { group: "crew.poweur.net" } }), ME))
      .toBe("crew.poweur.net");
    expect(conversationPeer(msg({ metadata: { group: "crew.poweur.net" } }), ME)).toBe("bob.example.org");
  });
});

describe("threadMessages", () => {
  const store = [
    msg({ id: "m1", timestamp: "2026-01-15T09:00:00Z" }),
    msg({ id: "m2", sender: ME, recipient: "bob.example.org", timestamp: "2026-01-15T09:01:00Z" }),
    msg({ id: "m3", thread_id: "thr_a", timestamp: "2026-01-15T09:02:00Z" }),
    msg({ id: "m4", sender: "carol.example.org", timestamp: "2026-01-15T09:03:00Z" }),
    JSON.stringify(msg({ id: "m5", timestamp: "2026-01-15T09:04:00Z" })),
    msg({ id: "anon", sender: "", timestamp: "2026-01-15T09:05:00Z" }),
  ];

  it("holds both sides of the default thread, oldest first, and nobody else", () => {
    expect(threadMessages(store, ME, "bob.example.org").map((m) => m.id)).toEqual(["m1", "m2", "m5"]);
  });

  it("keeps a named thread apart from the default one", () => {
    expect(threadMessages(store, ME, "bob.example.org", "thr_a").map((m) => m.id)).toEqual(["m3"]);
  });

  it("matches the peer case-insensitively", () => {
    expect(threadMessages(store, ME, "Bob.Example.org").map((m) => m.id)).toEqual(["m1", "m2", "m5"]);
  });
});

describe("latestWindow", () => {
  const list = Array.from({ length: 23 }, (_, i) => i + 1);

  it("shows the newest page and says more exist", () => {
    const page = latestWindow(list, THREAD_PAGE_SIZE);
    expect(page.visible).toEqual([14, 15, 16, 17, 18, 19, 20, 21, 22, 23]);
    expect(page.hidden).toBe(13);
    expect(page.hasMore).toBe(true);
  });

  it("has nothing more once everything is shown, however far past the end", () => {
    expect(latestWindow(list, 30)).toEqual({ visible: list, hidden: 0, hasMore: false });
    expect(latestWindow(list.slice(0, 4), THREAD_PAGE_SIZE).hasMore).toBe(false);
    expect(latestWindow([], THREAD_PAGE_SIZE)).toEqual({ visible: [], hidden: 0, hasMore: false });
  });
});

describe("deliveryState", () => {
  const sent = msg({ id: "out1", sender: ME, recipient: "bob.example.org" });

  it("is sent until an ack names the message", () => {
    expect(deliveryState(sent, [])).toBe("sent");
    expect(deliveryState(sent, [{ message_id: "other", state: "read" }])).toBe("sent");
  });

  it("ranks read above delivered, in whatever order the acks arrived", () => {
    expect(deliveryState(sent, [{ message_id: "out1", state: "delivered_client" }])).toBe("delivered");
    expect(deliveryState(sent, [
      { message_id: "out1", state: "read" },
      { message_id: "out1", state: "delivered_client" },
    ])).toBe("read");
  });

  it("reports the relay giving up over any delivery claim", () => {
    expect(deliveryState(sent, [
      { message_id: "out1", state: "delivered_client" },
      { message_id: "out1", type: "sys.delivery.failed" },
    ])).toBe("failed");
  });

  it("never matches a message without an id", () => {
    expect(deliveryState(msg({ id: undefined }), [{ message_id: undefined, state: "read" }])).toBe("sent");
  });
});

describe("bodyFor", () => {
  it("is the preview without the expiry suffix", () => {
    const expiring = msg({ plaintext: "soon gone", expires_at: new Date(Date.now() + 3_600_000).toISOString() });
    expect(bodyFor(expiring)).toBe("soon gone");
    expect(previewFor(expiring)).toMatch(/^soon gone · ⏳ /);
    expect(bodyFor(msg({ type: "chat.attachment", metadata: { attachment_name: "a.pdf" } }))).toBe("📎 a.pdf");
    expect(bodyFor(msg({ plaintext: null }))).toBe("🔒 Could not decrypt");
    // EPIC-032 T12: a classical-only envelope from a sender pinned as post-quantum.
    expect(bodyFor(msg({ plaintext: null, pqRefused: "missing" }))).toMatch(/post-quantum signature/);
  });
});

describe("markCovers", () => {
  it("compares positions, breaking a shared second on id", () => {
    const mark = { timestamp: "2026-01-15T09:00:00Z", id: "m2" };
    expect(markCovers(mark, "2026-01-15T08:59:59Z", "zzz")).toBe(true);
    expect(markCovers(mark, "2026-01-15T09:00:00Z", "m1")).toBe(true);
    expect(markCovers(mark, "2026-01-15T09:00:00Z", "m2")).toBe(true);
    expect(markCovers(mark, "2026-01-15T09:00:00Z", "m3")).toBe(false);
    expect(markCovers(mark, "2026-01-15T09:00:01Z", "a")).toBe(false);
    expect(markCovers(null, "2026-01-15T09:00:00Z", "m1")).toBe(false);
  });
});

describe("unreadTotal", () => {
  const store = [
    msg({ id: "b1", timestamp: "2026-01-15T09:00:00Z" }),
    msg({ id: "b2", timestamp: "2026-01-15T09:01:00Z" }),
    msg({ id: "mine", sender: ME, recipient: "bob.example.org", timestamp: "2026-01-15T09:02:00Z" }),
    msg({ id: "c1", sender: "carol.example.org", timestamp: "2026-01-15T09:03:00Z" }),
    msg({ id: "g1", sender: "dave.example.org", group_verified: true, metadata: { group: "crew.poweur.net" },
      timestamp: "2026-01-15T09:04:00Z" }),
    msg({ id: "anon", sender: "", timestamp: "2026-01-15T09:05:00Z" }),
  ];

  it("counts every signed message from someone else when nothing is read", () => {
    expect(unreadTotal(store, ME)).toBe(4);
    expect(unreadTotal(store, ME, undefined)).toBe(4);
  });

  it("stops counting what each conversation's mark covers, groups by group", () => {
    expect(unreadTotal(store, ME, {
      "bob.example.org": { timestamp: "2026-01-15T09:00:00Z", id: "b1" },
      "crew.poweur.net": { timestamp: "2026-01-15T09:04:00Z", id: "g1" },
    })).toBe(2);
  });

  it("reaches zero once everything is read", () => {
    expect(unreadTotal(store, ME, {
      "bob.example.org": { timestamp: "2026-01-15T09:01:00Z", id: "b2" },
      "carol.example.org": { timestamp: "2026-01-15T09:03:00Z", id: "c1" },
      "crew.poweur.net": { timestamp: "2026-01-15T09:04:00Z", id: "g1" },
    })).toBe(0);
  });
});

describe("contact handshakes stay out of chat counts", () => {
  const store = [
    msg({ id: "req", type: "sys.contact.request", plaintext: "hi, it's bob", timestamp: "2026-01-15T09:00:00Z" }),
    msg({ id: "acc", type: "sys.contact.accept", plaintext: "accepted", timestamp: "2026-01-15T09:01:00Z" }),
    msg({ id: "chat", plaintext: "actual chat", timestamp: "2026-01-15T09:02:00Z" }),
  ];

  it("counts a request on Contacts only, never as an unread message", () => {
    expect(unreadTotal(store, ME)).toBe(1);
  });

  it("does not render the handshake as a bubble", () => {
    expect(threadMessages(store, ME, "bob.example.org").map((m) => m.id)).toEqual(["chat"]);
  });
});
