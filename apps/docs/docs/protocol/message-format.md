---
id: message-format
sidebar_position: 4
title: Message Format
---

# Message Format

An Poweur ID message is a JSON object that carries the sender identity, recipient identity, payload, and a cryptographic signature. The payload is always end-to-end encrypted between sender and recipient: the relay never sees plaintext, and any message that reaches the relay without an `encryption` envelope is rejected with `400 encryption_required` before routing.

## Message Fields

| Field | Type | Description |
|-------|------|-------------|
| `id` | string | **Required.** Client-assigned unique message id (ULID-shaped). Bound into the signed canonical string and used as the inbox storage key on the recipient relay so acks can refer back to a verifiable identifier |
| `sender` | string | Fully qualified identity subdomain of the sender (`alice.poweur.net`) |
| `recipient` | string | Fully qualified identity subdomain of the recipient (`bob.example.org`) |
| `timestamp` | string | ISO 8601 UTC timestamp of message creation (`2026-03-28T12:00:00Z`) |
| `payload` | string | Base64url of the AEAD ciphertext (always — plaintext is rejected) |
| `signature` | string | Base64-encoded Ed25519 signature over the canonical fields |
| `pq_signature` | string | Optional. Base64-encoded ML-DSA-65 signature by the sender identity's post-quantum key over the same canonical string. See [Post-quantum signature](#post-quantum-signature) |
| `session_id` | string | Optional. Identifies the short-lived session whose key signed this message |
| `session_proof` | object | Optional. Self-contained proof that the session key was authorized by the identity key. See [Session Proof](#session-proof) |
| `encryption` | object | **Required.** End-to-end encryption envelope (`alg`, `ephemeral_public_key`, `nonce`). See [End-to-End Encryption](#end-to-end-encryption) |
| `type` | string | Optional. Envelope-level message type. Absent means `chat.text`. See [Typed Messages](#typed-messages) |
| `thread_id` | string | Optional. Groups messages into a conversation thread. Opaque to the relay |
| `expires_at` | string | Optional. RFC3339 instant after which the sender considers the message stale |
| `metadata` | object | Optional. Flat `string → string` map of **plaintext** routing metadata |

`id`, `sender`, `recipient`, `timestamp`, `payload`, `signature`, and `encryption` are always required. `session_id` is optional at the protocol level but present on every routine CLI- and mobile-produced message; identity-signed sends omit it.

`type`, `thread_id`, `expires_at` and `metadata` are all optional, all signed, and all independently omissible — see [Typed Messages](#typed-messages). Relays and clients must ignore unknown top-level fields unless a newer protocol version marks them as mandatory.

## Wire Format Example

Encrypted, session-signed message (the common case):

```json
{
  "id":        "msg_01j9xkay7g000000000000000",
  "sender":    "alice.poweur.net",
  "recipient": "bob.example.org",
  "timestamp": "2026-03-28T12:00:00Z",
  "payload":   "b29LaWxvNC4xN...base64url ciphertext...",
  "signature": "MEUCIQDzK3Lm9...base64 signature...",
  "session_id": "sess_01j9xk...",
  "session_proof": {
    "session_public_key":  "sHxPq...base64url...",
    "issued_at":           "2026-03-28T08:00:00Z",
    "expires_at":          "2026-03-29T08:00:00Z",
    "nonce":               "mE3k...",
    "identity_signature":  "cVz...base64..."
  },
  "encryption": {
    "alg":                  "x25519-chacha20-poly1305",
    "ephemeral_public_key": "kY0u...base64url...",
    "nonce":                "iNv1...base64url..."
  }
}
```

The wire format is **UTF-8 encoded JSON**. All messages and API responses use `application/json` content type.

## Maximum Payload Size

The maximum message payload size is **512 KB** (524,288 bytes), measured on the ciphertext. This limit is enforced by the relay at ingress, before any parsing or signature verification, to keep the rejection path cheap. Requests exceeding this limit receive `413 Content Too Large`.

## Canonical Signing String

Before sending, the client constructs a canonical string by concatenating the following lines in order, each separated by a single newline (`\n`):

```
<sender>
<recipient>
<timestamp>
<payload>
id:<message_id>
session:<session_id>                              # if session_id is present
enc:<alg>:<ephemeral_public_key>:<nonce>          # if encryption is present
type:<type>                                       # if type is present
thread:<thread_id>                                # if thread_id is present
expires:<expires_at>                              # if expires_at is present
meta:<key>:<value>                                # one line per metadata entry, keys ascending
```

The `id` line is always present (the client-assigned message id is mandatory). Lines for absent optional fields are **omitted**, not included as empty strings. In normal operation the `enc:` line is always present (encryption is mandatory) and the `session:` line is present whenever the client uses the session-signed path. Identity-signed sends drop only the `session:` line.

### Ordering rules

The order above is fixed and the list is **append-only**: a future field is added at the end, never inserted between existing lines. Three rules follow, and every implementation depends on all three.

1. **A line exists only when its field is set.** There is no empty-string form, no placeholder and no null.
2. **Each optional field is independent.** A message may carry `thread:` with no `type:` before it. The optional lines are not a block that appears together.
3. **New fields are appended.** A client that sets none of `type`, `thread_id`, `expires_at` or `metadata` produces exactly the string every earlier protocol revision produced.

Rule 3 is the whole compatibility story, and it is why this revision needs no version number on the wire. An old client (which cannot set the new fields) is verified unchanged by a new relay; a new client that happens to set none of them is verified unchanged by an old relay. The presence of a field — not a protocol version — is what selects the new behaviour.

`metadata` contributes one `meta:<key>:<value>` line per entry, **sorted by key, ascending**. Keys are restricted to lowercase ASCII (see below), so a byte-wise sort in Go and a UTF-16 code-unit sort in JavaScript produce the same order; values contain no control characters, so the `meta:` line needs no escaping scheme.

For the encrypted example above the canonical string is:

```
alice.poweur.net
bob.example.org
2026-03-28T12:00:00Z
b29LaWxvNC4xN...base64url ciphertext...
id:msg_01j9xkay7g000000000000000
session:sess_01j9xk...
enc:x25519-chacha20-poly1305:kY0u...base64url...:iNv1...base64url...
```

Note: there is no trailing newline.

## Signing

1. Construct the canonical string as above.
2. Sign the canonical string with:
   - the **session private key** when `session_id` is set (the normal MVP path), or
   - the **long-lived identity private key** when no session is in use (headless agents that opt out of sessions).
3. Base64-encode the 64-byte signature (standard base64, RFC 4648 §4).
4. Place the encoded signature in the `signature` field.

The timestamp is included in the signed payload to prevent trivial replay. Binding `session_id`, `encryption`, and the ciphertext into the canonical string prevents an attacker from re-using a signature for a different session, cipher state, or ciphertext.

### Choosing a signing key

The sender picks the signing key per message. Relays MUST accept either path: the presence of `session_id` in the envelope is sufficient to disambiguate which public key the relay verifies against, and no explicit discriminator field is required.

| Path | When | Envelope shape | Verifying key |
|------|------|----------------|---------------|
| Session-signed (default) | Routine interactive use; mobile | `session_id` present, optional `session_proof` | Session Ed25519 public key (from cache or `session_proof`) |
| Identity-signed | Headless agents, rarely-sent messages, offline-prepared envelopes | `session_id` omitted, `session_proof` omitted | Long-lived identity Ed25519 public key (from DNS `_poweur.<sender>` or peer relay) |

The CLI exposes this choice via `poweur send --sign-with=session|identity` (default `session`). Identity-signed sends skip session registration entirely — no `POST /sessions` round-trip, no passkey prompt on mobile, and nothing is written to the local session cache. The trade-off is that every identity-signed message is cryptographically bound to the long-lived key, which forgoes the forward-secrecy benefit of rotating short-lived session keys.

## Verification

When a relay receives a message, it verifies as follows:

1. Extract `sender` and (optionally) `session_id` from the message.
2. Resolve the verifying public key:
   - If `session_id` is present, look it up in the session cache. If not found **and** `session_proof` is present, verify the proof against the sender's long-lived identity key (DNS: `_poweur.<sender>`) and cache the resulting session. If the session is missing and no proof is supplied, reject with `401 session_expired` so the client can re-register.
   - If `session_id` is absent, fetch the sender's long-lived public key directly from DNS (with a peer-relay fallback via `GET /identities/:identity`).
3. Reconstruct the canonical string exactly as the sender did, including the `session:` and `enc:` lines when the corresponding fields are present.
4. Verify the signature with the resolved public key.
5. If verification fails, reject with `401 Unauthorized`.

Relays forwarding messages on behalf of another relay do **not** re-sign. The sending relay MUST attach `session_proof` to a session-signed envelope before forwarding it to a peer relay, so the peer can verify without sharing session state. Clients MAY also attach the proof directly so the first hop can verify without any cross-relay API call.

## Post-quantum signature

Senders whose identity publishes an ML-DSA-65 key (a `pq_sig` statement, PCP-0013) also sign
the canonical string with it, using the ML-DSA context `poweur/message/v1`, and put the result
in `pq_signature`. It is not part of the canonical string. Session-signed envelopes carry it
too: the session key is Ed25519 only, so the identity's ML-DSA key signs.

- The relay checks it when present, against the ML-DSA key in the sender's document, and
  refuses a failure with `401 invalid_pq_signature`. It does not require it.
- A recipient that pinned the sender's ML-DSA key (`pinned_pq_sig_key`) requires it: an
  envelope signed with Ed25519 alone is not opened, because that is all someone who forged
  the classical key could send. See PCP-0013 §6.

## Session Proof

`session_proof` is the set of inputs that were used to register the session, plus the identity signature produced over them. Any relay can verify it by fetching the sender's long-lived key from DNS and checking the signature over the canonical session-registration string:

```
session-registration
<identity>
<session_public_key>
<issued_at>
<expires_at>
<nonce>
```

The proof is produced once at session registration and re-used on every outbound message until the session expires. See [Session & Passkey Flow](/protocol/identity-model#sessions) for details.

## Typed Messages

`type`, `thread_id`, `expires_at` and `metadata` are the envelope's four **plaintext, signed** extension fields. Every one of them is visible to both relays on the path; none of them may carry anything private. They exist because the relay has to make routing decisions it cannot make by reading the payload — the payload is end-to-end encrypted and the relay never sees it.

### `type`

The message type. **Absent means `chat.text`** — absence is the wire encoding of the default, and clients SHOULD leave `type` off for ordinary chat rather than writing `chat.text` explicitly. Both forms are valid and mean the same thing, but only the absent form produces the canonical string a pre-typing client produces.

Shape: two or more dot-separated segments of lowercase letters, digits and inner hyphens (`chat.text`, `chat.attachment`, `net.poweur.tasks.assigned`). A bare single word is rejected, so every type carries a namespace that says who owns it. Maximum 64 bytes.

**`sys.*` is reserved for the platform.** No application may define one. A relay refuses an envelope whose `sys.*` type it does not know with `400 unsupported_type` rather than forwarding it — otherwise an application could mint `sys.contact.request` and borrow the relay's routing authority, since every client treats that type as a consent gesture. The registered set lives in [`conventions/registry.json`](https://github.com/romanmandryk/poweur/blob/master/conventions/registry.json):

| Type | Purpose |
|------|---------|
| `sys.contact.request` | Opening gesture from a stranger |
| `sys.contact.accept` | Answer to a request |
| `sys.contact.block` | Block notice |
| `sys.share.offer` / `sys.share.accept` / `sys.share.revoked` | Share grant lifecycle |
| `sys.sync.changed` | Sync journal notification |
| `sys.abuse.report` | Abuse report |
| `sys.auth.request` | Sign-in prompt from an OAuth bridge the recipient trusts (EPIC-022); admitted only from `trusted_auth_services`, must carry `expires_at` ≤ 10 minutes ahead, never archived |

Everything **outside** `sys.*` is opaque to the relay: it stores and forwards a `chat.text`, a `chat.attachment` and an application's own `net.example.thing` identically and has no opinion about their contents. An application ships a new message type without a relay release.

### `thread_id`

Groups messages into a conversation thread. Entirely **opaque to the relay**: it never invents one, never rewrites one, and reads nothing into its value. Clients choose the identifier; a message with no `thread_id` belongs to the conversation's default (flat) thread.

Allowed characters: `A–Z a–z 0–9 _ - . : @ + ~`, maximum 128 bytes. The restriction exists because the canonical string puts the value on a line of its own — a control character in it would make the signing input ambiguous.

### `expires_at`

RFC3339 instant after which the sender considers the message stale. It is signed, so nobody on the path can alter it. After verifying the signature, a relay refuses an expired envelope with `410 message_expired`; outboxes treat that as permanent and discard the entry. Reference clients render a live countdown while the message remains useful.

### `metadata`

A small, flat map of strings — never nested objects, arrays or numbers.

| Limit | Value |
|-------|-------|
| Keys | 16 |
| Key length | 40 bytes; `a–z 0–9 _ - .`, and `_ - .` may not lead |
| Value length | 256 bytes; no control characters (`< 0x20`, `0x7f`) |
| Total | 2048 bytes once serialized |

Values are flat strings rather than arbitrary JSON on purpose. Two implementations signing "the same JSON object" would have to agree on key order, number formatting, unicode escaping and nesting; a flat map of printable strings has exactly one serialization in every language, which is what a signature over it needs. A caller who wants structure encodes it into a value and owns its stability.

`metadata` is **plaintext**. It is addressing, not content.

### Subjects

A message may carry an optional **subject** (EPIC-009 E09-T13, [PCP-0009](https://github.com/romanmandryk/poweur/blob/master/conventions/pcp-0009-subject-lines.md)). The subject is content, so it lives **inside the encrypted payload** — never in `thread_id` or `metadata`, which both relays read. The relay learns at most that the sender flagged a structured body, not what the subject says.

**Encoding.** A message with a subject has the plaintext

```text
Subject: Q3 budget

the numbers are attached
```

and the signed metadata entry `body_format: headers-v1`. Without that flag the plaintext is plain text exactly as before, so a body that happens to start with `Subject:` is never misread and a message without a subject is byte-identical to one from a client that predates subjects. An older client ignores the metadata and shows the header line above the text.

**Parsing.** Read `Name: value` lines (names `A–Z a–z 0–9 -`, case-insensitive) up to the first blank line (`\n\n`). v1 defines only `Subject`; unknown names are ignored. A flagged plaintext that does not parse — no blank line, a line without a colon, a subject over the limit — renders **whole** as the text with no subject. Content is never dropped.

**Limits.** UTF-8, trimmed, no control characters (C0, C1, DEL, U+2028, U+2029), at most 256 bytes. An empty subject means "no subject": the sender sets neither the header nor the flag. Only `chat.text` carries a subject in v1.

**Threads.** `thread_id` is the grouping key; the subject is its label. Starting a new subject mints a fresh random `thread_id` (a ULID for 1:1, `GroupThreadID(group, <ulid>)` for groups — see [Group messaging](group-messaging.md)) and is **never derived from the subject text**: a hash of the subject in a plaintext field could be guessed by dictionary. Replies keep the `thread_id`, so a reply from a client that drops the subject still lands in the right conversation. A conversation's displayed subject is the newest subject seen in it, and changing the subject on a reply starts a new thread.

**Grouping key**, in order: `thread_id` → `subj:<normalized subject>` (for a message with a subject but no thread, e.g. from the email bridge) → the default thread `""`. Normalizing trims, collapses whitespace, lowercases rune by rune and strips repeated `Re:` / `Fwd:` / `Fw:` / `Aw:` / `Sv:` prefixes (also counted forms such as `Re[2]:`). Clients do not add `Re:` themselves.

**Read state.** `read-state.json` gains an optional `threads: {<peer>: {<thread key>: mark}}`. A message is read when either its peer mark or its thread mark covers it; advancing a peer mark prunes the thread marks it covers. A writer that drops `threads` only makes messages more unread.

Go (`packages/identity/subject.go`) is canonical; `@poweur/client` conforms through `testdata/vectors/message-subject.json` and `history-threads.json`.

### Attachments

The v1 plaintext file/path-grant attachment format is retired. Attachment send/open
is unavailable during the storage transition. E20-T11 restores it using a sealed
file and per-file node share, with name, MIME and content key inside the encrypted
message payload. Exact metadata revision and interoperability tests must ship with
that implementation; see [Storage v2](../files/storage-v2.md).

### Relay behaviour

A relay implementing this revision:

1. Validates the four fields for shape at ingress, **before** signature verification — these are cheap syntactic checks on plaintext, and an envelope whose metadata carries a newline has no unambiguous canonical string to verify against. Failures return `400 invalid_message` naming the field.
2. Rejects an unregistered `sys.*` type with `400 unsupported_type`.
3. Consults a **per-type inbox-policy hook** for `sys.contact.request` and `sys.contact.accept` in every inbox mode (blocked senders are still rejected first; accepted contacts still deliver ordinary chat). Other types consult the hook only when the inbox is closed to the sender. A type with no hook is rejected, which is what a closed inbox means.
4. Stores and returns all four fields **verbatim**. It must: the recipient recomputes the canonical string to verify the signature, so a relay that dropped `thread_id` would turn every threaded message into a downstream signature failure.

### Client behaviour

A client that receives a type it does not implement MUST NOT render its payload as chat text. The reference clients show a generic line — `app message from <sender> (<type>)` — because a chat UI has no idea how to present an application's payload and showing the plaintext would show the user someone else's JSON.

## End-to-End Encryption

Messages are **always** end-to-end encrypted. The recipient must have a published X25519 encryption key at `_poweur-enc.<recipient>`; if they do not, senders refuse to send and relays reject the envelope. The relay only ever sees ciphertext plus routing metadata.

The encryption suite:

- **Key agreement:** X25519 ECDH between a sender-generated ephemeral keypair and the recipient's long-lived X25519 public key.
- **Key derivation:** HKDF-SHA256 with `salt = ephemeral_public_key || recipient_public_key` and `info = "poweur/msg/v1"`, producing a 32-byte key.
- **Cipher:** ChaCha20-Poly1305 with a random 12-byte nonce and additional authenticated data `"poweur/msg/v1\n" || ephemeral_public_key || recipient_public_key`.
- **Envelope:** ciphertext (base64url) in `payload`; `ephemeral_public_key` and `nonce` (base64url) in `encryption`; `alg` is the fixed string `x25519-chacha20-poly1305`.

There is no plaintext fallback. When the recipient's `_poweur-enc.<identity>` TXT record is missing, clients abort with an error. Relays additionally enforce this on the server side: `POST /messages` without `encryption.alg`, `encryption.ephemeral_public_key`, and `encryption.nonce` is rejected with `400 encryption_required` before signature verification or rate-limiting runs.

Future versions may replace `x25519-chacha20-poly1305` with a stronger suite. The `alg` string is the version marker; clients must reject envelopes whose `alg` they do not implement.

## Inbox Message Format

When a client retrieves messages via `GET /messages/:identity`, each message preserves the original client-assigned `id` (relays do not rewrite it). All envelope fields (including `encryption`, `session_id`, `type`, `thread_id`, `expires_at` and `metadata`) are preserved verbatim, and the response also carries an `acks` array drained alongside `messages` (see [Delivery Acks](/protocol/delivery-acks)):

```json
{
  "messages": [
    {
      "id":        "msg_01j9xk7q2f000000000000000",
      "sender":    "bob.example.org",
      "recipient": "alice.poweur.net",
      "timestamp": "2026-03-28T12:00:00Z",
      "payload":   "b29LaWxvNC4xN...base64url ciphertext...",
      "signature": "MEUCIQDzK3Lm9...base64 signature...",
      "session_id": "sess_01j9xk...",
      "encryption": {
        "alg":                  "x25519-chacha20-poly1305",
        "ephemeral_public_key": "kY0u...base64url...",
        "nonce":                "iNv1...base64url..."
      }
    }
  ],
  "acks": []
}
```

The `id` field is the client-assigned id from the original send and IS part of the signed canonical string, so receiving clients can rely on it as a stable, signature-bound message identifier. Clients should still verify the signature on received messages before displaying them, even if the relay has already verified it at ingress, and decrypt with their local X25519 private key.

## Related

- [Identity Model](/protocol/identity-model)
- [DNS Records](/protocol/dns-records)
- [Interoperability](/protocol/interoperability)
- [Routing](/protocol/routing)
- [API Reference](/relay/api-reference)
