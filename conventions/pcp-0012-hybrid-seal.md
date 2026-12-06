# PCP-0012 — Hybrid post-quantum seal (`xwing-chacha20-poly1305`) and the KEM key statement

- **Status:** draft (EPIC-032 E32-T1)
- **Owner:** poweur core
- **Registry entries:** none (a seal algorithm, an `id.json` statement and a DNS record; no
  message types or app ids)
- **Extends:** PCP-0002 (identity document), PCP-0004 (contacts, inbox policy)

## Why

Every seal today (`x25519-chacha20-poly1305`) rests on X25519 alone. Relays store sealed
messages, drive keys, group keys and email blobs, and recipient keys are long-lived, so whoever
copies that ciphertext now can open it if X25519 ever falls, whether to a quantum computer or to a
classical attack on 256-bit curves. This PCP adds a second seal whose key agreement is
**X-Wing**: ML-KEM-768 and X25519 combined, so opening it needs both broken. The seal is hybrid,
never ML-KEM alone, because structured lattices carry their own open questions (Anthropic's
2026-12-01 paper).

## Threat model

| Attacker | Covered by |
|---|---|
| Copies ciphertext now (relay operator, bucket leak, network tap), breaks X25519 later | X-Wing: the ML-KEM-768 half still protects the key |
| Copies ciphertext now, breaks ML-KEM later | X-Wing: the X25519 half still protects it, as today |
| Breaks both | Out of scope |
| Active, now: strips the KEM statement from `id.json` so senders fall back to v1 | Downgrade rules below: the `pq` contact pin, `require_pq`, and the DNS commitment |
| Active, now: swaps in their own KEM key | The statement is signed by the identity's Ed25519 key. Forging it needs Ed25519 broken *while the message is being sent*, which harvest-now-decrypt-later does not give anyone. EPIC-032 tier 2 moves the binding under a hybrid signature |

## 1. X-Wing

X-Wing is exactly `draft-connolly-cfrg-xwing-kem-11`:

- Decapsulation (private) key: a 32-byte seed. Encapsulation (public) key: 1216 bytes
  (`pk_M` 1184 ‖ `pk_X` 32). Ciphertext: 1120 bytes (`ct_M` 1088 ‖ `ct_X` 32). Shared secret:
  32 bytes.
- `expand(sk) = SHAKE256(sk, 96)`. ML-KEM-768 `KeyGen_internal(d = [0:32], z = [32:64])`,
  X25519 private key `[64:96]`.
- `ss = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ 5c2e2f2f5e5c)`.

Implementations MUST pass the draft's test vectors, kept frozen in
`packages/identity/testdata/vectors/xwing.json`.

**Encoding.** A public key in text is `xwing:` followed by the base64url encoding (no padding)
of its 1216 bytes, the way `x25519:` prefixes encryption keys today.

## 2. Seal v2: `xwing-chacha20-poly1305`

Inputs: the recipient's X-Wing public key `pk`, the plaintext, a seal domain and its context.
The domains and their context rules are exactly v1's (`poweur/msg/v1` takes no context;
`poweur/drive/seal/v1`, `poweur/drive/name/v1`, `poweur/drive/record/v1`,
`poweur/group/key/v1`, `poweur/email/blob/v1`, `poweur/email/upload/v1` require one), plus
`poweur/pairing/seed/v1` (§6; requires one). The algorithm name, not the domain string,
separates v2 from v1.

```
(ss, enc)  = X-Wing.Encapsulate(pk)                  # enc: 1120 bytes
th         = SHA-256(enc ‖ pk)
key        = HKDF-SHA256(ikm = ss, salt = th,
                         info = "xwing-chacha20-poly1305\n" ‖ domain, L = 32)
nonce      = random(12)
aad        = "xwing-chacha20-poly1305\n" ‖ domain ‖ "\n" ‖ th ‖ context
ciphertext = ChaCha20-Poly1305(key, nonce, plaintext, aad)
```

**Wire shape: the same three fields as v1.** A v2 seal is

```json
{ "alg": "xwing-chacha20-poly1305", "ephemeral_public_key": "<base64url enc>", "nonce": "<base64url>" }
```

next to `ciphertext` / the envelope `payload`. `ephemeral_public_key` carries the X-Wing
encapsulation `enc`. HPKE uses the same name for this value, and it contains the X25519
ephemeral public key as its last 32 bytes. Keeping the field names means:

- relays already in production, which require `alg`, `ephemeral_public_key` and `nonce` and do
  not check `alg`, store and route v2 envelopes unchanged;
- the envelope canonical signing string (`enc:<alg>:<eph>:<nonce>`) and `SealedDocument`
  (history) need no new form.

The only size change is `ephemeral_public_key`: 1494 base64url characters instead of 43.

**Opening** recomputes `pk` from the recipient's seed, decapsulates, and checks the tag.
Receivers MUST pick the construction by `alg` and reject any other value. A wrong-length `enc`
or `nonce` is an authentication failure, never a fallback to v1.

## 3. The KEM key

### Derivation

`sk = HKDF-SHA256(ikm = seed, salt = empty, info = "poweur/v1/kem", L = 32)`. This is the same
derivation as `poweur/v1/sign`, `poweur/v1/enc` and `poweur/v1/vault` (`DeriveSeedKey`), so an
identity's existing seed backup, enrollments and recovery kit already cover the new key. An
identity without a master seed (older CLI keyfiles) generates a random 32-byte `sk` and stores it
next to its X25519 key.

### The `kem` statement in `id.json`

```json
{
  "version": 1,
  "identity": "alice.poweur.net",
  "public_key": "ed25519:…",
  "encryption_public_key": "x25519:…",
  "…": "…",
  "signature": "…",
  "kem": {
    "alg": "xwing",
    "public_key": "xwing:…",
    "created_at": "2026-12-03T12:00:00Z",
    "signature": "…"
  }
}
```

- `kem` sits **outside** the document's canonical bytes. `CanonicalBytes` lists its fields
  explicitly, so a field inside it would fail every verifier that predates this PCP. Old clients
  ignore unknown top-level fields and keep working.
- `signature` is Ed25519, base64url, by the document's current `public_key`, over the UTF-8
  bytes of

  ```
  poweur/kem/v1
  <identity>
  <alg>
  <public_key>
  <created_at>
  ```

  (lines joined by `\n`, no trailing newline).
- A statement is **valid** when `alg` is `xwing`, `public_key` decodes to 1216 bytes, the
  identity line equals the document's `identity`, `created_at` is RFC 3339, and the signature
  verifies under the document's `public_key`. Clients treat an invalid statement as absent and
  say so in diagnostics. They never use its key.
- **Rotation.** When the signing key rotates, the client re-signs the statement with the new
  key, since it holds the seed. A statement signed only by a `previous_keys` entry is invalid.
  Changing the KEM key itself is a new statement with a new `created_at`.
- Relays keep the statement as they keep the rest of `id.json` (raw bytes). A relay that hosts
  the identity MAY reject a document whose `kem` is present but invalid.

### DNS commitment

DNS TXT strings are 255 bytes and a 1622-character key does not fit sensibly, so DNS carries a
commitment, not the key. At `_poweur-enc.<identity>`, next to `poweur-enckey=`:

```
poweur-kemhash=<base64url SHA-256 of the 1216 raw key bytes>
```

If the record exists and the web document's valid statement does not match it, resolution fails
closed, as PCP-0002 already does for signing and encryption keys. If the record is absent, the
web value stands. A resolution that has only DNS has no KEM key. Clients then use the
last-known-good document (EPIC-029 identity store); failing that they MAY fetch the identity's
document from the relay DNS names (`GET /identities/{id}`) and take its statement only when it
names the same identity key DNS returned, verifies against it, and matches `poweur-kemhash` when
DNS has one. A relay can withhold a statement this way, but not forge one. Otherwise clients
follow the downgrade rules.

## 4. Choosing v1 or v2, and downgrades

**Senders.**

1. If the recipient's document (fresh or last-known-good) has a valid `kem` statement, the
   sender MUST seal v2.
2. If it has none, the sender seals v1, **unless** the sender's contacts mark the recipient
   `pq` (below). In that case the sender MUST NOT seal v1 on its own. It refuses the send and
   tells the user the recipient's post-quantum key is missing; only an explicit choice by the
   user (CLI `--accept-new-key`, the web's "Send without post-quantum" dialog, SDK
   `checkPQPin(id, { acceptDowngrade: true })`) clears the `pq` flag and lets v1 through.
3. A sender MAY offer a per-send "post-quantum only" switch (SDK `send(..., { requirePQ: true })`)
   that refuses v1 outright.

**Contacts (PCP-0004).** A contact entry gains `pq: true` the first time the client verifies a
`kem` statement for that identity. Only the user clears it, explicitly. A later document without
a statement, or with an invalid one, is a downgrade: clients warn, and under rule 2 they refuse
to send.

The entry also records `pinned_kem_key: "sha256:<base64url SHA-256 of the 1216 key bytes>"` (the
`poweur-kemhash` value). A different X-Wing key under a valid statement is re-pinned with a note
to the user, not refused: the statement is signed by the identity key, and the signing-key pin
(PCP-0004) already holds that key to account. `pinned_pq_sig_key` pins the post-quantum
signing key, which also signs the KEM key ([PCP-0013](pcp-0013-hybrid-signatures.md)).

**Receivers.** Receivers open both v1 and v2. They MAY mark v1 messages "not post-quantum
protected" in the UI.

**Inbox policy (PCP-0004).** `inbox-policy.json` gains an optional `require_pq: true`. A relay
enforcing it rejects envelopes to that recipient whose `encryption.alg` is not
`xwing-chacha20-poly1305`, with `422 pq_required`. The relay can enforce this because `alg` is
plaintext and covered by the sender's signature.

## 5. Limits

- `ephemeral_public_key` for v2: exactly 1120 bytes once decoded. Relays MAY check this when
  `alg` is v2.
- A v2 envelope is about 1.5 KB larger than v1. The relay's 512 KB message limit is unaffected.
  PCP-0004's 4 KB limit on `sys.contact.request` payloads counts the payload only, not the
  encryption block, so it is unaffected too.

## 6. Pairing: moving the seed to a new device

The seed derives every key, the X-Wing key included, so pairing (EPIC-011 E11-T8, commit then
reveal) must not move it under X25519 alone: one recorded pairing plus a later X25519 break
would open every hybrid seal of the identity.

- The new device's ephemeral key `K` is an X-Wing public key, 1216 bytes, sent as unpadded
  base64url like before. The commitment `C = SHA-256("poweur/v2/enroll-commit\n" ‖ K ‖ "\n" ‖ r)`
  and the six digits cover it unchanged. A 32-byte `K` is an X25519 key from an older build.
- The approver seals the 32-byte seed with seal v2, domain `poweur/pairing/seed/v1`, context
  = `C` (its base64url string as UTF-8), and delivers
  `{"alg":"xwing-chacha20-poly1305","ciphertext":…,"ephemeralPublicKey":…,"nonce":…}`.
- A new device that offered an X-Wing key accepts only that shape. It never opens a v1 seal.
- For a 32-byte `K` the approver MUST refuse unless the person approving explicitly allows a
  classical transfer, after being told why it is weaker. It then sends what older builds
  expect: seal v1, domain `poweur/msg/v1`, no `alg`.
- Relays accept a revealed `K` of 32 or 1216 bytes.

## Compatibility

- Old clients and relays carry v2 envelopes but cannot open them. Senders only choose v2 for
  recipients whose clients published a `kem` statement, which only clients that open v2 do.
- `kem` statements are invisible to old verifiers.
- The email bridge checks `alg` explicitly and must accept v2 before users publish statements
  (E32-T4).

## Reference

Go: `packages/identity/xwing.go` (X-Wing), `packages/identity/seal_v2.go` (seal v2).
TS: `packages/client-ts/src/crypto/xwing.ts` (`@noble/post-quantum` `ml_kem768_x25519`).
Vectors: `packages/identity/testdata/vectors/xwing.json` (frozen, from the draft),
`packages/identity/testdata/vectors/seal-v2.json` (generated by the Go tests, opened and
reproduced by the TS tests).
Statement: `packages/identity/kem.go`, `packages/client-ts/src/kem.ts`, vectors
`kem-statements.json`. Pairing: `packages/identity/pairing.go` (`SealPairingSeed`,
`OpenPairingSeed`), `packages/client-ts/src/enroll.ts`. Downgrade rules: E32-T5 and E32-T13.
