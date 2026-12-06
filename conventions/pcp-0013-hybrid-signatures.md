# PCP-0013 — Hybrid post-quantum signatures (Ed25519 + ML-DSA-65)

- **Status:** draft (EPIC-032 E32-T10–T12)
- **Owner:** poweur core
- **Registry entries:** none (an `id.json` statement, an envelope field and a contact pin)
- **Extends:** PCP-0002 (identity document), PCP-0004 (contacts), PCP-0012 (KEM statement)

## Why

Every signature today is Ed25519. A signature only has to hold until it is checked, so a
future attacker who can forge Ed25519 learns nothing from old signatures. What that attacker
*can* do is substitute: publish an identity document with their own keys, or a KEM statement
with their own X-Wing key, which undoes PCP-0012 for every later message. This PCP adds
ML-DSA-65 (FIPS 204) beside Ed25519, with both required wherever the post-quantum one is
present. The decision record with sizes and timings is in EPIC-032 (E32-T10).

## 1. The key

- **Derivation:** `pq_seed = HKDF-SHA256(master_seed, salt = none, info = "poweur/v1/pq-sign",
  32 bytes)`, the same scheme as the signing, encryption and KEM keys, so existing seed backups
  cover it. The ML-DSA-65 keypair is FIPS 204 `ML-DSA.KeyGen_internal(pq_seed)`.
- Identities without a master seed keep a random 32-byte seed in `<identity>.pq` beside their
  keys (CLI and TS keystore), like `.kem`.
- **Text form:** `mldsa65:` + base64url (no padding) of the 1952-byte public key.
- **Signing** is FIPS 204 pure ML-DSA with a context string, deterministic variant (no added
  randomness), so shared vectors are reproducible across implementations.

## 2. The `pq_sig` statement in `id.json`

Like `kem`, it sits outside the document's canonical bytes, so verifiers that predate it ignore
it and the Ed25519 document signature is unchanged.

```json
"pq_sig": {
  "alg": "ml-dsa-65",
  "public_key": "mldsa65:…",
  "created_at": "2026-12-06T10:00:00Z",
  "document_hash": "<base64url SHA-256 of the document's canonical bytes>",
  "kem_hash": "<KEMKeyHash of the document's X-Wing key; omitted when it has none>",
  "signature": "<base64url Ed25519 by the document key>",
  "pq_signature": "<base64url ML-DSA-65 by public_key>",
  "previous_pq_signature": "<base64url ML-DSA-65 by the key being replaced; only on a change>"
}
```

Both signatures (and `previous_pq_signature`) cover the same bytes, lines joined by `\n`:

```
poweur/pq-sig/v1
<identity, lowercase>
<alg>
<public_key>
<created_at>
<document_hash>
<kem_hash, or empty>
```

The ML-DSA context string is `poweur/identity/v1`.

**Verification** (Go `IdentityDocument.VerifiedPQKey`, TS `verifiedPQKey`): `alg` is
`ml-dsa-65`; `created_at` is RFC 3339; `public_key` parses; `document_hash` matches the
document's canonical bytes; `kem_hash` matches the document's verified KEM key (or both are
absent); the Ed25519 signature verifies under the document's `public_key`; the ML-DSA signature
verifies under `public_key`. A statement that fails any of these is invalid.

Because the ML-DSA signature covers the document hash and the KEM hash, a verifier that checks
it holds the whole document, and the X-Wing key messages are sealed to, under a post-quantum
signature.

## 3. Relay rules

- `PUT /identities/{id}/pq` with `{"kem": <optional KEM statement>, "pq_sig": <statement>}`
  applies both at once. The relay checks the statement against the stored document with the new
  KEM statement in place, refuses an earlier `created_at` than the published one, and applies
  the succession rule below.
- `PUT /identities/{id}/kem` on a document that has a `pq_sig` is refused with
  `409 pq_statement_required`: changing the KEM key alone would leave a statement that no
  longer verifies.
- Registration and rotation documents carrying a `pq_sig` must carry a valid one.
- **Succession:** once an identity has a valid statement, a new document or statement must carry
  a valid one (`pq_statement_required`), and one with a different ML-DSA key must carry
  `previous_pq_signature` by the previous key (`pq_succession_refused`). So a forged Ed25519
  signature alone can neither drop nor replace the post-quantum key. Rotation (`key rotate`)
  moves to a new seed and therefore a new ML-DSA key, signed by the old one.

## 4. Verifiers and pins

- **Resolvers** refuse a fetched document whose `pq_sig` is present but invalid. Its relay
  accepts only valid ones, so a broken one was altered on the way.
- **Contacts** get `pinned_pq_sig_key` = `sha256:` + base64url SHA-256 of the raw ML-DSA key
  (PCP-0004), set the first time a contact's document carries a valid statement. A changed key
  is re-pinned with a note (its relay required the previous key's signature). A pinned contact
  whose document no longer carries a valid statement is a downgrade: senders refuse, and the
  user may clear the pin (CLI `--accept-new-key`, SDK `acceptDowngrade`, web dialog). A
  document built from DNS records alone is unsigned and is not judged.

## 5. Not covered (yet)

Session proofs, relay sign-in, EPIC-008/022 sign-in assertions, drive manifests and share
grants keep Ed25519 alone; E32-T10 records why. Envelopes are §6.

## 6. Message envelopes (E32-T12)

- **Field:** `pq_signature` on the message envelope (`POST /messages`, group fan-out, pickup):
  base64 (standard, padded, like `signature`) ML-DSA-65 by the sender identity's `pq_sig` key
  over the **same canonical string** the Ed25519 `signature` covers, with ML-DSA context
  `poweur/message/v1`. It sits outside the canonical string. A session-signed envelope still
  carries the identity's ML-DSA signature: the session key is Ed25519 only.
- **Senders** with an ML-DSA seed add it to every envelope (+4.4 KB).
- **Relays** check it when present against the ML-DSA key in the sender's identity document
  (local, cached, or re-resolved once when the cached key fails, after a rotation) and refuse a
  failure with `401 invalid_pq_signature`. When the document they see carries no ML-DSA key
  (not published yet, or a DNS-only answer, which is unsigned) they pass the field on: the
  recipient's rule is the one that counts. Relays do not require it.
- **Recipients** (Go `CheckEnvelopePQ`, TS `checkEnvelopePQ`): an envelope from a contact with
  `pinned_pq_sig_key` must carry a `pq_signature` that verifies under the key the sender's
  current document publishes (a changed key is accepted as §4 accepts it). A missing or invalid
  one, or a document with no valid statement, means the envelope is not opened: the CLI shows
  it as refused, the SDK returns it with `pqRefused` and no plaintext, the web shows it as not
  opened. Envelopes from contacts without the pin are not checked.
- **DNS-only identities:** a document built from DNS records is unsigned and cannot carry a
  statement, so verifiers fetch the identity's relay copy and use it when it is signed by the
  key DNS confirmed, matches the DNS kemhash commitment, and its `pq_sig` (if any) verifies
  (Go `AdoptSignedDocument`, TS `adoptSignedDocument`).

## Compatibility

Old verifiers ignore `pq_sig` and `pq_signature`. Documents grow by about 7 KB (11 KB during a key change), so
resolvers accept documents up to 32 KB (was 16 KB).

## Reference

- Go: `packages/identity/pqsig.go`, `pqenvelope.go`, `contacts_pq.go`; relay
  `apps/api/internal/relay/pq.go`; CLI `apps/cli/internal/cli/pq_envelope.go`
- TS: `packages/client-ts/src/pqsig.ts`, `src/crypto/mldsa.ts`, `Contacts.checkEnvelopes`
- Vectors: `packages/identity/testdata/vectors/pq-statements.json` (statement and envelope)
- FIPS 204 (ML-DSA); `@noble/post-quantum`; `github.com/cloudflare/circl/sign/mldsa/mldsa65`
