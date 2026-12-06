# EPIC-032 — Post-quantum hybrid cryptography: hybrid sealing first, hybrid identity signatures next

- **Status:** all tasks done 2026-12-06 (PR 93), with the follow-ups below left open; proposed 2026-12-03
- **Priority:** P0 for tier 1 (sealing: harvest-now-decrypt-later exposure is live today), P1 for
  tier 2 (signatures), P2 for tier 3 (edges)
- **Depends on:** EPIC-001 (identity document, resolution), EPIC-011 (seed, devices, rotation),
  EPIC-020 (drive encryption, key records), EPIC-024 (group keys), EPIC-023 (email bridge seals),
  EPIC-029 (identity store; the `RelaySet` pattern for statements outside canonical bytes)
- **Touches:** `packages/identity`, `packages/identity/drive`, `packages/client-ts`, `apps/api`
  (relay), `apps/cli`, `apps/web`, `apps/email/bridge`, `apps/oauth/bridge`, `apps/integration`,
  `apps/docs`, `conventions` (PCP-0002, new PCP for the hybrid seal)

## Progress

| Task | Status | Notes |
|------|--------|-------|
| **Tier 1 — hybrid sealing (confidentiality)** | | |
| E32-T1 Spec: hybrid seal, KEM key statement, downgrade rules, threat model | done 2026-12-03 | [PCP-0012](../conventions/pcp-0012-hybrid-seal.md) (draft) |
| E32-T2 Hybrid KEM primitive + seal v2 (Go + TS), shared vectors | done 2026-12-03 | SDK 0.2.22; Go `xwing.go`, `seal_v2.go`; TS `crypto/xwing.ts`; vectors `xwing.json`, `seal-v2.json`. Phone benchmark open |
| E32-T3 Seed-derived KEM key; `kem` statement in `id.json`; DNS commitment | done 2026-12-04 | outside `CanonicalBytes`; `PUT /identities/{id}/kem`; `poweur identity kem`; vectors `kem-statements.json` |
| E32-T4 Relay and email bridge accept both seal algorithms | done 2026-12-04 | smaller than planned: v2 keeps v1's wire shape, so relays already carry it; email bridge allowlist + size check left |
| E32-T5 Senders seal hybrid when the recipient advertises it (CLI, SDK, web) | done 2026-12-04 | every send path picks v2 from a verified statement; DNS-only identities take it from their relay; `require_pq` on relay; OpenClaw 0.1.4 |
| E32-T6 Drive: hybrid node-key seals; re-wrap job; purge old wraps | done 2026-12-06 | node X-Wing keys; `drive rewrap` (CLI, TS CLI, SDK, web); daily relay GC with journal redaction; bucket scan in integration |
| E32-T7 Group keys: hybrid epoch keys | done 2026-12-06 | version 2 keyrings with X-Wing epoch keys (Go, CLI, SDK); `group rotate`; v1 keyrings still open |
| E32-T8 Email bridge: hybrid blob and upload seals | done 2026-12-04 | bridge 0.1.4 |
| E32-T9 Retention review: what classical ciphertext we keep, and for how long | done 2026-12-06 | inventory in `deploy/README.md`; `SEAL_V1_UNTIL` on relays; picking the date is open |
| **Tier 2 — hybrid signatures (authenticity)** | | |
| E32-T10 Spike: signature scheme and sizes (ML-DSA-65 vs SLH-DSA, where each goes) | done 2026-12-06 | Ed25519 + ML-DSA-65; documents and envelopes now, sign-in and manifests later. Phone benchmark open |
| E32-T11 Identity document v2: hybrid-signed canonical form | done 2026-12-06 | `pq_sig` statement (PCP-0013) beside the v1 document; relay succession rules; contact pins |
| E32-T12 Hybrid signatures on envelopes, session proofs and sign-in | done 2026-12-06 | envelopes: `pq_signature`, relay checks, pinned recipients refuse classical-only (CLI, SDK, web). Session proofs and sign-in deferred per T10 |
| E32-T13 Contacts: pin the PQ keys; refuse downgrade for PQ-capable contacts | done 2026-12-04 | `pq` / `pinned_kem_key`; refused unless the user accepts (CLI `--accept-new-key`, web dialog, SDK `acceptDowngrade`) |
| **Tier 3 — edges** | | |
| E32-T14 Web Push: keep message content out of push payloads | done 2026-12-06 | audit clean: identity, kind, count, time; topic hashed. Test pins the fields; no code change |
| E32-T15 OAuth bridge: RSA-3072 now; add a PQ or P-384 signing alg when clients support it | done 2026-12-06 | RSA-3072, ES384 in JWKS and per client; bridge 0.2.7. ML-DSA JOSE tracked, not shipped |
| E32-T16 TLS: assert hybrid key exchange on our endpoints | done 2026-12-06 | `tls-pq-check`; CI against the pinned Caddy; production checked 2026-12-06 (Cloudflare edge). Cloudflare → origin hop not visible from outside |
| E32-T17 Integration journeys and docs | done 2026-12-06 | `docs/security/cryptography.md`, linked from `SECURITY.md`; integration journeys per task |
| **Added 2026-12-03 after T2** | | |
| E32-T18 Pairing: move the seed to a new device under X-Wing | done 2026-12-04 | the seed derives the KEM key, so a classical pairing undoes everything; ships with T3 |
| E32-T19 Message history and read state on seal v2; re-wrap | done 2026-12-06 | `history.ts`, `history_drive.go`: self-seals at rest in the drive |

**Left open after T1–T19** (each needs something this PR can't provide):

- Phone benchmark for X-Wing and ML-DSA-65 (T2, T10): needs a real device.
- The `SEAL_V1_UNTIL` date (T9): an operator decision, once clients that seal v2 have spread.
- The Cloudflare → origin TLS hop (T16): not observable from outside; check in the Cloudflare
  dashboard (origin certificate and "Full (strict)").
- The email bridge's own identity publishes no `pq_sig` statement yet, so mail it sends carries
  no ML-DSA envelope signature.
- Session proofs, sign-in assertions, drive manifests and share grants stay Ed25519 (T10).

**Order:** T1 → T2 → T3 + T18 (together) → T4 → T5 → T6–T8, T19 (parallel) → T9. T10 can start alongside T1;
T11–T13 follow T10. T14–T16 are independent and small. T17 grows with each task.

## Goal

Make sure nothing Poweur stores or relays today can be decrypted later by an attacker with a
quantum computer or a new classical attack on elliptic curves. After that, make identity
signatures survive the same attacks. Concretely:

1. **Every new message, drive key, group key and email blob is sealed with a hybrid KEM**
   (X25519 + ML-KEM-768). Decrypting it requires breaking *both* halves.
2. **Data already at rest is re-wrapped** so that a copy of the relay or bucket taken later does
   not expose it, and the old classical wraps are deleted.
3. **Identity documents and, where it is affordable, messages carry hybrid signatures**, so a
   future Ed25519 break does not let anyone impersonate an ID.
4. **Nothing changes for users.** Same seed, same backup, same names. Old clients keep working
   during the transition. New clients will not quietly fall back to classical crypto for contacts
   they know support the hybrid schemes.

## Background (2026-12-03)

### Why now

- On 2026-12-02 the NSA, together with the White House cyber office and CISA, told National
  Security Systems to move to post-quantum cryptography *immediately*, after frontier AI labs
  privately disclosed "discoveries that impact the security of some cryptography currently in
  use". Reports say the guidance flags every elliptic curve except P-384 and P-521, and EdDSA.
  Amazon, Apple, Cloudflare, Google, Microsoft, OpenAI, Oracle and Anthropic publicly backed it.
- Cloudflare's CEO told operators to treat RSA and ECC as potentially compromised.
- On 2026-12-01 Anthropic published a *theoretical* attack on structured lattices, the maths
  under ML-KEM and ML-DSA. It is far from practical, but it is the reason this epic uses
  **hybrid** schemes throughout and never ML-KEM or ML-DSA alone.
- No public break of RSA, P-256 or Curve25519 has been shown. This epic assumes one may come
  without warning, and that ciphertext captured today is the part we can't fix afterwards.

### What we use today

| Purpose | Primitive | Where | Exposure |
|---|---|---|---|
| Message payloads | X25519 ephemeral-static + HKDF-SHA256 + ChaCha20-Poly1305 (`x25519-chacha20-poly1305`) | `packages/identity/seal.go` (`MessageSealDomain`), `client-ts/src/crypto`, `apps/cli/internal/crypto` | **High.** The relay stores ciphertext and the recipient key is long-lived, so there is no forward secrecy for the recipient. One break of X25519 opens every stored and captured message |
| Drive node keys, names, records | same seal (`DriveSealDomain`, `DriveNameDomain`, `DriveRecordDomain`) | `packages/identity/drive/*`, `client-ts/src/drive` | **High.** The whole drive sits on the relay or S3 (Hetzner `poweur1`) |
| Group epoch keys | same seal (`GroupKeyDomain`) | `packages/identity/groupkeys.go` | **High** |
| Email blobs and uploads | same seal (`EmailBlobSealDomain`, `EmailUploadSealDomain`) | `packages/identity/email.go`, `apps/email/bridge` | **High** |
| Identity, envelope, session and sign-in signatures | Ed25519 | `packages/identity/doc.go`, `envelope.go`, web vault (`crypto.subtle` Ed25519, non-extractable) | **Medium-high.** A break can't touch the past, but it lets anyone impersonate any ID afterwards. Ed25519 is the root of trust |
| Key derivation | HKDF-SHA256 from one 32-byte seed (`poweur/v1/sign`, `/enc`, `/vault`) | `packages/identity/seed.go` | Fine (symmetric) |
| Keyfile at rest | scrypt + AES-256-GCM | `apps/cli/internal/identity/keyfile.go` | Fine |
| Web Push payloads | P-256 ECDH + aes128gcm (RFC 8291) | `apps/api/internal/webpush` | Medium. The algorithm is set by browsers |
| WebAuthn | ES256 / RS256 | `apps/api/internal/relay/webauthn.go` | Low. The authenticator decides |
| OAuth bridge tokens | RS256, RSA-2048, rotating | `apps/oauth/bridge/keys.go` | Low. Tokens are short-lived |
| Transport | TLS 1.2+ (Go 1.25/1.26 negotiates `X25519MLKEM768` on TLS 1.3 by default); Caddy / Cloudflare in front | `resolve.go`, bridges | OK |

### What is already in our favour

- **Seal algorithms are versioned and named.** `EnvelopeEncryption.Alg` carries
  `x25519-chacha20-poly1305` (`identity.SealAlgorithm`, TS `ENCRYPTION_ALG`), and seals are
  domain-separated (`poweur/msg/v1`, `poweur/drive/seal/v1`, …). A second algorithm can sit
  alongside the first.
- **Every key comes from one seed** (`DeriveSeedKey`, HKDF with a per-purpose info string that is
  "versioned so a future scheme can coexist"). A PQ key derived as `poweur/v1/kem` needs no new
  backup, no new enrollment and no new recovery path. Existing seed backups already cover it.
- **`id.json` can carry self-signed statements outside its canonical bytes.** Both verifiers
  ignore unknown top-level fields, and EPIC-029 E29-T8 uses the same route for `RelaySet`. A new
  field *inside* `CanonicalBytes` would fail every old verifier, so tier 1 must not put one there.
- **Libraries exist.** Go has `crypto/mlkem` (ML-KEM-768) in the standard library since 1.24, and
  `crypto/sha3`. TS has `@noble/post-quantum` from the same author as the `@noble/curves`,
  `@noble/hashes` and `@noble/ciphers` we already ship.

### What makes it harder

- **Sizes.** An X-Wing public key is 1216 bytes and its ciphertext 1120 bytes, against 32 + 32
  today: about 1.5 KB more base64 per sealed object. ML-DSA-65 signatures are 3309 bytes and
  SLH-DSA-SHA2-128s signatures 7856 bytes, against 64.
- **DNS TXT fallback.** `_poweur-enc.<id>` holds `poweur-enckey=` today. A 1.6 KB base64 key
  needs several TXT strings and pushes responses past safe UDP sizes, so DNS gets a commitment
  (hash), not the key.
- **The web vault's Ed25519 key is a non-extractable WebCrypto key.** Browsers have no ML-DSA or
  ML-KEM in WebCrypto yet, so the PQ private keys would live in JS memory. That is a step down
  from today for the signing key, and T10 must weigh it.
- **Ciphertext captured before T5 ships can't be saved.** We can only shorten how long we keep
  classical ciphertext (T9), and re-wrap what is at rest (T6).

## Design direction

- **Hybrid KEM = X-Wing** (`draft-connolly-cfrg-xwing-kem`: ML-KEM-768 + X25519, SHA3-256
  combiner). It is a fixed construction with published test vectors, rather than a home-made
  combiner, and it is secure while either half holds. Its private key is a 32-byte seed, which
  fits our HKDF derivation exactly.
- **Seal v2 = `xwing-chacha20-poly1305`** (decided in PCP-0012). It works like v1, with the
  X-Wing shared secret in place of the X25519 one: HKDF-SHA256 with salt
  `SHA-256(enc ‖ pk)`, and the algorithm name bound into both the HKDF info and the AAD. The
  domain strings stay v1's, because the algorithm name already separates the two seals.
  **The payload keeps v1's three fields,** with the 1120-byte X-Wing encapsulation in
  `ephemeral_public_key`. Relays in production require exactly those fields and don't check
  `alg`, so they carry v2 unchanged, and neither the envelope's canonical signing string nor
  `SealedDocument` needs a new form.
- **The KEM key reaches senders in a self-signed `kem` statement in `id.json`**, outside the
  canonical bytes, signed by the identity's Ed25519 key over a domain-separated encoding. Binding
  a PQ key with a classical signature is acceptable for confidentiality. Forging it needs an
  *active* attack while the message is being sent, which harvest-now-decrypt-later doesn't give
  anyone. Tier 2 moves the statement under the hybrid-signed document v2.
- **Downgrade protection.** Once a client has seen a contact's `kem` statement, it pins "PQ
  capable" next to `pinned_key`. A later document without the statement gets a warning, and
  under `require_pq` the client refuses. Senders never choose v1 for a recipient who advertises
  v2.
- **Signatures (tier 2), pending the T10 spike.** The working assumption is Ed25519 + ML-DSA-65
  hybrid for envelopes and session proofs. For identity documents, which are signed rarely and
  verified often, consider Ed25519 + SLH-DSA (hash-based, no lattice assumption), given the
  lattice news. Both halves must verify.
- **No new secrets.** Every new key comes from the existing seed through the same HKDF
  derivation (`poweur/v1/kem`, later `poweur/v1/sig-mldsa`, …).

## Tasks

### E32-T1 — Spec: hybrid seal, KEM key statement, downgrade rules, threat model

Write a new PCP (next free number in `conventions/registry.json`) and extend PCP-0002.

- [x] Threat model: harvest-now-decrypt-later, a later break of Ed25519 / X25519 (quantum or
      classical), a later break of ML-KEM / ML-DSA (the lattice paper), active downgrade by a
      relay or network attacker
- [x] Seal v2 wire format: algorithm id, fields, base64url encoding, HKDF inputs, `/v2` domains
- [x] The `kem` statement: fields (`alg`, `public_key`, `created_at`, `signature`), signing
      domain, where it sits in `id.json`, and how it rotates with `previous_keys`
- [x] The DNS commitment record (`_poweur-enc.<id>` gains `poweur-kemhash=<sha256>`) and the rule
      when web and DNS disagree (fail closed, as PCP-0002 already does for keys)
- [x] Downgrade rules for senders, receivers and contact pins; `require_pq` policy flag
- [x] Sizes and limits: envelope size caps on the relay and email bridge

**Acceptance:** the PCP is merged with status *draft*, and T2–T9 can be built from it without
open questions.

### E32-T2 — Hybrid KEM primitive + seal v2 (Go + TS), shared vectors

- [x] Go: X-Wing on `crypto/mlkem` + `curve25519` + `crypto/sha3` in `packages/identity`
      (`xwing.go`). Known-answer tests use `crypto/mlkem/mlkemtest` in a `go1.26` test file
      only (`xwing_kat_test.go`)
- [x] TS: `@noble/post-quantum` 0.7.1 `ml_kem768_x25519`, which is X-Wing, in
      `client-ts/src/crypto/xwing.ts`
- [x] Both pass the X-Wing draft's published test vectors
- [x] `SealV2` / `OpenSealV2` / `OpenSealAny` in Go; `sealV2WithDomain` / `openSealV2WithDomain` / `openSealAny` in TS (v1 domains, PCP-0012)
- [x] Shared conformance vectors for seal v2 (same pattern as `resolve-store.json`): Go seals →
      TS opens and TS seals → Go opens, plus tampered-ciphertext and wrong-domain failures
- [ ] Benchmarks: seal and open time on desktop and on a mid-range phone (Capacitor shell).
      Desktop (M-series, 1 KB message): Go seal v2 0.17 ms (v1 0.09 ms), open 0.23 ms; TS
      (noble) seal 1.5 ms, open 1.6 ms. Phone still open

**Acceptance:** vectors pass in both languages. No call site uses v2 yet.

### E32-T3 — Seed-derived KEM key; `kem` statement in `id.json`; DNS commitment

- [x] `DeriveKEMKey(seed)` with info `poweur/v1/kem` (Go + TS)
- [x] Build, sign and verify the `kem` statement; `ParseDocument` / `parseDocument` expose it,
      and old verifiers still accept the document unchanged
- [x] Relay: registration and document updates keep the statement; `wellknown.go` serves it
- [x] CLI, SDK and web publish the statement for existing IDs on next unlock (no user action)
- [x] Resolver: reads `poweur-kemhash=` and fails closed on mismatch
- [x] EPIC-029 identity store keeps the statement in last-known-good documents
- [x] `did:web` document (`didweb.go`) lists the KEM key as a key-agreement method

Done: Go `kem.go` (derive, statement, `VerifiedKEMKey`, `AttachKEMStatement`), relay
`PUT /identities/{id}/kem` (`relay/kem.go`; refuses rollback and a rotation that drops the
statement), CLI `identity create` / `key rotate` sign one and `poweur identity kem` publishes for
older IDs, SDK `ensureKEMPublished()` and `.kem` / `.seed` key files, web derives the key from the
vault seed and publishes after unlock. Web identities from before EPIC-011 (no seed in the vault)
get no KEM key until they move onto a seed.

**Acceptance:** an existing ID gains a verified `kem` statement after one unlock, and an old CLI
build still resolves and messages it.

### E32-T4 — Relay and email bridge accept both seal algorithms

- [x] Relay envelope validation accepts `xwing-chacha20-poly1305` (`apps/api/internal/relay`)
- [x] Email bridge stops rejecting anything other than `identity.SealAlgorithm`
      (`apps/email/bridge/relay.go`)
- [x] Envelope size limits per T1
- [x] Integration test (`apps/integration`): a v2-sealed message crosses two real local relays (with T5, once the CLI sends v2)
- [x] Bump relay and email bridge patch versions

Done: relays never checked `alg`; they now refuse a v2 envelope whose encapsulation is not 1120
bytes (`checkSealShape`, `invalid_encryption`). The bridge opens both (`OpenSealAny`).

**Acceptance:** relays and the bridge route v2 envelopes. v1 still works.

### E32-T5 — Senders seal hybrid when the recipient advertises it (CLI, SDK, web)

- [x] CLI, SDK and web pick v2 when the recipient's document has a verified `kem` statement,
      on **every** send path: direct messages, contact requests, anonymous sends (CLI
      `anon.go`, identity-page form `PublicAnonymous.tsx` via SDK `sendAnonymous`), group
      fan-out (`groupmsg.go`, SDK `groups.ts`), new chats (`NewChat.tsx` goes through the SDK
      send), email bridge uploads (CLI and SDK), the web outbox's self-seal, and the OpenClaw
      plugin (sends through the SDK; publishes its own statement on start). Share offers move
      with T6.
      _Found while testing:_ an identity with no web host resolves from DNS alone, which carries
      only the `poweur-kemhash` commitment. Senders now fetch the statement from the identity's
      relay and accept it only when it names the DNS-confirmed key, verifies, and matches the
      commitment (`identity.AdoptKEMStatement`, PCP-0012 §3).
- [x] Receivers open both v1 and v2
- [x] Contacts gain a `pq` pin (PCP-0004); downgrade warning; `require_pq` policy (relay `422
      pq_required` on direct, anonymous and group delivery; CLI `policy set --require-pq`, TS CLI,
      SDK `setPolicy(..., { requirePQ })`, web Settings toggle)
- [x] UI: a quiet "PQ" mark on conversations with a post-quantum contact and an "Encryption" row
      on the contact panel, plus the "Post-quantum protection lost" dialog on a downgrade
- [x] Integration and Playwright journeys: v2 across two real relays with `require_pq`
      (`TestINT_PQ_SealV2AcrossRelays`), web identities v2 both ways
      (`test/e2e/post-quantum.spec.js`); v1↔v2 mixed is the relay test
      `TestRequirePQRefusesClassicalSeals`; downgrade refused in CLI, SDK and web unit tests
- [x] Bump CLI, SDK and web patch versions (already bumped once in this PR; OpenClaw 0.1.4)

**Acceptance:** two current clients exchange only v2 messages. An old client and a new one still
talk (v1). A stripped `kem` statement triggers the warning.

### E32-T6 — Drive: hybrid node-key seals; re-wrap job; purge old wraps

- [x] New node keys and share offers sealed with v2 (`DriveSealDomain`/v2); audit
      `DriveNameDomain` and `DriveRecordDomain` and move whichever use the identity KEM key
      — every node carries an X-Wing key derived from its node key (HKDF, `poweur/drive/node-kem/v1`);
      keys, names, records, links and shares seal v2 to it, the root to the identity's own X-Wing key
- [x] Client-side re-wrap job: walk key records, re-seal to v2, commit. Content is not
      re-encrypted; only the keys that wrap it change — a move in place re-seals node key, name and
      content key at the same generation (chunk encryption is bound to it); the root rotates
- [x] **Purge:** the storage v2 append log, version history and bucket backups must drop the old
      v1 wraps, or the re-wrap protects nothing. Document what the relay deletes and when — the relay
      never ran drive GC in production; it now collects daily (`DRIVE_RETENTION`, 30 days), rewrites
      old journal segments without collected envelopes or replaced shares' keys, and drops replaced
      shares; bucket backups expire after 30 days (`deploy/backup`)
- [x] Progress and resume for large drives; runs in CLI and web — nodes already post-quantum are
      skipped; progress callback in the SDK, CLI lines on stderr, a status line in web settings
- [x] Integration test: drive written under v1, re-wrapped, then verified that no v1 wrap of any
      node key is left in storage — `TestINT_PQ_DriveRewrapLeavesNoClassicalWraps` scans every
      object for v1 node-key, name and content-key wraps

Left classical, by design and documented: links made before the upgrade (recreate them), members
without an X-Wing key (re-issued on a later run), shares to groups (T7), past append records.

**Acceptance:** after the job, a full copy of the bucket contains no node key sealed only with
v1.

### E32-T7 — Group keys: hybrid epoch keys

- [x] Epoch keypairs become X-Wing keypairs; `group-key.json` publishes the hybrid public key —
      keyring and public document `version: 2`; version 1 (X25519) still opens; shared vector
      `post-quantum` in `group-keys.json`
- [x] Member and admin shares sealed with v2; earlier epochs re-sealed under the new epoch —
      members without an X-Wing key keep seal v1 until they publish one
- [x] Existing groups migrate on their next membership change, or on an explicit rotation —
      `poweur group rotate <group>`; `poweur drive rewrap` then re-issues shares to the new key
- [x] CLI `group_keys.go` and SDK `groupkeys.ts` — drive shares to a group open with either kind
      of epoch key; integration `TestINT_GROUP_SHARE_01` checks the stored keyring is all v2

**Acceptance:** a group rotated after this change has no epoch key reachable through a v1 seal.

### E32-T8 — Email bridge: hybrid blob and upload seals

- [x] `EmailBlobSealDomain` and `EmailUploadSealDomain` seals use v2 when the user advertises it
- [x] The bridge's own identity publishes a `kem` statement
- [x] Bump the email bridge `bridge.Version`

Done: shared `identity.SealFor` / `RecipientKeys` (Go) and `sealFor` / `openWithDecryptor` (TS);
bridge blobs and envelopes are v2 for PQ users, uploads to the bridge are v2 once it publishes its
key (`EnsureKEMPublished` on start, with `capabilities.json`); CLI and SDK open v2 blobs. Bridge
0.1.4.

**Acceptance:** inbound mail for a PQ-capable user is stored only under v2 seals.

### E32-T9 — Retention review: what classical ciphertext we keep, and for how long

- [x] Inventory where v1 ciphertext lives: relay inboxes, outboxes, drive logs, the email bridge
      store, bucket backups, Grafana and log pipelines (check that no payloads are logged)
- [x] Set expiry for delivered messages and old backups. Document it in `deploy/README.md`
- [x] Once most clients advertise v2: plan a date to stop sending v1 (config flag on relays):
      `SEAL_V1_UNTIL` exists; choosing the date waits for adoption and stays open

**Acceptance:** a written inventory with an expiry for each place, and the flag exists.

### E32-T10 — Spike: signature scheme and sizes

- [x] Compare Ed25519 + ML-DSA-65 and Ed25519 + SLH-DSA-SHA2-128s for each signed object:
      identity documents, envelopes, session proofs, sign-in assertions, share grants
- [ ] Measure signing and verification time on phone and desktop, and the effect on envelope and
      document size. Desktop done (below); **phone open**: needs a device run of the same
      script in the iOS/Android shell
- [x] Decide how the web vault holds PQ signing keys, since WebCrypto has no ML-DSA: JS memory,
      wrapped at rest, unwrapped per session, and what that costs against today's
      non-extractable Ed25519 key
- [x] Write a decision record into this epic

#### Decision record (2026-12-06)

**Numbers.** Apple M-series laptop, 512-byte message. Go: `crypto/mldsa` (Go 1.27) and
`crypto/ed25519`. TS: `@noble/post-quantum` 0.7.1 and `@noble/curves` in Node 22, the code the
SDK and web app run.

| Scheme | Public key | Signature | Go sign | Go verify | TS sign | TS verify |
|---|---|---|---|---|---|---|
| Ed25519 | 32 B | 64 B | 15 µs | 25 µs | 0.22 ms | 0.88 ms |
| ML-DSA-44 | 1312 B | 2420 B | 172 µs | 47 µs | 4.9 ms | 0.81 ms |
| **ML-DSA-65** | 1952 B | 3309 B | 288 µs | 74 µs | 8.4 ms | 1.3 ms |
| ML-DSA-87 | 2592 B | 4627 B | 337 µs | 119 µs | — | — |
| SLH-DSA-SHA2-128f | 32 B | 17088 B | — | — | 37 ms | 2.4 ms |
| SLH-DSA-SHA2-128s | 32 B | 7856 B | — | — | 776 ms | 0.9 ms |

**Why signatures are less urgent than seals.** A recorded seal can be opened years later; a
signature only has to hold until the moment it is checked. A future attacker who can forge
Ed25519 gains nothing from old sign-ins, session proofs or envelopes that were already
verified and acted on. Signatures need replacing before such an attacker exists, not
retroactively. What does need protecting now is anything a forged signature would let an
attacker *substitute* later: the identity document and the keys it vouches for (the X-Wing
key above all, since substituting it undoes Tier 1).

**Scheme.** Ed25519 + ML-DSA-65, both required when present ("hybrid"), everywhere. One
post-quantum scheme keeps one key, one seed derivation (`poweur/v1/pq-sign`), one code path.
SLH-DSA-128s is attractive for the identity document alone (32-byte key, conservative
hash-only assumptions) but its 0.8 s signing in JS and a second key type are not worth it while
the document also has Ed25519 beside it. ML-DSA-44 saves 900 bytes but sits at NIST level 2;
65 matches the ML-KEM-768 inside X-Wing.

**Per signed object.**

| Object | Decision | Size effect |
|---|---|---|
| Identity document (and its KEM statement) | **Hybrid now** (T11). An ML-DSA-65 statement outside the v1 canonical bytes, signed by both keys, whose ML-DSA signature covers the document and its X-Wing key | +~6.9 KB per `id.json`, fetched rarely and cached |
| Envelopes | **Hybrid now, optional field** (T12). Senders with a PQ key add `pq_signature`; the relay checks it when present; recipients that pinned the sender's PQ key require it | +4.4 KB base64 per message; 8 ms extra signing in the browser |
| Session proofs, relay sign-in, EPIC-008/022 sign-in assertions | **Not now.** Live and short-lived, so nothing to harvest; add once T11 keys are everywhere, before a forging attacker plausibly exists | — |
| Drive manifests and share grants | **Not now.** Checked when committed and when read; the relay refuses commits from anyone but the author, so a later forger still has to get past the relay's live check. Highest volume (every write), so the 3.3 KB each matters most here. Revisit with EPIC-030 | — |

**Go library.** `crypto/mldsa` needs Go 1.27; CI, the Docker images and `go.mod` files are on
1.25–1.26. Use `github.com/cloudflare/circl/sign/mldsa/mldsa65` (FIPS 204 final) until the minimum Go is 1.27, then switch: the encodings
are the same. TS keeps `@noble/post-quantum`, already a dependency for X-Wing.

**Web vault.** WebCrypto has no ML-DSA. The vault already holds the X25519 private key and
the X-Wing seed as bytes in JS memory while unlocked, wrapped with the vault key at rest, and
the Ed25519 JWK it imports as non-extractable is itself held in JS memory too. The ML-DSA seed
is held the same way: no new exposure. A script that can read vault memory while unlocked could
already sign as the user with the Ed25519 JWK.

**Acceptance:** a decision for every signed object, with numbers.

### E32-T11 — Identity document v2: hybrid-signed canonical form

- [x] `version: 2` canonical form includes the PQ signing key, the KEM key and both signatures.
      Built as a `pq_sig` statement beside the v1 document instead of a new canonical form: its
      ML-DSA signature covers the document's canonical bytes and its X-Wing key, and both keys
      sign it, so one `id.json` serves both kinds of verifier
- [x] Publish v1 and v2 side by side during the transition (v1 for old verifiers, v2 for new
      ones). Specify how resolvers prefer v2 and treat a v1-only document from a v2-capable ID as
      a downgrade: old verifiers ignore `pq_sig`; resolvers refuse a broken one; contacts pin
      `pinned_pq_sig_key` and refuse a document that loses it (CLI, SDK, web)
- [x] Rotation (`previous_keys`) covers PQ keys: a new ML-DSA key needs the previous key's
      signature (`previous_pq_signature`); the relay refuses documents that drop the statement
- [x] PCP-0002 update; shared vectors: [PCP-0013](../conventions/pcp-0013-hybrid-signatures.md)
      (extends PCP-0002), `pq-statements.json`; Go (circl) and TS (noble) produce identical
      deterministic signatures

Done: seed-derived ML-DSA-65 key (`poweur/v1/pq-sign`); `PUT /identities/{id}/pq`; CLI
`identity create`, `key rotate` and `identity kem` publish it; SDK `createIdentity` and
`ensureKEMPublished`; web vault signer holds the seed like the X-Wing seed. Identity documents
may now be 32 KB. The email bridge's own identity publishes only its KEM statement for now.

**Acceptance:** new verifiers require both signatures on v2 documents, and old verifiers are
unaffected.

### E32-T12 — Hybrid signatures on envelopes, session proofs and sign-in

- [x] Per T10: envelope field `pq_signature` (PCP-0013 §6), signed by the CLI (direct, offline
      queue, group fan-out), the SDK and the web app (through the SDK). Session proofs and
      EPIC-008 / EPIC-022 sign-in assertions stay Ed25519 per T10's decision (live and
      short-lived, nothing to harvest)
- [x] Relay verifies it when present; per-contact pins decide when it is required (CLI inbox
      refuses, SDK `pqRefused`, web "not opened")
- [x] DNS-only identities: verifiers use the relay's signed copy under the DNS-confirmed key
      (`AdoptSignedDocument`), so their statements can be pinned and checked
- [x] Versions: relay, CLI, SDK and web already bumped in this PR; the OAuth bridge is unchanged
      by this task

**Acceptance:** an envelope from a PQ-capable sender with only the Ed25519 signature is rejected
by recipients that pinned it as PQ capable.

### E32-T13 — Contacts: pin the PQ keys; refuse downgrade

- [x] PCP-0004: `pinned_kem_key`, `pinned_pq_sig_key` (reserved for T11), `pq` flag; schema
      `contacts.schema.json` and `inbox-policy.schema.json` updated
- [x] TOFU rules for the new keys: first seen is pinned; a new X-Wing key under a valid
      statement is re-pinned with a note (the statement is signed by the identity key, which the
      signing pin already guards); a missing or forged statement for a `pq` contact is refused
      (Go `CheckContactPQ` + CLI `decidePQPin`, SDK `checkContactPQ` + `Contacts.checkPQPin`,
      web `checkPinBeforeSend`)

**Acceptance:** downgrade and key-substitution tests pass in CLI, SDK and web.

### E32-T14 — Web Push: keep message content out of push payloads

- [x] Audit `apps/api/internal/webpush` and `relay/push.go`: payloads carry only a wake-up, a
      count and an opaque id, never sender names, subjects or bodies. Found: `v`, `identity`
      (the device's own), `kind`, `count`, `ts`; no message id. The `Topic` header is a hash.
      `TestPushPayloadCarriesOnlyAWakeUp` fails on any new field
- [x] Bump the relay patch version if anything changes (nothing changed)

**Acceptance:** a captured push payload reveals nothing beyond "something arrived".

### E32-T15 — OAuth bridge signing keys

- [x] RSA-3072 for new signing keys (`rsaKeyBits`); existing keys retire on normal rotation
- [x] Offer ES384 in JWKS for clients that support it (`id_token_signed_response_alg`); an old
      ring gains an ES384 key on start without losing its RSA key. ML-DSA JOSE
      (`draft-ietf-cose-dilithium`) is tracked: no relying party verifies it yet
- [x] Bump the OAuth `bridge.Version` (0.2.7)

**Acceptance:** JWKS serves RSA-3072 and ES384 keys, and existing clients keep working.

### E32-T16 — TLS: assert hybrid key exchange on our endpoints

- [x] Integration check that the relay, OAuth and email bridge endpoints negotiate
      `X25519MLKEM768` (Go `tls.ConnectionState().CurveID`), through Caddy and Cloudflare:
      `apps/api/cmd/tls-pq-check`; its unit test covers Go server and client defaults (no code
      of ours sets `CurvePreferences`); CI serves the pinned `caddy:2.10.2-alpine` with default
      TLS settings and checks it, and fails if the production Caddyfile narrows key exchange
- [x] Keep `MinVersion: TLS12` for federation with arbitrary hosts; prefer TLS 1.3 among our
      own hosts: every Go client and Caddy already pick TLS 1.3 when both ends offer it, so no
      setting is needed

Production check, 2026-12-06, `tls-pq-check relay.poweur.net:443 oauth.poweur.org:443
email.poweur.org:443 relay.poweur.org:443`: all TLS 1.3 with X25519MLKEM768 at the Cloudflare
edge. The Cloudflare → Caddy hop cannot be observed from outside; Cloudflare documents
post-quantum key exchange to origins that support it, and Caddy 2.10 does.

**Acceptance:** the check runs in CI against a local Caddy, plus a manual production check
recorded here.

### E32-T17 — Integration journeys and docs

- [x] `apps/integration`: v2 across relays and under `require_pq` (`seal_v2_relays_test.go`); v1
      data read and re-wrapped (`drive_rewrap_test.go`, `history_rewrap_test.go`); classical
      pairing refused without consent (`pairing_pq_test.go`); hybrid signatures on documents
      through rotation (`rotate_export_test.go`) and envelopes, with a classical-only envelope
      from a pinned sender refused (`envelope_pq_test.go`). A send-side downgrade (a pinned
      contact's document losing its statements) can't be produced against an honest relay, which
      refuses to drop them; it is covered by unit tests (CLI `decidePQPin`, relay
      `pq_succession_refused`, SDK `checkPQPin`)
- [x] `apps/docs`: [Cryptography](../apps/docs/docs/security/cryptography.md) lists every
      primitive in the Background table, plus the new ones, with its post-quantum status and why
      Web Push, WebAuthn and the OAuth bridge aren't
- [x] `SECURITY.md`: links to the page

**Acceptance:** docs list every primitive in the Background table with its status.

### E32-T18 — Pairing: move the seed to a new device under X-Wing

Pairing v2 (EPIC-011 E11-T8, `packages/identity/pairing.go`, `client-ts/src/enroll.ts`) seals
the master seed with seal v1 to an ephemeral X25519 key and passes it through the relay. The seed
derives every key, the T3 KEM key included, so one recorded pairing plus a later X25519 break
opens every hybrid seal of that identity, past and future.

- [x] The new device's ephemeral key becomes an X-Wing keypair; the commitment and the short
      authentication string cover the X-Wing public key
- [x] The approver seals the seed with seal v2 (`poweur/pairing/seed/v1` context rules per
      PCP-0012)
- [x] Old devices that only offer an X25519 key: the approver refuses unless the user confirms a
      classical transfer, and says why
- [x] Go and TS, shared vectors; CLI, SDK and web enrollment

Done: `SealPairingSeed` / `OpenPairingSeed` (Go), `sealPairingSeed` / `openPairingSeed` (TS),
PCP-0012 §6; CLI `key approve --allow-classical`; web asks before sending to an older device.
Integration: `TestINT_PQ_PairingRefusesClassicalWithoutConsent`; SDK relay tests check the
delivered seal is v2.

**Acceptance:** a pairing transcript contains no seal of the seed that X25519 alone opens.

### E32-T19 — Message history and read state on seal v2; re-wrap

- [x] History threads and read state (`client-ts/src/history.ts`,
      `apps/cli/internal/cli/history_drive.go`) seal to the owner's X-Wing key once it exists
- [x] Readers open both; a re-wrap pass rewrites v1 history documents and drops the old copies
      (`poweur history rewrap`, `MessageHistory.rewrap()`, the web upgrade button; the relay
      drops removed logs' records from the journal at collection)
- [x] Browser-local caches (`document-store.ts`, `drive-cache.ts`) stay v1: they never leave the
      device

**Acceptance:** after the re-wrap, no history document in the drive is v1-only.

## Out of scope

- Moving WebAuthn or Web Push off P-256: browsers and authenticators decide.
- Forward secrecy for messages (ratcheting). It is worth doing, and it would further shrink the
  harvest window, but it is a separate protocol change. Propose it in EPIC-009 if wanted.
- PQ for EPIC-030 peer-to-peer transports: they should adopt seal v2 when they are designed.
