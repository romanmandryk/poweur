---
id: cryptography
sidebar_position: 4
title: Cryptography
---

# Cryptography

This page lists every cryptographic primitive Poweur uses, and whether it holds up against a
future quantum computer. EPIC-032 (December 2026) moved everything an attacker could record
today and decrypt later onto **hybrid** schemes: a classical algorithm and a post-quantum one
together, so breaking either one alone is not enough.

**Why hybrid and not post-quantum alone.** No public break of X25519, Ed25519, P-256 or RSA
exists. But in December 2026 US agencies told national security systems to move to
post-quantum cryptography at once, and a theoretical attack on structured lattices (the maths
under ML-KEM and ML-DSA) was published the same week. Pairing the two families covers both
risks.

## The two kinds of risk

- **Record now, decrypt later.** Ciphertext stored on a relay or captured on the wire today can
  be opened by whoever breaks the key exchange later. This can't be fixed after the fact, so
  every seal is now post-quantum hybrid.
- **Forgery after a break.** A signature only has to hold until it is checked. Breaking Ed25519
  later reveals nothing about the past, but would let someone impersonate an identity from then
  on. So identity documents and message envelopes now carry an ML-DSA signature too, and
  contacts that have seen one refuse to go back.

## Primitives

### Encryption at rest and end to end

| Purpose | Primitive | Post-quantum | Notes |
|---|---|---|---|
| Message payloads | **Seal v2:** X-Wing (ML-KEM-768 + X25519) + HKDF-SHA256 + ChaCha20-Poly1305, alg `xwing-chacha20-poly1305` | **Yes (hybrid)** | PCP-0012. Used whenever the recipient publishes an X-Wing key |
| Message payloads, older | Seal v1: X25519 + HKDF-SHA256 + ChaCha20-Poly1305, alg `x25519-chacha20-poly1305` | No | Read for old data and for recipients without an X-Wing key. After `SEAL_V1_UNTIL` the relay refuses v1 to recipients that publish one. An inbox policy with `require_pq` refuses it now |
| Drive node keys, names, records, shares | Seal v2 (domain-separated) | **Yes (hybrid)** | Old v1 wraps are re-wrapped (`poweur drive rewrap`, web Settings); collection removes the old copies |
| Message history and read state | Seal v2 to yourself | **Yes (hybrid)** | `poweur history rewrap` re-seals logs written before v2 |
| Group epoch keys | Seal v2 | **Yes (hybrid)** | |
| Email blobs and uploads | Seal v2 | **Yes (hybrid)** | |
| Device pairing (moving the seed) | Seal v2 | **Yes (hybrid)** | A classical pairing needs explicit consent, because the seed derives every key |
| Content encryption | ChaCha20-Poly1305, AES-256-GCM | Yes | 256-bit symmetric keys keep a wide margin against Grover's algorithm |

### Signatures

| Purpose | Primitive | Post-quantum | Notes |
|---|---|---|---|
| Identity documents (`id.json`) | Ed25519 + **ML-DSA-65** `pq_sig` statement | **Yes (hybrid)** | PCP-0013. The ML-DSA signature covers the document and its X-Wing key; the relay won't accept dropping or replacing the ML-DSA key without the previous key's signature |
| Message envelopes | Ed25519 + optional **ML-DSA-65** `pq_signature` | **Yes (hybrid)** | PCP-0013 §6. Recipients that pinned a sender's ML-DSA key refuse envelopes without it |
| Session proofs, relay sign-in, "Sign in with Poweur" assertions | Ed25519 | Not yet | Live and short-lived, so there is nothing to record now and forge later. Planned once ML-DSA keys are everywhere |
| Drive manifests and share grants | Ed25519 | Not yet | Checked live by the relay, which accepts commits only from the author. The most frequent signature, where 3.3 KB each costs most |
| Group documents, KEM statements | Ed25519 | Covered | The KEM statement is bound by the ML-DSA statement's `kem_hash` |

### Keys and passwords

| Purpose | Primitive | Post-quantum | Notes |
|---|---|---|---|
| Key derivation | HKDF-SHA256 from one 32-byte seed (`poweur/v1/sign`, `/enc`, `/kem`, `/pq-sign`, `/vault`) | Yes | One seed backup covers every key, including the post-quantum ones |
| CLI key files | scrypt + AES-256-GCM | Yes | |
| Web vault at rest | HKDF-SHA256 + AES-256-GCM, unlocked by a passkey (WebAuthn PRF) or a password | Yes | WebCrypto has no ML-KEM or ML-DSA yet, so the X-Wing and ML-DSA seeds sit in page memory while the vault is unlocked, like the X25519 key already does |
| Fingerprints, hashes | SHA-256 | Yes | |

### Edges we don't fully control

| Purpose | Primitive | Post-quantum | Why |
|---|---|---|---|
| TLS to our endpoints | TLS 1.3 with `X25519MLKEM768` | **Yes (hybrid)** | Go and Caddy negotiate it by default; CI fails if the Caddy config narrows it (`tls-pq-check`). Behind Cloudflare, the edge offers it; the Cloudflare-to-origin hop can't be checked from outside |
| Web Push payloads | P-256 ECDH + aes128gcm (RFC 8291) | **No** | Browsers set the algorithm. Payloads therefore carry no message content: only the identity, the kind of event, a count and a time |
| WebAuthn passkeys | ES256, EdDSA, RS256 | **No** | The authenticator decides. A passkey proves presence in a live ceremony; nothing recorded today helps forge one later |
| OAuth / OIDC bridge tokens | RS256 with RSA-3072, or ES384 (P-384) | No | Clients choose from what JOSE libraries support. Tokens are short-lived. ML-DSA for JOSE is tracked and will be added when clients support it |

## Downgrade protection

- Contacts pin a peer's X-Wing key (`pinned_kem_key`) and ML-DSA key (`pinned_pq_sig_key`) the
  first time they see them. If a pinned peer's identity later stops offering them, sending is
  refused until the user confirms (CLI `--accept-new-key`, web dialog, SDK `acceptDowngrade`).
- Received envelopes from a pinned peer without a valid ML-DSA signature are not opened.
- Identities on their own domains may publish a `poweur-kemhash` DNS record, so a relay can
  withhold their X-Wing key but not substitute one.

## Specifications

- PCP-0012: post-quantum seal (X-Wing)
- PCP-0013: hybrid signatures (Ed25519 + ML-DSA-65)
- [Key management and recovery](key-management.md)
- [TLS configuration](tls.md)

Libraries: Go uses the standard library's `crypto/mlkem` and `github.com/cloudflare/circl` for
ML-DSA-65 (until Go 1.27's `crypto/mldsa`); TypeScript uses `@noble/post-quantum`. Both sides
are checked against shared test vectors.
