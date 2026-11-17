# EPIC-031 — Identity aliases: `alice-anything.poweur.net`, and agents that run as one

- **Status:** proposed 2026-11-16; design decisions closed 2026-11-17 (see *Decided*). T1's
  spec and threat model still gate T3 onwards
- **Priority:** P1 (every agent set-up today mints a full identity with its own recovery phrase;
  that is the wrong weight for "my assistant")
- **Depends on:** EPIC-018 (name policy), EPIC-011 (seed-derived keys, device registry, pairing),
  EPIC-028 (one-tap approvals), EPIC-020 (drive, shares, history as append files), EPIC-007
  (contacts, inbox policy), EPIC-017 (TS SDK), EPIC-008 / EPIC-022 (sign-in, OAuth bridge),
  EPIC-023 (email bridge addressing), EPIC-024 (groups)
- **Changes:** EPIC-010 E10-T1 (an owner's own agent is an alias, not a second identity with
  `operated_by`), INT-005 (the OpenClaw plugin sets up an alias)
- **Touches:** `packages/identity`, `packages/client-ts`, `apps/api` (relay), `apps/cli`,
  `apps/web`, `apps/integration`, `apps/docs`, `apps/email` (routing), `apps/oauth`, `deploy`
- **Migrations:** none. Only test identities carry a dash today (`roman-claw`, `romanman-claw`,
  `claw-agent`, `bot-agent`, `pub-alice`); they are dropped, not converted.

## Progress

| Task | Status | Notes |
|------|--------|-------|
| E31-T1 Spec, threat model, open questions closed | partial | decisions closed 2026-11-17; spec and threat model open; gate for T3–T11 |
| E31-T2 Name policy: no dash in a root name; alias grammar | open | can ship first, alone |
| E31-T3 Alias keys and the alias statement (Go + TS, vectors) | open | |
| E31-T4 Relay: create, list, remove aliases; limits; attribution | open | |
| E31-T5 Alias sessions: approve, hand over the key, renew, revoke | open | |
| E31-T6 CLI and SDK: `poweur alias …`, run as an alias | open | |
| E31-T7 Messaging: root ↔ alias, root reads alias conversations, trust rules | open | |
| E31-T8 Files: the alias folder and sharing folders with an alias | open | |
| E31-T9 Web: Aliases screen, *Show alias conversations*, Files, badges | open | |
| E31-T10 Agents: E10-T1 and the OpenClaw plugin move to aliases | open | |
| E31-T11 Sign-in and email for aliases | open | sign-in by session key exists; email routes `root+alias@` |
| E31-T12 Integration and Playwright journeys | open | throughout |

**Order:** T2 → T1 → T3 → T4/T5 → T6 → T7/T8 → T9 → T10/T11; T12 alongside each.

## Goal

One convention: **in a hosted name, everything after the first dash is an alias of the name
before it.** `alice.poweur.net` owns `alice-claw.poweur.net`, `alice-shop.poweur.net` and any
other `alice-*`. Nobody else can register them, and anyone reading the address knows whose it is.

An alias is the light way to give an agent, a script or a second role an address:

- it is created by the root ID in one step, with no passkey and no recovery phrase of its own;
- whoever runs it holds a **session the root approved** (24 hours to 90 days) and nothing
  longer-lived that can sign;
- it sees only its own inbox and its own files, plus folders the root shares with it;
- the root can read everything its aliases send and receive, behind a *Show alias conversations*
  filter;
- root and alias can message each other without any trust set-up;
- to everyone else an alias is the root's: if `alice` is your contact, so is `alice-claw`, for
  messages, file shares and groups;
- an alias is a full participant — it can sign in to apps, receive email at `alice+claw@`, and
  the root can answer as it from the root's own app.

## Background (current code)

- **Names.** `packages/identity/namepolicy.go` allows `a-z 0-9 -` in a hosted handle, refuses
  edge dashes and `--`, and has an operator switch `NAME_ALLOW_HYPHEN` (default on). The dash
  carries no meaning. A few reserved labels contain one (`no-reply`, `well-known`,
  `mailer-daemon`, `mta-sts`).
- **Keys.** One 32-byte seed derives the signing key, the encryption key and the vault key
  (`packages/identity/seed.go`, info strings `poweur/v1/sign|enc|vault`). Senders encrypt to the
  identity's `encryption_public_key`; a session delegates **signing only** (EPIC-011 note on
  `SessionCreateRequest`).
- **Sessions.** `POST /sessions` takes a session public key signed by the identity key, capped
  at 24 hours (`maxSessionTTL`, `apps/api/internal/relay/sessions.go`). Sessions are tied to a
  device fingerprint, and a revoked device cannot open a new one.
- **Agents today.** EPIC-010 E10-T1 (open) describes an agent as a full Poweur ID with its own
  key pair and an `operated_by` link signed by both sides. The OpenClaw plugin (INT-005) does
  exactly that: it registers `roman-claw.poweur.net` as an unrelated identity and shows a
  recovery phrase. The link to the owner is a profile label, not something a relay enforces.
- **Why a dash and not a sub-label.** INT-005 once wrote `claw.alice.poweur.net`. A second label
  falls outside the `*.poweur.net` certificate and the wildcard host routing; `alice-claw` is one
  label and needs nothing new from DNS, TLS or the relay's host matching.

## Design direction

### Names

| | Rule |
|---|---|
| Root name | `a-z 0-9`, **no dash**. Hard rule for hosted names, not operator policy: the dash is now syntax. `NAME_ALLOW_HYPHEN` is removed. Length limits apply to the root name as today. |
| Alias name | `<root>-<alias>` in the same label. Split at the **first** dash. `<alias>` is `a-z 0-9 -`, 1–32 characters, no edge dash, no `--`; the whole label stays within 63 bytes. |
| Nesting | None. `alice-claw-work` is the alias `claw-work` of `alice`, not an alias of `alice-claw`. |
| Reserved | Reserved and blocked lists run on the whole label first (so `no-reply` stays the operator's) and on the alias part (so `alice-admin`, `alice-support` can be refused by policy). |
| Who may register | Only the root, with a request signed by the root key. A dashed label can no longer be claimed through hosted registration. |

The dash is a rule for **hosted domains**. On someone's own domain a dash already means nothing
(`my-company.com` is not an alias of `my.com`), so clients never infer an alias from spelling
alone: **an ID is an alias only if its identity document carries a valid alias statement signed
by the root.** The spelling tells a person whose it is; the statement tells software.

### Keys: derived from the root's seed, so there is nothing new to back up

The idea "no keys of its own, only approved session keys" holds for signing but not for
reading: senders encrypt to the recipient's encryption key, and a session cannot decrypt. Giving
the agent the root's encryption key would let it read everything. So:

- **Alias keys are derived from the root seed**, one HKDF step per alias:
  `poweur/v1/alias/sign/<alias>/<generation>` and `poweur/v1/alias/enc/<alias>/<generation>`.
  The root can re-derive them on any of its devices at any time; holding an alias key reveals
  nothing about the seed or about sibling aliases.
- **The alias has an ordinary identity document** with those two public keys, plus
  `alias_of: "alice.poweur.net"` and the root's signature over the alias statement. Resolvers,
  senders, other relays and the last-known-good cache (EPIC-029) treat it as any identity.
  Verifying the statement is an extra step for clients that want to show "alias of alice".
- **The alias signing key never leaves the root's devices.** The root uses it for one thing:
  signing session grants for whoever runs the alias. That is today's
  `CanonicalSessionRegistration`, unchanged.
- **The alias encryption private key is handed to the runner**, sealed to a key the runner
  generated, at approval time. It is the one long-lived secret an agent holds. It reads alias
  mail and alias files and nothing else.
- **Recovery is free.** Restoring the root from its recovery kit restores every alias. The list
  of aliases and their generations lives in the root's drive
  (`.poweur/private/aliases.json`), so a restored device knows what to derive.
- **Rotation.** Removing a runner that held the encryption key bumps the alias generation: a
  new document with `previous_keys` (EPIC-001 rotation format), shares to the alias re-sealed.
  A root seed rotation re-issues every alias the same way.

Consequence, stated plainly in the UI: the root can read and send as any of its aliases. An
alias is not a private second identity; whoever wants one of those registers another root name.

### Sessions: how something comes to run as an alias

1. **Create** (root, in the web app or `poweur alias create claw`): derive keys, publish the
   alias document, create its drive. No ceremony on any other device.
2. **Join** (runner): `poweur alias join alice-claw.poweur.net` generates a session key and a
   one-time X25519 key and prints an approve link / QR — the same link shape and approve page as
   adding a device (EPIC-011 pairing v2, EPIC-028).
3. **Approve** (root, one tap): choose how long (24 hours, 7, 30 or 90 days) and confirm what
   the alias can reach. The root signs the session grant with the alias signing key and seals
   the alias encryption key to the runner.
4. **Run.** The runner is a device of the alias in the device registry. To the relay it is a
   session of `alice-claw.poweur.net`, so inbox, drive and shares are already scoped to the
   alias; no second permission system.
5. **Renew.** The root's app lists every runner with its expiry, flags the ones ending within
   7 days (Aliases screen, plus one notice in the app), and renews with one click: a new grant
   for the same session key and the same duration, picked up by the runner on its next
   request. Nothing renews by itself and nothing happens while the root is away; an expired
   runner stops, says why, and starts again the moment the root clicks *Renew* — no new join.
6. **Revoke.** Removing the device ends the session at once (existing device revocation) and
   rotates the alias generation.

Relay cap: `ALIAS_SESSION_MAX_TTL` (default 90 days) applies only to identities with a valid
alias statement; root sessions keep the 24-hour cap.

For the same-machine case (a root that already has the CLI configured), `poweur alias create
claw --here` does steps 1–3 locally with no link.

### What the relay enforces

- Registration of `<root>-<alias>` only with the root's signature; `ALIAS_MAX_PER_ROOT`
  (default 10, `0` = unlimited, per-identity override for plans); no invite code and no proof-of-work, because the root already paid that cost.
- Storage and rate limits of an alias count against the root. A root that is held, suspended
  or deleted takes its aliases with it.
- Deleting an alias is a root-signed request; the name is free again only for the same root,
  and a re-created alias starts at the next generation.

### Messaging

- **Root ↔ alias** are implicit contacts in both directions: no stranger gate, no
  proof-of-work, no offer to accept. The alias appears in the root's Contacts under *My
  aliases*, and that thread is an ordinary conversation of the root.
- **Alias inbox policy** defaults to "root and contacts the root added"; the root can open it
  (a public bot) per alias. The root edits the alias's contacts and policy, since they are files
  in the alias drive.
- **The root reads and answers alias conversations** by opening its own session as the alias
  (it can derive the signing key) and reading the alias's history files (E20-T11). In the web
  app these are hidden until *Show alias conversations* is on, carry the alias name as a chip,
  and do not count toward unread badges or push. The composer in such a thread sends **as the
  alias** and says so ("Replying as alice-claw"); the message lands in the same history the
  agent reads, so the agent sees what its owner said for it.
- **An alias inherits the root's standing with everyone else.** Wherever a relay or client
  asks "is this sender a contact?", an alias with a valid statement counts as its root:
  if `alice` is bob's contact, `alice-claw` passes bob's inbox policy with no stranger gate
  and no proof-of-work, its share offers are treated as coming from a contact, and it can be
  added to a group like any ID. The reverse holds too: blocking `alice` blocks `alice-*`.
  Bob can still block or mute a single alias. Clients always show which alias wrote
  ("alice-claw · alias of alice"); the trust is inherited, the name is not hidden.

### Sign-in

An alias signs in to third-party apps and the OAuth bridge as itself
(`alice-claw.poweur.net`). Sign-in responses may already be signed by a session key
(`key_id: "session:<id>"` with a session proof, `packages/identity/signin.go`), so both sides
work without a new format:

- **The runner** answers a sign-in request headlessly with its alias session (CLI and SDK) —
  this is how an agent gets an account in a tool the owner uses.
- **The root's app** answers too: the approve page offers *Sign in as* alice or any of her
  aliases, and a request addressed to an alias that reaches the root's app can be approved
  there.

Relying parties that want it can read `alias_of` from the identity document and show or
group by the root; nothing requires them to.

### Email

The bridge already accepts `alice+anything@poweur.net` and delivers to alice with the tag kept
(EPIC-023 addressing). Aliases turn the tag into routing:

- `alice+claw@poweur.net` → the inbox of `alice-claw.poweur.net` **if that alias exists**;
  otherwise it stays in alice's main inbox with the tag, exactly as today. Every `alice+…`
  address is accepted, so addresses can be handed out before or without an alias.
- `alice-claw@poweur.net` (the ID spelled as an address) is the same mailbox.
- Mail an alias sends goes out as `alice-claw@poweur.net`; replies come back to the alias.
- There is no separate switch: an alias has email when its root does, and the root's filters
  and opt-out apply. Outbound quotas count against the root.
- The root sees alias email where it sees alias conversations.

### Files

- **The alias folder is the alias's own drive**, small, counted against the root's quota. The
  root sees it in Files as `Aliases/claw/` and can put files in or take them out, because it can
  derive the key that opens the drive root. The agent sees it as its home.
- **Sharing more:** an ordinary share (E20-T7) of any folder to the alias ID, with any role.
  Since the root controls both ends there is no offer round trip: the root writes the mount
  pointer into the alias drive itself, and the folder appears for the agent at once.
- **Removing access** is ordinary share revocation.

### Kinds of alias

`kind` in the alias statement — `agent`, `app`, `role` — is a label for display (identity page,
profile card: "AI agent, alias of alice.poweur.net"). It changes no rule. This replaces
`operated_by` for an owner's own agents; `operated_by` stays for stand-alone services that are
their own root identity (EPIC-010).

## Tasks

### E31-T1 — Spec, threat model, open questions closed

- [ ] `apps/docs/docs/protocol/aliases.md`: grammar, alias statement, derivation, session
      grant, renew message, relay rules, what clients display
- [ ] Threat model: stolen runner (reads alias mail and alias files until revoked; cannot mint
      sessions), malicious relay (cannot forge an alias statement), root compromise (all
      aliases), look-alike names on other domains, an alias used for spam (attribution to root)
- [x] Decide the open questions (recorded under *Decided*, 2026-11-17)
- [ ] Update `protocol/identity-model.md`, `security/key-management.md`, `web/claim-your-id.md`

**Acceptance:** spec merged; no open question left without a decision or an explicit "later".

### E31-T2 — Name policy: no dash in a root name; alias grammar

- [ ] `ValidateHandleLabel` refuses a dash for hosted root names; remove `DisallowHyphen`,
      `NAME_ALLOW_HYPHEN` and the `charset` echo of `-`; availability gains reason `alias`
      ("names with a dash are aliases; create them from the ID before the dash")
- [ ] `ParseAlias(label) (root, alias, ok)` and `ValidateAliasLabel` in `packages/identity`;
      TS twins; shared vectors (`pnpm vectors`)
- [ ] Reserved lists checked on the whole label and on the alias part
- [ ] Web claim screen and launcher: inline message for a dash
- [ ] Rename dashed fixtures in tests, docs and demo config; operator note in `deploy/README.md`
      to delete the dashed test IDs on production
- [ ] Relay and SDK and web patch versions

**Acceptance:** `alice-x` cannot be claimed through hosted registration on a fresh relay; the
availability endpoint says why; vectors pin the split for Go and TS.

### E31-T3 — Alias keys and the alias statement (Go + TS)

- [ ] `DeriveAliasKeys(seed, alias, generation)` with the two info strings; vectors
- [ ] Alias statement: canonical string, `alias_of`, `kind`, `generation`, root signature
      over the alias name and both alias public keys; carried in the alias identity document
- [ ] `VerifyAlias(doc, resolveRoot)`: resolve the root, check the signature, check that the
      name is `<root>-…` on the same domain; fail closed
- [ ] `aliases.json` system document (schema, vectors) in the root's `.poweur/private/`

**Acceptance:** Go and TS derive identical keys and accept/reject the same statements; an
alias document signed by anyone but its root is rejected.

### E31-T4 — Relay: create, list, remove aliases; limits; attribution

- [ ] `POST /aliases`, `GET /aliases`, `DELETE /aliases/{alias}` on the root's host, signed by
      the root; creates the hosted identity and its drive
- [ ] `ALIAS_MAX_PER_ROOT`, `ALIAS_SESSION_MAX_TTL`; documented in `relay/configuration.md`
- [ ] Quota and rate-limit attribution to the root; hold, suspension and deletion cascade
- [ ] Session creation: longer TTL only when the identity has a valid alias statement
- [ ] Unit tests and `apps/integration` cases (`TestINT_ALIAS_*`)

**Acceptance:** a root creates and removes an alias on a real relay; a stranger cannot; an
alias's stored bytes show up in the root's usage.

### E31-T5 — Alias sessions: approve, hand over the key, renew, revoke

- [ ] Join request and approve link reusing pairing v2 (`ApprovePath`), with the runner's
      session key and one-time X25519 key
- [ ] Approval: session grant + sealed alias encryption key, delivered through the pairing
      channel
- [ ] Renewal: a new grant for an existing runner, signed on the root's device and fetched by
      the runner; works after expiry too; runner expiries recorded in `aliases.json`
- [ ] Revocation rotates the generation, republishes the document, re-seals shares

**Acceptance:** a runner on another machine joins with one tap from the root, works for its
TTL, keeps running after the root clicks *Renew* (before or after expiry), and after revocation can neither send nor read new mail.

### E31-T6 — CLI and SDK

- [ ] CLI: `poweur alias create|ls|join|approve|renew|revoke|rm`, `--here`, `--ttl`,
      `--kind`; a joined alias is a normal profile for `send`, `inbox`, `drive`, `sync`
- [ ] TS SDK: `client.aliases` (create, list, approve, revoke, remove) and
      `PoweurClient.fromAliasGrant(…)` for runners; Node store for the grant
- [ ] Docs: `clients/cli-reference.md`, `clients/js-sdk.md`
- [ ] Go ↔ TS interop: alias created in one, joined from the other

**Acceptance:** an agent written with either client runs as an alias with no key material
beyond the grant.

### E31-T7 — Messaging

- [ ] Implicit contact between root and its aliases in relay policy checks and in clients
- [ ] Alias inbox-policy default and root editing of alias contacts/policy
- [ ] Root reading alias history (session as the alias, derived keys); SDK
      `client.aliases.conversations(alias)`
- [ ] Contact inheritance: relay inbox policy, stranger gate and share-offer checks treat a
      verified alias as its root; blocks on a root apply to its aliases; per-alias block
- [ ] Display string "alias of …" from `VerifyAlias` wherever a sender is shown
- [ ] Root sends as the alias (SDK `client.aliases.as(alias)` returns an ordinary client)
- [ ] Aliases as group members (EPIC-024): accepted in `group.json`, group key sealed to the
      alias encryption key
- [ ] Sending limits and abuse reports attributed to the root

**Acceptance:** alias and root exchange messages on a fresh relay with no set-up; a third
party who has the root as a contact receives from the alias with no gate, and one who blocked
the root cannot be reached by it; the root reads an alias thread it took no part in and
answers in it as the alias.

### E31-T8 — Files

- [ ] Alias drive created with the alias; root access through derived keys in Go and TS
- [ ] Share a folder with an alias: share document plus mount pointer written by the root
- [ ] `poweur drive` and sync work unchanged for a runner (scoped by being the alias)

**Acceptance:** the root drops a file into `Aliases/claw/`, the agent reads it; the root
shares a second folder, the agent sees it without accepting anything; after the share is
removed the agent cannot read new versions.

### E31-T9 — Web

- [ ] Settings → **Aliases**: create, kind, runners with expiry, renew, revoke, remove
- [ ] Approve page handles an alias join (duration, what it can reach) and offers *Sign in as*
      for the root's aliases
- [ ] Expiry: runners ending within 7 days flagged on the Aliases screen and in one in-app
      notice; *Renew* is one click, also for expired runners
- [ ] Contacts: *My aliases* section
- [ ] Messages: *Show alias conversations* filter (off by default), alias chip, composer
      replies as the alias, excluded from badges and push
- [ ] Files: `Aliases/<name>/`; share dialog suggests the root's aliases first
- [ ] Profile card and identity page: "alias of …" with kind
- [ ] Vitest for screens; web patch version

**Acceptance:** everything in the Goal list can be done from the web app by a user who has
never opened a terminal on the root side.

### E31-T10 — Agents

- [ ] Rewrite EPIC-010 E10-T1 around aliases (own agent = alias; stand-alone service = root
      identity with `operated_by`)
- [ ] OpenClaw plugin (INT-005): set-up runs `alias join`, no recovery phrase; shared-folder
      handoff uses the alias folder
- [ ] `apps/docs/docs/agents/overview.md`: "give your agent an address in two minutes"

**Acceptance:** a new OpenClaw install gets `<owner>-claw` by scanning one link from the
owner's app and shows no key material to the user.

### E31-T11 — Sign-in and email for aliases

- [ ] Sign-in: CLI and SDK approve a request with an alias session; the web approve page signs
      in as an alias; reference RP, guestbook and OAuth bridge accept alias IDs (tests only if
      they already do)
- [ ] Email bridge: `root+tag@` routes to the alias `root-tag` when it exists, else to the root
      with the tag; `root-alias@` accepted; outbound From for aliases; quotas on the root;
      alias lookups cached like opt-in lookups; PCP-0010 and `email/bridge.md` updated; bridge
      patch version
- [ ] Integration: mail to `alice+claw@` reaches the alias, mail to `alice+other@` reaches alice

**Acceptance:** an agent running as an alias signs in to the guestbook by itself and receives
and answers an email; an unknown tag still lands in the root's inbox.

### E31-T12 — Integration and Playwright journeys

- [ ] `apps/integration`: create → join → message both ways → share folder → revoke; two
      relays for the third-party cases
- [ ] Playwright: root creates an alias, approves a runner (CLI subprocess), toggles the
      filter, replies as the alias, renews, revokes

**Acceptance:** suites green in CI.

## Decided

2026-11-16:

- **Aliases are full participants.** They sign in to apps, have email, join groups, and the
  root can answer as them. No "later" on any of these.
- **Contacts are inherited from the root**, for messages, file shares and groups.
- **Email is `alice+claw@`**, routed to the alias when it exists and to the root otherwise.
- **No renewal while the root is away.** Expiries are shown and renewal is one click.

2026-11-17 (the former open questions, all accepted as proposed):

1. **Hosted names only in v1.** `alice.example.com` could have `alice-claw.example.com`, but an
   apex ID (`example.com`) has no sibling label. Own-domain aliases — an alias statement for
   any name the owner controls — come later.
2. **Aliases of a group ID** (`atlas-bot` owned by the group `atlas`) wait for EPIC-024 admin
   authority (T2), which says who may sign for a group.
3. **Several runners on one alias are allowed** (each is a device). Revoking one rotates the
   key for all; the others get a new grant from the root.
4. **Inherited trust and a stolen runner: accepted.** A compromised agent can message every
   contact of the root until revoked. Sending limits are attributed to the root, and *Revoke* is
   the first button on the Aliases screen.
5. **Email tags that are not valid alias names** (`alice+News.2026@`) never match an alias and
   go to the root.
6. **Limits.** The alias part is 1–32 characters. `ALIAS_MAX_PER_ROOT` defaults to **10** and is
   operator configuration; `0` means no limit. Why there is a default at all: every alias is a
   hosted identity (document, drive, device registry, a name on the identity host), and with
   contacts inherited each one is another sender that bypasses the stranger gate for all of the
   root's contacts — the per-root cap bounds how far one compromised or abusive root reaches.
   Raising it per plan is external plan enforcement, like quotas: the relay reads a per-identity
   override, it does not know about plans.

## Non-goals

- A private second identity the root cannot read — that is another root name.
- Per-device encryption keys for root identities (EPIC-011 records why not).
- Capability tokens narrower than "is this alias" (E20-T16 delegation stays separate).
- Converting existing dashed identities.
