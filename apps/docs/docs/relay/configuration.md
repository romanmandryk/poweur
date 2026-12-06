---
id: configuration
sidebar_position: 3
title: Configuration
---

# Relay Configuration

The relay is configured via environment variables. On startup, the relay also loads a local `.env` file (if present) so you can run `go run .` without exporting variables manually. All settings have defaults suitable for a single-node development deployment; for a production setup, start from [Self-hosting a relay](/relay/self-hosting).

Durations use Go syntax with a unit: `60s`, `5m`, `720h`. A bare number such as `60` is not a valid duration and is ignored, so the default applies. Counts and byte sizes are plain integers.

## Environment Variables

### Core

| Variable | Default | Description |
|----------|---------|-------------|
| `LISTEN_ADDR` | `:8080` | Address the relay binds to. The relay speaks HTTP only; terminate TLS in a reverse proxy (see [TLS](/security/tls)) |
| `RELAY_ADDRESS` | *(required)* | This relay's public host name (e.g. `relay.poweur.net`), without a port. Written into identity documents as their home relay |
| `RELAY_SCHEME` | `https` | Scheme for relay-to-relay calls (`http` only for local tests) |
| `POWEUR_DATA` | *(empty)* | Root of durable state: identity documents, inbox spool, and the filesystem drive store. Without it the relay cannot host identities. An S3 drive does not require it |
| `HOSTED_DOMAINS` | *(empty)* | Comma-separated parents for hosted registration (e.g. `poweur.net` → `alice.poweur.net`) |
| `WEB_STATIC_DIR` | *(empty; `/web` in the Docker image)* | Directory of the built web app (`apps/web/dist`), served at `/id/` |
| `LAUNCHER_HOST` | `id.<first hosted domain>` | The host that serves the "create an ID" flow |
| `LAUNCHER_HOSTS` | `id.<domain>` and `<domain>` for each hosted domain | Comma-separated set of such hosts; wins over `LAUNCHER_HOST` |
| `OAUTH_BRIDGE_URL` | *(empty)* | Public URL of an [OAuth/OIDC bridge](/auth/oauth-oidc-bridge). Hosted identities advertise it in `capabilities.json` and as IndieAuth metadata; the relay never calls it |
| `EMAIL_BRIDGE_ID` | *(empty)* | Poweur ID of the operator's [email bridge](/email/bridge). Hosted identities advertise it as `endpoints.email_bridge`; the relay admits its `email.*` messages for users whose inbox policy names it, and never calls it |
| `REGISTRATION_GATE` | `open` | `open`, or `invite` to require a code for hosted registration |
| `REGISTRATION_INVITE_CODES` | *(empty)* | Comma-separated invite codes when the gate is `invite` |
| `OPERATOR_TOKEN` | *(empty: off)* | Lets the operator register a hosted name the name policy holds back from everyone else (reserved like `support`, or shorter than `NAME_MIN_LEN`). The client sends it as `X-Poweur-Operator-Token` on `POST /identities` (`poweur identity create … --operator-token`); keys are still generated and held by the client, and the domain, signatures and name shape are still checked. A wrong token is refused with `401 invalid_operator_token`. Use a long random value and unset it when you're not creating names |
| `RESOLVER_ALLOW_PRIVATE` | `false` | Allow identity resolution to private IP addresses (local development and tests only) |
| `RELAY_STALE_IDENTITY_MAX` | `168h` | How long a remote sender's last verified identity document may stand in when their web and DNS can't be reached, so their messages, acks and session proofs still verify during an outage. Used only on a network error, a timeout or a `5xx`; a `404`, a bad signature or a key mismatch is still refused. `0` turns the fallback off |
| `RELAY_IDENTITY_STORE_MAX` | `100000` | How many such documents are kept; the ones fetched longest ago are dropped first. They live in `$POWEUR_DATA/cache/identities/` (safe to delete, no need to back up). A relay without `POWEUR_DATA` keeps them in memory, so the fallback there lasts until a restart |
| `VERSION` | *(build's version)* | Relay semver in `GET /` and `GET /health`. Override for tests only |
| `BUILD_TIME` | *(VCS time)* | Build timestamp, advertised as `buildTime` |
| `VERSION_HASH` | *(VCS revision)* | Git revision, advertised as `versionHash` |

### Storage and delivery

| Variable | Default | Description |
|----------|---------|-------------|
| `STORAGE_PROVIDER` | `fs` | Drive object store: `fs` (under `POWEUR_DATA`) or `s3`. `relay-fs` was removed |
| `MAX_IDENTITY_BYTES` | `5368709120` (5 GiB) | Configured quota per identity; `0` = unlimited. Drive enforcement is being restored in EPIC-020 |
| `STORAGE_QUOTAS_FILE` | `$POWEUR_DATA/storage-quotas.json` | Per-identity quotas that override `MAX_IDENTITY_BYTES`: a JSON object from identity to bytes or a size string (`{"alice.example.com": "2GB"}`, `0` = unlimited). A relay with a store keeps them there instead (`relay/storage-quotas.json`, edited with `poweur-relay quotas set <id> <size>` / `unset <id>`, re-read within a minute); this file applies only while the store has none. Either way no restart is needed and an invalid edit keeps the last good version |
| `QUOTA_CONTACT` | — | Who to ask for more space, usually a Poweur ID. Over-quota `507` responses and `GET /files/{identity}/quota` name it (`contact`) |
| `MAX_FILE_BYTES` | `2147483648` (2 GiB) | Largest single uploaded file; `0` = unlimited |
| `S3_ENDPOINT` | *(required for `s3`)* | `host:port`, or an `http`/`https` URL. The URL scheme overrides `S3_SECURE` |
| `S3_BUCKET` | *(required for `s3`)* | Bucket that already exists. The relay does not create it |
| `S3_PREFIX` | *(empty)* | Key prefix inside the bucket. Object layout is `<prefix>/drives/…` |
| `S3_REGION` | `us-east-1` | Region passed to the S3 client. Cloudflare R2 accepts `auto` |
| `S3_ACCESS_KEY` | *(empty)* | Access key. Empty uses `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`. Set together with `S3_SECRET_KEY` |
| `S3_SECRET_KEY` | *(empty)* | Secret key |
| `S3_SESSION_TOKEN` | *(empty)* | Optional session token for temporary credentials |
| `S3_SECURE` | `true` | Use TLS when `S3_ENDPOINT` has no scheme |
| `S3_PRESIGN` | `true` | `true` returns presigned chunk URLs. `false` sends chunk bytes through the relay. Conditional writes are required either way |
| `MAX_INBOX_PER_IDENTITY` | `200` | Undelivered messages from people (not email) that may wait for one identity; further ones are refused with `inbox_full` until the identity collects them |
| `MAX_INBOX_BYTES_PER_IDENTITY` | `10485760` (10 MiB) | The same, in bytes |
| `MAX_EMAIL_INBOX_PER_IDENTITY` | `100` | Undelivered email from the email bridge (`EMAIL_BRIDGE_ID`) per identity, counted apart from messages. Over it the bridge answers the mail server "try later", so the mail waits there |
| `MAX_EMAIL_INBOX_BYTES_PER_IDENTITY` | `26214400` (25 MiB) | The same, in bytes |
| `MAX_INBOX_BYTES_TOTAL` | `1073741824` (1 GiB) | Everything queued on the relay together. Queued messages are kept in memory as well as on disk, so this bounds the relay's memory for them |
| `MAX_ACKS_PER_IDENTITY` | `50` | Pending delivery receipts per identity |
| `SPOOL_TTL` | `720h` (30 days) | How long undelivered mail waits for a recipient who never returns; `0` disables expiry |
| `DRIVE_RETENTION` | `720h` (30 days) | How long superseded drive versions stay restorable. A daily collection then deletes them and the chunks only they used, and rewrites old journal segments without their sealed keys (and without the node keys of re-issued shares). After a rewrite the drive loads from its newest snapshot; bucket backups older than this keep the old keys until they expire |
| `SEAL_V1_UNTIL` | unset | Date (`YYYY-MM-DD` or RFC3339) after which the relay refuses classical (seal v1) messages to recipients that publish a post-quantum key, with `pq_required`. Their senders could have sealed v2. Recipients without such a key still get v1. Unset never refuses |
| `MAX_STREAMS_PER_IDENTITY` | `8` | Concurrent push (SSE) streams per identity; `0` = unlimited |
| `STREAM_IDLE_TIMEOUT` | `1h` | Closes a push stream regardless of traffic; clients reconnect and catch up from their cursor |
| `PUSH_VAPID_PRIVATE_KEY` | *(empty: off)* | Turns on background Web Push for installed web apps ([`/push`](/relay/api-reference#background-push)). A raw P-256 private key, base64url; generate one with `poweur-relay vapid-keygen` (in the image: `/relay vapid-keygen`). Keep it: browsers bind every subscription to its public key, so a new key means every device turns notifications on again |
| `PUSH_VAPID_SUBJECT` | `https://<LAUNCHER_HOST>` | The contact push services see in the VAPID token: `mailto:` or `https:` |
| `PUSH_ENDPOINT_HOSTS` | Google, Apple, Mozilla and Microsoft push services | Comma-separated domains a subscription's endpoint may point at (suffix match). The relay POSTs to that endpoint, so this list is its SSRF guard |
| `PUSH_COALESCE` | `2s` | How long events for one identity are gathered into a single push |
| `APP_LINKS_IOS_APP_IDS` | unset | Comma-separated `<TeamID>.<bundle id>` of the store app. Set: `/.well-known/apple-app-site-association` claims `/id/approve` for it, so a scanned approve link opens the app (EPIC-028) |
| `APP_LINKS_ANDROID_PACKAGE` | unset | The Android app's package (`net.poweur.app`) for `/.well-known/assetlinks.json` |
| `APP_LINKS_ANDROID_SHA256` | unset | Comma-separated SHA-256 fingerprints of the app's signing certificate (`AB:CD:…`). Both Android values are needed to serve `assetlinks.json` |
| `CHALLENGE_TTL` | `60s` | How long an authentication challenge stays valid |
| `DNS_TTL` | `300s` | How long resolved identities and relay addresses are cached |

Message and upload body sizes are fixed limits in the relay, not settings.

### Hosted handle policy

Which names an operator hands out is a deployment decision; the character set is not.
Handles are always ASCII `a-z 0-9 -` — a handle becomes a DNS label and a name under the
wildcard certificate, and non-ASCII letters would also let `аdmin` (Cyrillic `а`)
impersonate `admin`.

| Variable | Default | Description |
|----------|---------|-------------|
| `NAME_MIN_LEN` | `3` | Minimum handle length. The default is the dev/test value; a public deployment should raise it (the shipped compose file sets `6`) |
| `NAME_MAX_LEN` | `24` | Maximum handle length (hard ceiling is the 63-byte DNS label limit) |
| `NAME_ALLOW_HYPHEN` | `true` | Hyphens inside the handle; never leading, trailing or doubled |
| `NAME_ALLOW_DIGITS` | `true` | Digits anywhere in the handle |
| `NAME_RESERVED` | *(empty)* | Extra reserved names, comma-separated. **Adds to** the built-in list, which cannot be shortened by configuration |
| `NAME_BLOCKED_FILE` | *(empty)* | Path to a blocked-terms list, one term per line, `#` comments. A missing file means no blocking and never blocks startup |
| `NAME_BLOCK_MODE` | `substring` | `substring` matches anywhere in the handle, `exact` only the whole handle |

Clients discover all of this from
[`GET /hosted/availability`](/relay/api-reference#get-hostedavailability), which echoes the
policy alongside its verdict — so the app validates as the user types without hardcoding
the rules of the relay it happens to be talking to.

`GET /health` includes a `storage` object when a durable store is configured (`writable`, and
`free_bytes` for the filesystem provider).

Everything durable lives in the object store selected above — `$POWEUR_DATA` for `fs`, the
bucket prefix for `s3`: each identity's drive under `drives/<id>/` (journal, snapshots,
versions, chunks and the `.poweur` system files), and the relay's own registries under
`relay/` (`identities/`, `spool/messages/`, `spool/acks/`, `keystore/`). Back up that one
location. An S3 relay needs no `POWEUR_DATA` at all. See [Storage v2](/files/storage-v2).

### DNS registration

| Variable | Default | Description |
|----------|---------|-------------|
| `DNS_PROXY_MODE` | `auto` | For DNS-mode registration on Cloudflare: proxy identity routing records `auto`, `always` or `never`. `auto` proxies only when the relay host is a `*.cfargotunnel.com` CNAME |

DNS-mode registration (an identity on a domain whose DNS the relay writes) uses a provider and
API token **supplied by the client** in `POST /identities`; the relay has no DNS credentials of
its own. See [Cloudflare](#cloudflare-dns-provider-setup) and [Hetzner](#hetzner-dns-provider-setup)
below. Hosted identities need no DNS writes at all.

### Rate Limiting

| Variable | Default | Description |
|----------|---------|-------------|
| `RATE_LIMIT_MINUTE` | `20` | Max messages per sender per minute |
| `RATE_LIMIT_HOUR` | `200` | Max messages per sender per hour |
| `RATE_LIMIT_DAY` | `1000` | Max messages per sender per day |

| `GLOBAL_RATE_LIMIT_MINUTE` | `1000` | Max messages through this relay per minute, all senders together |
| `GLOBAL_RATE_LIMIT_HOUR` | `100000` | …per hour |
| `GLOBAL_RATE_LIMIT_DAY` | `1000000` | …per day |

Set any value to `0` to disable that window's check. Set a per-sender value to `-1` to block all messages (maintenance mode).

#### Per-sender-relay request metering

Contact-request admissions are additionally metered against the relay accountable for
the sender — cheap identities cluster on relays, so a flood of one-request strangers is
invisible to a per-identity cap and obvious to a per-relay one. This relay's own users
are exempt (it meters and gates them directly), and conversation between accepted
contacts is never metered here. See
[Relay reputation & abuse pressure](../trust/relay-reputation).

| Variable | Default | Description |
|----------|---------|-------------|
| `REQUEST_RELAY_LIMIT_MINUTE` | `10` | Contact-request attempts per sending relay per minute |
| `REQUEST_RELAY_LIMIT_HOUR` | `60` | …per hour |
| `REQUEST_RELAY_LIMIT_DAY` | `300` | …per day |

`0` disables a window; all three at `0` turns the meter off. Rejections are `429` with
`"scope": "sender_relay"`.

### Observability

Logs, metrics, error tracking and the browser analytics tag are configured with the
`OTEL_*`, `TELEMETRY_*`, `FARO_COLLECT_URL` and `LOG_LEVEL` variables,
described in [Observability](/relay/observability). All are off when unset.

## Suspending and deleting a hosted ID

An operator can hold or remove an ID hosted on their relay. The commands run inside the relay
container (`docker exec poweur-relay /relay identities …`), so having the relay's environment is the
authority: there is no admin token or endpoint.

```bash
poweur-relay identities                        # list holds
poweur-relay identities suspend <id> <reason>  # block the ID and its name
poweur-relay identities unsuspend <id>         # lift it
poweur-relay identities delete <id> --yes      # suspend, then erase its data
poweur-relay identities release <id>           # let a deleted name be claimed again
```

The list is one document in the relay's store (`relay/suspended-identities.json`). Every relay
process re-reads it within 15 seconds and a broken edit keeps the last good list, so no restart is
needed. While an ID is held, the relay:

- answers `410 identity_suspended` for requests about it (its ID document, inbox, drive, keystore,
  devices) and for its own host (its page and app), and `403` for requests made as it;
- refuses messages to or from it, group messages from it and new sessions for it;
- refuses to register the name again (`409 name_held`) and reports it `reserved` in the availability
  endpoint.

`delete` also erases the ID document, key backups, waiting messages, acknowledgements, the whole drive
and any quota override, then keeps the name held until `release`. It does not touch what other IDs
hold about this one, and the running relay keeps the ID in memory until it restarts; the hold keeps
it unusable until then. Suspension only affects IDs hosted on this relay: the owner still holds their
keys and can publish the same name elsewhere.

## Example `.env` File

A hosted relay for `example.com` behind a TLS reverse proxy:

```bash
LISTEN_ADDR=:8080
RELAY_ADDRESS=relay.example.com
RELAY_SCHEME=https
POWEUR_DATA=/data
HOSTED_DOMAINS=example.com
WEB_STATIC_DIR=/web            # already set in the Docker image

# Handles of at least 6 characters, like poweur.net
NAME_MIN_LEN=6

# Rate limits (defaults shown)
RATE_LIMIT_MINUTE=20
RATE_LIMIT_HOUR=200
RATE_LIMIT_DAY=1000
```

For local development, see `apps/api/README.md` in the repository.

## Cloudflare DNS Provider Setup

When clients use `dns_provider: "cloudflare"` in `POST /identities`, they supply a Cloudflare API token. The relay uses this token to call the Cloudflare DNS API to write records.

The token must have the following permissions on the target zone:

- **Zone:DNS:Edit** — to create and update `TXT`, `A`, and `CNAME` records.

Clients should create a scoped token from the [Cloudflare API Tokens](https://dash.cloudflare.com/profile/api-tokens) page, selecting "Edit zone DNS" and restricting to the specific zone (e.g. `poweur.net`).

```
Token scope:
  Zone → DNS → Edit
  Zone → Specific Zone: poweur.net
```

The relay does **not** require a Cloudflare account itself — it uses the client-supplied token ephemerally for the duration of the registration request.

## Hetzner DNS Provider Setup

When clients use `dns_provider: "hetzner"` in `POST /identities`, they supply a Hetzner DNS API token. The relay uses the [Hetzner DNS API](https://dns.hetzner.com/api-docs) to write records.

The token must have access to create and update records in the target zone. Create a token from the [Hetzner DNS Console](https://dns.hetzner.com/) under `Access` → `API Tokens`.

The relay writes the same record types as with Cloudflare: `TXT` for the public key and `A`/`CNAME` for routing.

## Systemd Service Example

For a production deployment on Linux, a minimal systemd unit file:

```ini
[Unit]
Description=Poweur ID Relay
After=network.target

[Service]
Type=simple
User=poweur
EnvironmentFile=/etc/poweur/relay.env
ExecStart=/usr/local/bin/poweur-relay
Restart=on-failure
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

Where `/etc/poweur/relay.env` contains the environment variables listed above.

## Related

- [Relay Overview](/relay/overview)
- [DNS Management](/relay/dns-management)
- [TLS Configuration](/security/tls)

## Optional telemetry

See [Observability](observability.md) for OTLP export configuration, trusted proxies and per-identity analytics preferences.
