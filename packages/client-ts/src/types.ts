/**
 * Wire types. These mirror the Go structs the relay serves and accepts;
 * field names are the JSON names, not Go names, so a value can go straight
 * onto the wire.
 */

/** Bumped when the wire format changes; exported for capability negotiation. */
export const PROTOCOL_VERSION = 1;

export interface EncryptionMeta {
  alg: string;
  ephemeral_public_key: string;
  nonce: string;
}

/** AEAD identifier for the one scheme v1 defines. */
export const ENCRYPTION_ALG = "x25519-chacha20-poly1305";

/**
 * Self-contained proof that a session key was authorized by an identity, so
 * a relay that never issued the session can still verify a message.
 */
export interface SessionProof {
  session_public_key: string;
  issued_at: string;
  expires_at: string;
  nonce: string;
  identity_signature: string;
}

export interface Message {
  id: string;
  sender: string;
  recipient: string;
  timestamp: string;
  payload: string;
  signature: string;
  /**
   * ML-DSA-65 by the sender's `pq_sig` key over the same canonical string
   * (PCP-0013 §6, EPIC-032 E32-T12). Outside the canonical string.
   */
  pq_signature?: string;
  /**
   * Envelope-level type; bound into the signature. Absent means
   * `chat.text` — see `normalizeMessageType`. `sys.*` is reserved for the
   * platform and a relay refuses an unregistered one.
   */
  type?: string;
  session_id?: string;
  session_proof?: SessionProof;
  encryption?: EncryptionMeta;
  /**
   * Groups messages into a conversation thread (EPIC-009 E09-T3). Opaque to
   * the relay: it never invents one and never rewrites one. Signed.
   */
  thread_id?: string;
  /**
   * When the sender says this message stops being meaningful (RFC3339).
   * Signed and carried; refusing delivery past it is E09-T6.
   */
  expires_at?: string;
  /**
   * Small, flat, signed and **plaintext** — addressing, not content. Values
   * are strings so two implementations cannot disagree about how to
   * serialize the map for signing. Put nothing private here.
   */
  metadata?: Record<string, string>;
}

/** A message from the inbox, with the decrypt attempt folded in. */
export interface InboxMessage extends Message {
  /** The decrypted text; a subject line (E09-T13) is split out into `subject`. */
  plaintext: string | null;
  subject?: string;
  decryptError?: string;
  /**
   * Set when the sender is pinned as post-quantum capable and this envelope
   * lacks a valid `pq_signature` (PCP-0013 §6): the message may be forged,
   * so `plaintext` is withheld.
   */
  pqRefused?: string;
}

export const ACK_TYPE_DELIVERY = "ack";
export const ACK_STATE_DELIVERED_CLIENT = "delivered_client";
export const ACK_STATE_READ = "read";

export interface Ack {
  type: string;
  id: string;
  message_id: string;
  state: string;
  sender: string;
  recipient: string;
  timestamp: string;
  signature: string;
  session_id?: string;
  session_proof?: SessionProof;
}

export interface InboxResponse {
  messages: Message[];
  acks: Ack[];
  /** Present on a `?since=` pickup: acknowledge it with `consume`. */
  cursor?: string;
  ack_cursor?: string;
  /** How many messages are still spooled after this read. */
  pending?: number;
}

export interface PreviousKey {
  public_key: string;
  valid_until?: string;
}

export interface IdentityDocument {
  version: number;
  identity: string;
  public_key: string;
  encryption_public_key?: string;
  relay: string;
  capabilities?: string[];
  previous_keys?: PreviousKey[];
  moved_to?: string;
  updated_at: string;
  signature?: string;
  /** Post-quantum (X-Wing) key statement, PCP-0012. Outside the canonical bytes. */
  kem?: KEMStatement;
  /** PCP-0013: the identity's ML-DSA-65 key, holding the document under it. */
  pq_sig?: PQStatement;
}

/** PCP-0012 §3: an identity's X-Wing key, signed by its document key. */
export interface KEMStatement {
  alg: string;
  public_key: string;
  created_at: string;
  signature: string;
}

/** PCP-0013: an identity's ML-DSA-65 key, signed by both its keys. */
export interface PQStatement {
  alg: string;
  public_key: string;
  created_at: string;
  document_hash: string;
  kem_hash?: string;
  signature: string;
  pq_signature: string;
  previous_pq_signature?: string;
}

/** `stale`: a stored document, returned because the identity could not be fetched. */
export type ResolveSource = "web" | "dns" | "both" | "stale";

export interface ResolveResult {
  document: IdentityDocument;
  source: ResolveSource;
  /** True when the document came from the store because the fetch failed. */
  stale?: boolean;
  /** When the document was fetched (ms since the epoch): now for a fresh answer. */
  fetchedAt?: number;
  /** The document as served, for signed (web or stored) results. */
  raw?: string;
}

export interface IdentityResponse {
  identity: string;
  public_key: string;
  encryption_public_key?: string;
  relay: string;
  created_at?: string;
  identity_document?: IdentityDocument | string;
}

export interface HealthResponse {
  status: string;
  version: string;
  buildTime?: string;
  versionHash?: string;
  storage?: {
    configured: boolean;
    path?: string;
    writable: boolean;
    free_bytes?: number;
    error?: string;
  };
}

export interface DavTokenResponse {
  token: string;
  identity: string;
  audience: string;
  scope: string;
  expires_at: string;
}

export interface ShareAudience {
  id?: string;
  group?: string;
  /** Capability-URL token for a public-link share (E05-T4). */
  link?: string;
}

export const PERM_READ = "read";
export const PERM_WRITE = "write";
/** Create-only is currently restricted to upload-only file-request links. */
export const PERM_CREATE = "create";

export interface ShareFileRequest {
  max_uploads?: number;
  max_bytes?: number;
  max_object_bytes?: number;
  allowed_types?: string[];
  notify?: boolean;
}

/**
 * Options that only make sense for a link share (E05-T4). They are part of
 * the canonical signing string, so the relay that stores the grant cannot
 * strip the password or the download cap off it.
 */
export interface ShareLink {
  /** PHC-format argon2id hash — never a plaintext password. */
  password?: string;
  /** Cap on successful downloads through the link; 0/absent = unlimited. */
  max_downloads?: number;
  /** Present when the capability is an upload-only file request. */
  file_request?: ShareFileRequest;
}

export interface ShareGrant {
  share_id: string;
  /** Owner-signed provenance for a direct grant upgraded from a public link. */
  source_share_id?: string;
  owner: string;
  path: string;
  audience: ShareAudience[];
  permissions: string[];
  created_at: string;
  expires_at?: string;
  /** Set only on link-share grants (audience = one link token). */
  link?: ShareLink;
  signature: string;
}

/** Decrypted body of `sys.share.offer` (EPIC-005 E05-T3). */
export interface ShareOffer {
  version: 1;
  /** Complete owner-signed grant; discovery evidence, never an authority token. */
  grant: ShareGrant;
  offered_at: string;
}

/** Decrypted body of `sys.share.accept`. */
export interface ShareAccept {
  version: 1;
  share_id: string;
  owner: string;
  recipient: string;
  /** Recipient-local virtual path: shared/<owner>/<name>. */
  mount_path: string;
  accepted_at: string;
}

/** Decrypted body of `sys.share.revoked`. */
export interface ShareRevoked {
  version: 1;
  share_id: string;
  owner: string;
  revoked_at: string;
}

/** Encrypted request to turn a public capability relationship into an ID grant. */
export interface ShareClaim {
  version: 1;
  share_id: string;
  owner: string;
  token: string;
  claimant: string;
  action: "viewed" | "downloaded" | "uploaded";
  claimed_at: string;
}

/**
 * Recipient-local pointer at
 * `shared/<owner>/<name>/.poweur-mount.json`.
 *
 * It contains no bearer credential and grants no access. Poweur-aware
 * clients resolve the owner and mint a fresh visitor token on every session.
 */
export interface ShareMount {
  version: 1;
  share_id: string;
  owner: string;
  source_path: string;
  permissions: string[];
  accepted_at: string;
  expires_at?: string;
}

/**
 * A signed member list. The same document covers both kinds of group:
 *
 * - **Owner-local** — `group` is a bare name like "team", stored at
 *   `poweur-sys/relay/groups/<name>.json` in the owner's tree and signed by
 *   the owner. It means something only inside that owner's grants.
 * - **Group identity** (E05-T5) — `group` and `owner` are both the group's
 *   own Poweur ID, stored at `GROUP_SELF_DOC` in the *group's* tree and
 *   signed by the group's identity key. It is addressable: any owner can
 *   name it in a grant.
 */
export interface ShareGroup {
  group: string;
  owner: string;
  members: string[];
  /** Identities entitled to update membership; present only on group identities. */
  admins?: string[];
  /** Monotonic membership version; EPIC-009 group keys bind to it. */
  epoch?: number;
  updated_at: string;
  signature: string;
}

export interface GroupDelivery {
  recipient: string;
  id: string;
  status: string;
  detail?: string;
}

export interface GroupFanoutResponse {
  group: string;
  epoch: number;
  delivered: GroupDelivery[];
  failed: GroupDelivery[];
}

export const CONTACT_REQUESTED = "requested";
export const CONTACT_ACCEPTED = "accepted";
export const CONTACT_BLOCKED = "blocked";

export type ContactState =
  | typeof CONTACT_REQUESTED
  | typeof CONTACT_ACCEPTED
  | typeof CONTACT_BLOCKED;

export interface Contact {
  identity: string;
  state: ContactState;
  pinned_key?: string;
  petname?: string;
  tags?: string[];
  added_at?: string;
  source?: string;
  /** Set the first time a valid kem statement is seen (PCP-0012 §4); only the user clears it. */
  pq?: boolean;
  /** "sha256:<base64url>" of the contact's X-Wing key. */
  pinned_kem_key?: string;
  /** Reserved for the hybrid identity key (E32-T11). */
  pinned_pq_sig_key?: string;
}

export interface ContactsFile {
  version: number;
  contacts: Contact[];
}

export const INBOX_OPEN = "open";
export const INBOX_CONTACTS_ONLY = "contacts_only";
export const INBOX_CONTACTS_AND_REQUESTS = "contacts_and_requests";
export const DEFAULT_INBOX_MODE = INBOX_OPEN;

export type InboxMode =
  | typeof INBOX_OPEN
  | typeof INBOX_CONTACTS_ONLY
  | typeof INBOX_CONTACTS_AND_REQUESTS;

export const ANON_CHALLENGE_NONE = "none";
export const ANON_CHALLENGE_POW = "pow";
export const ANON_CHALLENGE_VERIFIED = "verified";
export const ANON_CHALLENGE_PAYMENT = "payment";

export interface AnonymousPolicy {
  allow: boolean;
  challenge?: string;
  pow_bits?: number;
  max_bytes?: number;
  max_per_day?: number;
}

/** Why a handle is (un)available — the relay's `reason` vocabulary. */
export type HandleReason =
  | "available"
  | "taken"
  | "reserved"
  | "blocked"
  | "too_short"
  | "too_long"
  | "charset"
  | "hyphen"
  | "punycode"
  | "domain_not_hosted"
  | "invalid";

/**
 * `GET /` — the relay's service banner.
 *
 * A client reads it to learn which front door it is behind (EPIC-015 E15-T7):
 * the same static tree is served on the launcher host, on a hosted identity's
 * own origin, and from a native shell, and only the host distinguishes them.
 */
export interface RelayRoot {
  service?: string;
  relay_address?: string;
  /** The canonical launcher host — what a post-claim hand-off targets. */
  launcher_host?: string;
  /**
   * Every host that serves the claim flow. Absent on relays older than
   * E15-T7, where `launcher_host` is the whole set.
   */
  launcher_hosts?: string[];
  hosted_domains?: string[];
  web_ui?: string;
  /** Relay semver (EPIC-013 E13-T6). */
  version?: string;
  /** UTC `YYYY-MM-DD HH:MM` when the binary was built. */
  buildTime?: string;
  /** Git revision the binary was built from. */
  versionHash?: string;
}

/** `GET /hosted/availability` (EPIC-018 E18-T2). */
export interface HandleAvailability {
  handle: string;
  identity: string;
  available: boolean;
  reason: HandleReason;
  message: string;
  policy: { min_len: number; max_len: number; charset: string };
}

/** One labeled URL on a profile. */
export interface ProfileLink {
  label?: string;
  url: string;
}

/** Public presentation settings for the relay-rendered identity page. */
export interface IdentityPageSettings {
  /** Defaults to true when absent. */
  enabled?: boolean;
  /** Defaults to true when absent. */
  indexable?: boolean;
  /** Public UI signal only; inbox policy remains authoritative. Defaults false. */
  advertise_anonymous_messages?: boolean;
}

/** `poweur-sys/public/profile.json` (identity.Profile). */
export interface Profile {
  version: number;
  display_name?: string;
  /** A path into the identity's own /public root — never an external URL. */
  avatar?: string;
  bio?: string;
  links?: ProfileLink[];
  locale?: string;
  identity_page?: IdentityPageSettings;
}

export interface InboxPolicy {
  version: number;
  mode: InboxMode;
  anonymous?: AnonymousPolicy;
  /** Third-tick receipts; absent means enabled. */
  read_receipts?: { enabled: boolean; disabled_for?: string[] };
  /**
   * OAuth bridges allowed to send `sys.auth.request` sign-in prompts. Admits
   * that one type only — a listed service is not a contact.
   */
  trusted_auth_services?: string[];
  /** The email bridge whose `email.*` messages are admitted (EPIC-023). */
  email?: { allow: boolean; bridge?: string };
  /**
   * Refuse envelopes not sealed with seal v2 (PCP-0012 §4): the relay answers
   * `422 pq_required`.
   */
  require_pq?: boolean;
}

/** System message types the relay routes on (EPIC-007). */
export const MSG_TYPE_CONTACT_REQUEST = "sys.contact.request";
export const MSG_TYPE_CONTACT_ACCEPT = "sys.contact.accept";
export const MSG_TYPE_CONTACT_BLOCK = "sys.contact.block";

export interface ContactRequestEntry {
  id: string;
  sender: string;
  recipient: string;
  timestamp: string;
  type?: string;
  thread_id?: string;
  expires_at?: string;
  metadata?: Record<string, string>;
  payload: string;
  /** Present because the queued envelope is E2E-encrypted like any message. */
  encryption?: EncryptionMeta;
  /**
   * The decrypted intro, when a decryptor was supplied and it opened. Null
   * when it could not be read; absent when nobody tried.
   */
  plaintext?: string | null;
}

export interface AnonQueueMessage {
  id: string;
  timestamp: string;
  payload: string;
  encryption?: EncryptionMeta;
}

/** One entry in a DAV directory listing. */
export interface DavEntry {
  name: string;
  path: string;
  dir: boolean;
  size: number;
  modified: string;
  etag: string;
}

export interface QuotaResponse {
  used_bytes: number;
  quota_bytes: number;
  provider?: string;
  change_id?: string;
}

/**
 * One row of `.poweur/state/devices.json` (EPIC-004 E04-T6): a machine
 * using this identity, as the relay observed it. Written by the relay and
 * read by the owner; a client never pushes this document.
 */
export interface DeviceEntry {
  id: string;
  name?: string;
  /** laptop | desktop | phone | tablet | browser | agent | unknown. */
  kind?: string;
  /** What is talking: app | web | cli. Absent on rows from older clients. */
  client?: string;
  /** Operating system the client reports ("macOS", "iOS", ...). */
  platform?: string;
  /** Browser name, for web clients. */
  browser?: string;
  /** The device's keystore enrollment, when it has one. */
  enrollment_id?: string;
  added_at?: string;
  last_seen?: string;
  /** Tree prefixes this device syncs; empty means the whole tree. */
  sync_scopes?: string[];
  /** The last changes cursor the device acknowledged. */
  sync_cursor?: string;
  synced_at?: string;
  /** Background-push registration (EPIC-009 E09-T11), when the device has one. */
  push?: DevicePush;
  revoked?: boolean;
  revoked_at?: string;
}

/** Where the relay delivers a device's background pushes. */
export interface DevicePush {
  /** `webpush` today; the native shell adds `apns` / `fcm`. */
  transport: string;
  endpoint: string;
  p256dh?: string;
  auth?: string;
  added_at?: string;
}

/** GET /push/config — whether this relay sends background push. */
export interface PushConfig {
  enabled: boolean;
  /** The browser's `applicationServerKey` (base64url P-256 point). */
  vapid_public_key?: string;
  transports?: string[];
}

/** A browser `PushSubscription.toJSON()`. */
export interface WebPushSubscriptionJSON {
  endpoint: string;
  keys: { p256dh: string; auth: string };
}

/** POST /push/{identity}/subscribe | unsubscribe. */
export interface PushRegistrationResponse {
  device_id: string;
  enabled: boolean;
}

/**
 * What a service worker receives in a push: the identity, what happened, and
 * how much is waiting — never message content.
 */
export interface PushPayload {
  v: number;
  identity: string;
  /** message | request | anon | test */
  kind: string;
  /** Unpicked messages + contact requests + anonymous mail on the relay. */
  count: number;
  ts: string;
}

/** GET /devices/{identity}. */
export interface DeviceListResponse {
  identity: string;
  devices: DeviceEntry[];
}

/** POST /devices/{identity}/revoke — what the revocation actually cost. */
export interface DeviceRevokeResponse {
  device_id: string;
  sessions_revoked: number;
}

/** One line of the sync manifest / changes feed. */
export interface SyncEntry {
  path: string;
  dir?: boolean;
  size?: number;
  sha?: string;
  etag?: string;
  modified?: string;
  deleted?: boolean;
}

export interface SyncChange extends SyncEntry {
  op?: string;
}
