/**
 * Messaging: send (session- or identity-signed), inbox, acks, and the
 * anonymous/stranger path. The twin of `poweur send` / `poweur inbox` /
 * `poweur anon`.
 *
 * Routing mirrors the CLI's two modes. By default a message goes *directly*
 * to the recipient's relay, so the sender's home relay sees no outbound
 * traffic at all. `viaHomeRelay` POSTs to the sender's own relay instead,
 * which forwards on — that hides the sender's IP from the recipient relay,
 * trading one exposure for the other.
 */

import { canonicalAck, canonicalMessage } from "./canonical.js";
import { signEnvelopePQ } from "./pqsig.js";
import { decryptMessage, decryptionKeysOf, encryptMessage, SEAL_ALG_V2 } from "./crypto/index.js";
import { kemKeyOf } from "./kem.js";
import type { Decryptor, Signer } from "./crypto/keys.js";
import { rfc3339, stripKeyPrefix } from "./encoding.js";
import { ChallengeRequiredError, PoweurError, RelayError } from "./errors.js";
import { RelayClient, type RequestSigning } from "./http.js";
import { newAckId, newMessageId } from "./ids.js";
import {
  SYSTEM_MESSAGE_TYPES,
  isKnownSystemType,
  isSystemType,
  validateEnvelopeExtensions,
} from "./msgtypes.js";
import { solvePow } from "./pow.js";
import { formatBody, newThreadId, parseBody } from "./subject.js";
import { resolveIdentity, type ResolveOptions } from "./resolve.js";
import {
  isSessionValid,
  sessionProofFrom,
  sessionSigner,
  type SessionManager,
  type StoredSession,
} from "./session.js";
import {
  ACK_STATE_DELIVERED_CLIENT,
  ACK_STATE_READ,
  ACK_TYPE_DELIVERY,
  ANON_CHALLENGE_POW,
  type Ack,
  type AnonQueueMessage,
  type InboxMessage,
  type InboxResponse,
  type Message,
  type ResolveResult,
} from "./types.js";

export type SignWith = "session" | "identity";

/** Validate a sign-with mode (CLI: `--sign-with session|identity`). */
export function assertSignWith(mode: string): SignWith {
  if (mode !== "session" && mode !== "identity") {
    throw new PoweurError(
      "invalid_argument",
      `invalid sign-with: ${mode} (want session or identity)`,
    );
  }
  return mode;
}

export interface MessagingOptions {
  /** Home relay: where sessions register and the inbox is read. */
  client: RelayClient;
  sessions?: SessionManager;
  resolve?: ResolveOptions;
  /**
   * How old a stored identity document may be and still be sent to when the
   * recipient can't be resolved (EPIC-029). It needs `resolve.store`; unset
   * or zero never sends to a stored document.
   */
  maxStaleMs?: number;
  /** Build a client for another relay when sending direct. */
  clientFor?: (relayUrl: string) => RelayClient;
}

/** Default for `maxStaleMs` where a client sets one: 30 days. */
export const DEFAULT_MAX_STALE_MS = 30 * 24 * 60 * 60 * 1000;

export interface SendOptions {
  signWith?: SignWith;
  /**
   * Refuse to seal classically: the caller's contact pin says this recipient
   * is post-quantum (PCP-0012 §4). Throws `pq_downgrade` when the recipient's
   * document no longer carries a valid kem statement.
   */
  requirePQ?: boolean;
  /**
   * Envelope type. Leave unset for ordinary chat: absent means `chat.text`,
   * and the absent form is what keeps the canonical string identical to what
   * every pre-typing client produces. Bound into the signature.
   */
  type?: string;
  /** Route via the sender's home relay instead of straight to the recipient's. */
  viaHomeRelay?: boolean;
  /** Skip resolution and POST here. */
  targetRelayUrl?: string;
  /** Conversation thread this message belongs to. Signed; opaque to the relay. */
  threadId?: string;
  /** RFC3339 instant after which the message stops being meaningful. Signed. */
  expiresAt?: string;
  /**
   * Flat, signed, **plaintext** routing metadata. Visible to both relays on
   * the path — addressing, not content.
   */
  metadata?: Record<string, string>;
  /**
   * Optional subject line (E09-T13). Sent inside the encrypted payload as a
   * `headers-v1` block; without a `threadId`, a fresh thread is minted.
   */
  subject?: string;
}

export interface SendResult {
  message: Message;
  status: number;
  targetRelay: string;
  viaHomeRelay: boolean;
  signWith: SignWith;
  /**
   * True when the recipient could not be resolved and the message was
   * encrypted to their stored identity document (EPIC-029).
   * `identityFetchedAt` is when that document was fetched (ms since the epoch).
   */
  stale?: boolean;
  identityFetchedAt?: number;
  /** Sealed with seal v2 (X-Wing): the recipient advertises a post-quantum key. */
  postQuantum?: boolean;
}

/**
 * Derive the recipient's relay URL from their identity document. The scheme
 * is not carried in DNS, so it is inherited from our own relay URL — http for
 * local integration runs, https in production.
 */
export async function resolveRecipientRelayUrl(
  recipient: string,
  scheme: "http" | "https",
  options: ResolveOptions = {},
): Promise<string> {
  const { document } = await resolveIdentity(recipient, options);
  return relayUrlFromDocument(document, recipient, scheme);
}

function relayUrlFromDocument(
  document: { relay?: string },
  recipient: string,
  scheme: "http" | "https",
): string {
  const host = document.relay || recipient;
  if (!host) {
    throw new PoweurError("resolve_failed", "recipient relay host not resolvable");
  }
  return /^https?:\/\//.test(host) ? host : `${scheme}://${host}`;
}

export class Messaging {
  readonly #options: MessagingOptions;

  constructor(options: MessagingOptions) {
    this.#options = options;
  }

  get client(): RelayClient {
    return this.#options.client;
  }

  /**
   * The scheme direct sends use. DNS carries no scheme, so it is inherited
   * from our own relay URL: http for local integration runs, https in prod.
   */
  #scheme(): "http" | "https" {
    return this.client.relayUrl.startsWith("http://") ? "http" : "https";
  }

  #clientFor(relayUrl: string): RelayClient {
    if (relayUrl === this.client.relayUrl) return this.client;
    return this.#options.clientFor?.(relayUrl) ?? new RelayClient(relayUrl);
  }

  /**
   * Resolver options for sending to someone: the stored document may stand in
   * during an outage, up to `maxStaleMs` old. Everything else this client
   * resolves (pinning, sign-in, shares) stays fresh-only.
   */
  #sendResolve(): ResolveOptions {
    const base = this.#options.resolve ?? {};
    const maxStaleMs = this.#options.maxStaleMs ?? 0;
    return maxStaleMs > 0 ? { ...base, maxStaleMs } : base;
  }

  /**
   * Look up the recipient's X25519 key, falling back to the relay's record.
   * `resolved` is the identity document when it resolved (fresh or stored).
   */
  async #recipientEncryptionKey(
    recipient: string,
  ): Promise<{ key: string; kem: Uint8Array | null; resolved: ResolveResult | null }> {
    let resolved: ResolveResult | null = null;
    let resolveError: unknown;
    try {
      resolved = await resolveIdentity(recipient, this.#sendResolve());
    } catch (error) {
      resolveError = error;
    }
    if (resolved?.document.encryption_public_key) {
      // PCP-0012: a valid kem statement means seal v2.
      return { key: stripKeyPrefix(resolved.document.encryption_public_key), kem: kemKeyOf(resolved.document), resolved };
    }
    try {
      const record = await this.client.request<{ encryption_public_key?: string }>({
        method: "GET",
        path: `/identities/${encodeURIComponent(recipient)}`,
      });
      if (record.encryption_public_key) {
        return { key: record.encryption_public_key.replace(/^x25519:/, ""), kem: null, resolved };
      }
    } catch {
      // Fall through to the typed error below.
    }
    if (resolveError) {
      // Not "they publish no key": we could not reach them and hold no
      // stored document, so there is nothing to encrypt to. Never plaintext.
      throw new PoweurError(
        "resolve_failed",
        `no cached identity for ${recipient}; try again when it resolves (${
          resolveError instanceof Error ? resolveError.message : String(resolveError)
        })`,
        { cause: resolveError },
      );
    }
    throw new PoweurError(
      "not_found",
      `${recipient} has no published encryption key; refusing to send in plaintext`,
    );
  }

  /**
   * Encrypt, sign and POST a message. Never sends plaintext: an identity with
   * no published encryption key is a hard failure, not a downgrade.
   */
  async send(
    signer: Signer,
    recipient: string,
    plaintext: string,
    options: SendOptions = {},
  ): Promise<SendResult> {
    const mode = assertSignWith(options.signWith ?? "session");
    if (options.subject?.trim()) {
      const body = formatBody(options.subject, plaintext);
      plaintext = body.plaintext;
      options = {
        ...options,
        metadata: { ...(options.metadata ?? {}), ...body.metadata },
        threadId: options.threadId || newThreadId(),
      };
    }
    // Check the envelope before encrypting or resolving: the relay validates
    // these too, but a caller deserves the error before a round trip, and a
    // metadata value with a newline in it has no unambiguous signing input.
    const envelopeError = validateEnvelopeExtensions(options);
    if (envelopeError) throw new PoweurError("invalid_argument", envelopeError);
    if (isSystemType(options.type) && !isKnownSystemType(options.type)) {
      throw new PoweurError(
        "invalid_argument",
        `"${options.type}" is not a known system message type (sys.* is reserved; known: ${SYSTEM_MESSAGE_TYPES.join(", ")})`,
      );
    }
    const { key: recipientKey, kem, resolved } = await this.#recipientEncryptionKey(recipient);
    // The downgrade rule (PCP-0012 §4): a recipient the caller pinned as
    // post-quantum is never sent a classical seal.
    if (options.requirePQ && !kem) {
      throw new PoweurError("pq_downgrade", `${recipient} used post-quantum encryption before but no longer publishes a post-quantum key; not sent`);
    }
    const { payload, encryption } = encryptMessage({ x25519: recipientKey, kem }, plaintext);

    const targetRelay =
      options.targetRelayUrl ??
      (options.viaHomeRelay
        ? this.client.relayUrl
        : resolved
          ? relayUrlFromDocument(resolved.document, recipient, this.#scheme())
          : await resolveRecipientRelayUrl(recipient, this.#scheme(), this.#sendResolve()));
    const staleInfo =
      resolved?.stale === true
        ? { stale: true, ...(resolved.fetchedAt !== undefined ? { identityFetchedAt: resolved.fetchedAt } : {}) }
        : {};

    const message: Message = {
      id: newMessageId(),
      sender: signer.identity,
      recipient,
      timestamp: rfc3339(),
      payload,
      signature: "",
      encryption,
    };
    if (options.type) message.type = options.type;
    if (options.threadId) message.thread_id = options.threadId;
    if (options.expiresAt) message.expires_at = options.expiresAt;
    if (options.metadata) message.metadata = options.metadata;

    let session: StoredSession | null = null;
    if (mode === "session") {
      if (!this.#options.sessions) {
        throw new PoweurError(
          "invalid_argument",
          "a SessionManager is required when signWith is 'session'",
        );
      }
      session = await this.#options.sessions.ensure(signer);
      message.session_id = session.sessionId;
      const proof = sessionProofFrom(session);
      if (proof) message.session_proof = proof;
    }

    const signWithKey = async (current: Message, active: StoredSession | null) => {
      const canonical = messageCanonical(current);
      const keyHolder = active ? sessionSigner(active) : signer;
      // PCP-0013 §6: the identity's ML-DSA key signs the same string, whether
      // the Ed25519 signature is by the session or the identity key.
      const pq = await signEnvelopePQ(signer, canonical);
      if (pq) current.pq_signature = pq;
      return keyHolder.sign(canonical, "base64std");
    };

    message.signature = await signWithKey(message, session);

    const client = this.#clientFor(targetRelay);
    let response = await client.raw({ method: "POST", path: "/messages", body: message });

    // A 401 means the relay dropped our session (restart, revocation, TTL
    // rounding). Re-register once and retry rather than surfacing a failure
    // the caller can do nothing useful about.
    if (response.status === 401 && mode === "session" && this.#options.sessions) {
      session = await this.#options.sessions.refresh(signer);
      message.session_id = session.sessionId;
      const proof = sessionProofFrom(session);
      if (proof) message.session_proof = proof;
      message.signature = await signWithKey(message, session);
      response = await client.raw({ method: "POST", path: "/messages", body: message });
    }

    if (response.status >= 400) {
      const text = await response.text();
      throw new RelayError(`relay rejected message (${response.status}): ${text.trim()}`, {
        status: response.status,
        detail: text,
      });
    }

    return {
      message,
      status: response.status,
      targetRelay,
      viaHomeRelay: options.viaHomeRelay === true,
      signWith: mode,
      ...staleInfo,
      postQuantum: encryption.alg === SEAL_ALG_V2,
    };
  }

  /** Fetch the inbox (challenge-signed) and decrypt what we can. */
  async inbox(
    signer: Signer,
    decryptor?: Decryptor | null,
    options: { since?: string } = {},
  ): Promise<{ messages: InboxMessage[]; acks: Ack[]; cursor?: string; ackCursor?: string }> {
    const raw = await this.fetchInbox(signer, options);
    const messages = decryptor
      ? await decryptInbox(decryptor, raw.messages ?? [])
      : (raw.messages ?? []).map((m) => ({ ...m, plaintext: null }));
    return {
      messages,
      acks: raw.acks ?? [],
      ...(raw.cursor !== undefined ? { cursor: raw.cursor } : {}),
      ...(raw.ack_cursor !== undefined ? { ackCursor: raw.ack_cursor } : {}),
    };
  }

  /**
   * Tell the relay we have everything through these cursors, so it can forget
   * them (EPIC-009 E09-T1).
   *
   * Separate from the read on purpose: a pickup that deletes as it serves
   * loses messages to a dropped connection, which is the failure the spool
   * exists to end.
   */
  async consume(
    signer: Signer,
    cursors: { through: string; ackThrough?: string },
  ): Promise<{ consumed: number; acks_consumed: number; pending: number }> {
    return this.client.request({
      method: "POST",
      path: `/messages/${encodeURIComponent(signer.identity)}/consume`,
      sign: { signer },
      body: {
        through: cursors.through,
        ...(cursors.ackThrough ? { ack_through: cursors.ackThrough } : {}),
      },
    });
  }

  /**
   * The raw inbox payload, with the session-expiry retry already applied.
   *
   * With `since`, the relay reads without forgetting and returns a cursor;
   * without it, the original drain-on-read.
   */
  async fetchInbox(signer: Signer, options: { since?: string } = {}): Promise<InboxResponse> {
    const attempt = async (session: StoredSession | null): Promise<InboxResponse> => {
      const sign: RequestSigning = session ? { signer: sessionSigner(session), sessionId: session.sessionId } : { signer };
      const query = options.since === undefined
        ? ""
        : `?since=${encodeURIComponent(options.since)}`;
      return this.client.request<InboxResponse>({
        method: "GET",
        path: `/messages/${encodeURIComponent(signer.identity)}${query}`,
        sign,
      });
    };

    let session: StoredSession | null = null;
    if (this.#options.sessions) {
      session = await this.#options.sessions.ensure(signer);
    }
    try {
      return await attempt(session);
    } catch (error) {
      const expired =
        error instanceof PoweurError && error.code === "session_expired" && this.#options.sessions;
      if (!expired) throw error;
      return attempt(await this.#options.sessions!.refresh(signer));
    }
  }

  /**
   * Emit the tick-2 receipt for a message we actually decrypted. It goes to
   * the *original sender's* home relay, resolved from their identity, so it
   * arrives whether the message came direct or via a forwarding relay.
   */
  async ack(
    signer: Signer,
    message: { id: string; sender: string; recipient?: string },
    options: { session?: StoredSession | null; state?: string } = {},
  ): Promise<Ack> {
    if (!message.id || !message.sender) {
      throw new PoweurError("invalid_argument", "ack requires a message id and original sender");
    }
    const state = options.state ?? ACK_STATE_DELIVERED_CLIENT;
    if (state !== ACK_STATE_DELIVERED_CLIENT && state !== ACK_STATE_READ) {
      throw new PoweurError("invalid_argument", `unsupported ack state: ${state}`);
    }
    const ack: Ack = {
      type: ACK_TYPE_DELIVERY,
      id: newAckId(),
      message_id: message.id,
      state,
      sender: message.recipient || signer.identity,
      recipient: message.sender,
      timestamp: rfc3339(),
      signature: "",
    };

    let session = options.session ?? null;
    if (session === null && this.#options.sessions) {
      const loaded = await this.#options.sessions.store.load(signer.identity);
      if (isSessionValid(loaded)) session = loaded;
    }
    if (session) {
      ack.session_id = session.sessionId;
      const proof = sessionProofFrom(session);
      if (proof) ack.session_proof = proof;
    }

    const canonical = canonicalAck({
      id: ack.id,
      messageId: ack.message_id,
      state: ack.state,
      sender: ack.sender,
      recipient: ack.recipient,
      timestamp: ack.timestamp,
      ...(ack.session_id ? { sessionId: ack.session_id } : {}),
    });
    ack.signature = await (session ? sessionSigner(session) : signer).sign(canonical, "base64std");

    const senderRelay = await resolveRecipientRelayUrl(
      message.sender,
      this.#scheme(),
      this.#sendResolve(),
    );
    const response = await this.#clientFor(senderRelay).raw({
      method: "POST",
      path: "/acks",
      body: ack,
    });
    if (response.status >= 400) {
      const text = await response.text();
      throw new RelayError(`ack rejected (${response.status}): ${text.trim()}`, {
        status: response.status,
        detail: text,
      });
    }
    return ack;
  }

  /** Drain the anonymous queue (`poweur anon`) and decrypt what we can. */
  async anonQueue(
    signer: Signer,
    decryptor?: Decryptor | null,
  ): Promise<Array<AnonQueueMessage & { plaintext: string | null }>> {
    const response = await this.client.request<{ messages?: AnonQueueMessage[] }>({
      method: "GET",
      path: `/anon/${encodeURIComponent(signer.identity)}`,
      sign: { signer },
    });
    const messages = response.messages ?? [];
    if (!decryptor) return messages.map((m) => ({ ...m, plaintext: null }));
    const key = await decryptionKeysOf(decryptor);
    return messages.map((m) => {
      if (!m.encryption) return { ...m, plaintext: null };
      try {
        return { ...m, plaintext: decryptMessage(key, m.payload, m.encryption) };
      } catch {
        return { ...m, plaintext: null };
      }
    });
  }
}

/** Decrypt a batch of inbox messages; a failure marks one message, not all. */
export async function decryptInbox(
  decryptor: Decryptor,
  messages: Message[],
): Promise<InboxMessage[]> {
  const key = await decryptionKeysOf(decryptor);
  return messages.map((message) => {
    if (!message.encryption?.alg) return { ...message, plaintext: message.payload };
    try {
      // A `headers-v1` body carries a subject (E09-T13): hand back the text
      // and the subject apart, so nobody renders the header block as chat.
      const { subject, text } = parseBody(decryptMessage(key, message.payload, message.encryption), message.metadata);
      return { ...message, plaintext: text, ...(subject ? { subject } : {}) };
    } catch (error) {
      return {
        ...message,
        plaintext: null,
        decryptError: error instanceof Error ? error.message : String(error),
      };
    }
  });
}

export interface AnonSendOptions {
  /** Skip resolution and POST here. */
  targetRelayUrl?: string;
  resolve?: ResolveOptions;
  /** Solve a PoW challenge and retry. Default true. */
  solveChallenge?: boolean;
  onChallenge?: (challenge: { type: string; bits: number }) => void;
  /**
   * Attempts so far, between solver chunks. A 24-bit challenge is tens of
   * seconds in a browser, so a UI that cannot show progress can only look
   * frozen — and one that cannot `signal` an abort cannot be cancelled.
   */
  onSolveProgress?: (attempts: number) => void;
  signal?: AbortSignal;
  clientFor?: (relayUrl: string) => RelayClient;
  /** Scheme to assume for the recipient's relay when resolving. */
  scheme?: "http" | "https";
}

/**
 * Send with no identity at all: E2E-encrypted to the recipient, unsigned, and
 * gated by whatever challenge their policy demands. The recipient must have
 * opted in (`policy set … --anon-allow`); the default everywhere is deny.
 */
export async function sendAnonymous(
  recipient: string,
  plaintext: string,
  options: AnonSendOptions = {},
): Promise<{ id: string; status: number; targetRelay: string }> {
  const resolveOptions = options.resolve ?? {};
  const resolved = await resolveIdentity(recipient, resolveOptions);
  const recipientKey = resolved.document.encryption_public_key ? stripKeyPrefix(resolved.document.encryption_public_key) : "";
  if (!recipientKey) {
    throw new PoweurError(
      "not_found",
      `${recipient} has no published encryption key; anonymous messages must still be encrypted`,
    );
  }
  const { payload, encryption } = encryptMessage({ x25519: recipientKey, kem: kemKeyOf(resolved.document) }, plaintext);
  const targetRelay =
    options.targetRelayUrl ??
    (await resolveRecipientRelayUrl(recipient, options.scheme ?? "https", resolveOptions));
  const client = options.clientFor?.(targetRelay) ?? new RelayClient(targetRelay);

  const id = newMessageId();
  const body: Record<string, unknown> = {
    id,
    recipient,
    timestamp: rfc3339(),
    payload,
    encryption,
  };

  const post = async () => client.raw({ method: "POST", path: "/messages", body });

  let response = await post();
  if (response.status === 428) {
    const text = await response.text();
    let envelope: Record<string, unknown> = {};
    try {
      envelope = JSON.parse(text) as Record<string, unknown>;
    } catch {
      throw new PoweurError("relay_error", "malformed challenge from relay", { detail: text });
    }
    const challenge = (envelope["challenge"] ?? {}) as Record<string, unknown>;
    const type = String(challenge["type"] ?? "");
    const bits = Number(challenge["bits"] ?? 0);
    const token = String(challenge["token"] ?? "");
    if (type !== ANON_CHALLENGE_POW || options.solveChallenge === false) {
      throw new ChallengeRequiredError({
        type,
        token,
        bits,
        algo: challenge["algo"] as string | undefined,
        detail: challenge["detail"] as string | undefined,
      });
    }
    options.onChallenge?.({ type, bits });
    body["challenge_token"] = token;
    body["challenge_solution"] = await solvePow(token, bits, {
      ...(options.onSolveProgress ? { onProgress: options.onSolveProgress } : {}),
      ...(options.signal ? { signal: options.signal } : {}),
    });
    response = await post();
  }

  if (response.status >= 400) {
    const text = await response.text();
    throw new RelayError(
      `relay rejected anonymous message (${response.status}): ${text.trim()}`,
      { status: response.status, detail: text },
    );
  }
  return { id, status: response.status, targetRelay };
}

/** The canonical string a message envelope's signatures cover. */
export function messageCanonical(m: Message): string {
  return canonicalMessage({
    sender: m.sender,
    recipient: m.recipient,
    timestamp: m.timestamp,
    payload: m.payload,
    id: m.id,
    ...(m.session_id ? { sessionId: m.session_id } : {}),
    encryption: m.encryption ?? null,
    ...(m.type ? { type: m.type } : {}),
    ...(m.thread_id ? { threadId: m.thread_id } : {}),
    ...(m.expires_at ? { expiresAt: m.expires_at } : {}),
    ...(m.metadata ? { metadata: m.metadata } : {}),
  });
}
