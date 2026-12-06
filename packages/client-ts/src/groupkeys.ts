/**
 * Group keys (EPIC-024 E24-T3) — twin of packages/identity/groupkeys.go.
 *
 * A group identity has one key per membership epoch: X-Wing in version 2
 * keyrings (EPIC-032 T7), X25519 in version 1 keyrings issued before; the
 * private half is 32 bytes either way and the public key's length says
 * which. The keyring
 * seals the epoch's private key to every member and admin and seals every
 * earlier epoch's key to the current public key; a share to a group seals
 * its node key to the current public key.
 */
import { openWithDomain, sealWithDomain, verifyCanonical, x25519PublicKey } from "./crypto/index.js";
import { generateKEMKeypair, openSealV2WithDomain, sealV2WithDomain, xwingPublicKey, XWING_CIPHERTEXT_SIZE, XWING_PUBLIC_KEY_SIZE } from "./crypto/xwing.js";
import { fromBase64, toBase64url, utf8 } from "./encoding.js";
import { PoweurError } from "./errors.js";

export const GROUP_KEYS_DOC = ".poweur/relay/group-keys.json";
export const GROUP_PUBLIC_KEY_DOC = ".poweur/public/group-key.json";
const DOMAIN = "poweur/group/key/v1" as const;

/** Sealed payload as stored in group documents (snake_case, as Go writes it). */
export interface GroupSealed { ciphertext: string; ephemeral_public_key: string; nonce: string }
export interface GroupPreviousKey { epoch: number; public: string; sealed: GroupSealed }
export interface GroupKeyring {
  version: number; group: string; epoch: number; public: string;
  sealed: Record<string, GroupSealed>; previous?: GroupPreviousKey[];
  updated_at: string; signature: string;
}
export interface GroupPublicKey { version: number; group: string; epoch: number; public: string; updated_at: string; signature: string }
export interface GroupEpochKey { epoch: number; public: Uint8Array; private: Uint8Array }

const memberContext = (group: string, epoch: number, recipient: string) =>
  utf8(`member\n${group.toLowerCase()}\n${epoch}\n${recipient.toLowerCase()}`);
const previousContext = (group: string, epoch: number, current: number) =>
  utf8(`previous\n${group.toLowerCase()}\n${epoch}\n${current}`);

const toWire = (p: { ciphertext: string; ephemeralPublicKey: string; nonce: string }): GroupSealed =>
  ({ ciphertext: p.ciphertext, ephemeral_public_key: p.ephemeralPublicKey, nonce: p.nonce });
const fromWire = (p: GroupSealed) => ({ ciphertext: p.ciphertext, ephemeralPublicKey: p.ephemeral_public_key, nonce: p.nonce });
const line = (p: GroupSealed) => `${p.ciphertext}\t${p.ephemeral_public_key}\t${p.nonce}`;

export function groupKeyringCanonical(k: Omit<GroupKeyring, "signature">): string {
  const recipients = Object.keys(k.sealed).sort();
  const previous = k.previous ?? [];
  return [
    "poweur-group-keys", String(k.version), k.group.toLowerCase(), String(k.epoch), k.public,
    String(recipients.length), ...recipients.map((r) => `${r}\t${line(k.sealed[r]!)}`),
    String(previous.length), ...previous.map((p) => `${p.epoch}\t${p.public}\t${line(p.sealed)}`),
    k.updated_at,
  ].join("\n");
}

export function groupPublicKeyCanonical(k: Omit<GroupPublicKey, "signature">): string {
  return ["poweur-group-key", String(k.version), k.group.toLowerCase(), String(k.epoch), k.public, k.updated_at].join("\n");
}

/** `groupSigningKey` is the group identity's Ed25519 public key. */
export function verifyGroupKeyring(k: GroupKeyring, groupSigningKey: Uint8Array): boolean {
  return verifyCanonical(groupSigningKey, groupKeyringCanonical(k), k.signature);
}

export function verifyGroupPublicKey(k: GroupPublicKey, groupSigningKey: Uint8Array): boolean {
  return verifyCanonical(groupSigningKey, groupPublicKeyCanonical(k), k.signature);
}

/** An epoch public key: X25519 (32 bytes) or X-Wing (1216 bytes). */
function epochPublic(value: string, what: string): Uint8Array {
  const raw = fromBase64(value);
  if (raw.length !== 32 && raw.length !== XWING_PUBLIC_KEY_SIZE) throw new PoweurError("invalid_argument", `${what} must be an X25519 or X-Wing public key`);
  return raw;
}
const publicOf = (priv: Uint8Array, size: number) => size === XWING_PUBLIC_KEY_SIZE ? xwingPublicKey(priv) : x25519PublicKey(priv);
/** Seal v1 to an X25519 key, seal v2 to an X-Wing key. */
function sealTo(pub: Uint8Array, plaintext: Uint8Array, context: Uint8Array): GroupSealed {
  return toWire(pub.length === XWING_PUBLIC_KEY_SIZE ? sealV2WithDomain(pub, plaintext, DOMAIN, context) : sealWithDomain(pub, plaintext, DOMAIN, context));
}
const isV2 = (p: GroupSealed) => { try { return fromBase64(p.ephemeral_public_key).length === XWING_CIPHERTEXT_SIZE; } catch { return false; } };
/** Open seal v1 with the X25519 key, seal v2 with the X-Wing seed. */
function openSealed(x25519: Uint8Array | undefined, kemSeed: Uint8Array | undefined, p: GroupSealed, context: Uint8Array): Uint8Array {
  if (isV2(p)) {
    if (!kemSeed) throw new PoweurError("decrypt_failed", "no X-Wing key to open a post-quantum group seal");
    return openSealV2WithDomain(kemSeed, fromWire(p), DOMAIN, context);
  }
  if (!x25519) throw new PoweurError("decrypt_failed", "no X25519 key to open a group seal");
  return openWithDomain(x25519, fromWire(p), DOMAIN, context);
}

function key32(value: string, what: string): Uint8Array {
  const raw = fromBase64(value);
  if (raw.length !== 32) throw new PoweurError("invalid_argument", `${what} must be a 32-byte key`);
  return raw;
}

const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((v, i) => v === b[i]);

/**
 * Every epoch key the recipient can reach, newest first. A member opens a
 * seal v1 with their X25519 key and a seal v2 with their X-Wing seed.
 */
export function openGroupKeyring(k: GroupKeyring, recipient: string, encryptionPrivateKey: Uint8Array | undefined, kemSeed?: Uint8Array | null): GroupEpochKey[] {
  const sealed = k.sealed[recipient.toLowerCase()];
  if (!sealed) throw new PoweurError("not_found", `${recipient} holds no key for group ${k.group} at epoch ${k.epoch}`);
  if (k.version !== 1 && k.version !== 2) throw new PoweurError("invalid_argument", "unsupported group keyring version");
  const priv = openSealed(encryptionPrivateKey, kemSeed ?? undefined, sealed, memberContext(k.group, k.epoch, recipient));
  const pub = k.version === 1 ? key32(k.public, "public") : epochPublic(k.public, "public");
  if (k.version === 2 && pub.length !== XWING_PUBLIC_KEY_SIZE) throw new PoweurError("invalid_argument", "a version 2 group key must be an X-Wing key");
  if (!same(publicOf(priv, pub.length), pub)) throw new PoweurError("invalid_argument", "the group key does not match its public key");
  const out: GroupEpochKey[] = [{ epoch: k.epoch, public: pub, private: priv }];
  for (const p of k.previous ?? []) {
    // The current key opens what is sealed to it: as X25519 (v1) or X-Wing (v2).
    const prev = openSealed(priv, priv, p.sealed, previousContext(k.group, p.epoch, k.epoch));
    const prevPub = epochPublic(p.public, "previous public");
    if (!same(publicOf(prev, prevPub.length), prevPub)) throw new PoweurError("invalid_argument", `the key of epoch ${p.epoch} does not match its public key`);
    out.push({ epoch: p.epoch, public: prevPub, private: prev });
  }
  return out;
}

/**
 * Issue the X-Wing key for `epoch` (a version 2 keyring), sealed to every
 * recipient — identity → their X-Wing public key (seal v2) or, for one with
 * none yet, their X25519 key (seal v1) — with every earlier key re-sealed v2
 * to it. The caller signs `groupKeyringCanonical(result)` with the group's key.
 */
export function newGroupKeyring(group: string, epoch: number, recipients: Record<string, Uint8Array>, earlier: GroupEpochKey[], updatedAt: string): { keyring: Omit<GroupKeyring, "signature">; key: GroupEpochKey } {
  group = group.trim().toLowerCase();
  const { seed: priv, publicKey: pub } = generateKEMKeypair();
  const sealed: Record<string, GroupSealed> = {};
  for (const [id, encPub] of Object.entries(recipients)) {
    const who = id.trim().toLowerCase();
    if (encPub.length !== 32 && encPub.length !== XWING_PUBLIC_KEY_SIZE) throw new PoweurError("invalid_argument", `no usable encryption key for ${who}`);
    sealed[who] = sealTo(encPub, priv, memberContext(group, epoch, who));
  }
  const previous = [...earlier].filter((e) => e.epoch < epoch).sort((a, b) => b.epoch - a.epoch).slice(0, 128)
    .map((e) => ({ epoch: e.epoch, public: toBase64url(e.public), sealed: sealTo(pub, e.private, previousContext(group, e.epoch, epoch)) }));
  return {
    keyring: { version: 2, group, epoch, public: toBase64url(pub), sealed, ...(previous.length ? { previous } : {}), updated_at: updatedAt },
    key: { epoch, public: pub, private: priv },
  };
}
