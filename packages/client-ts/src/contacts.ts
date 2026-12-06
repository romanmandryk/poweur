/**
 * Contacts and key pinning — the twin of `poweur contacts` / `poweur requests`.
 *
 * contacts.json lives in the owner's tree at `.poweur/relay/contacts.json`,
 * so it syncs across devices like any file and the relay can read it to
 * enforce the inbox policy. Keys are pinned at accept time (TOFU): a contact
 * whose resolved key later changes without a signed rotation is refused, the
 * known-hosts model.
 */

import { decryptMessage, decryptionKeysOf, parseEd25519PublicKey } from "./crypto/index.js";
import type { Decryptor, Signer } from "./crypto/keys.js";
import { rfc3339, stripKeyPrefix, toBase64url, withEd25519Prefix } from "./encoding.js";
import { PoweurError } from "./errors.js";
import { checkContactPQ, kemKeyOf, type PQPinChange } from "./kem.js";
import { checkContactPQSig } from "./pqsig.js";
import type { SystemFiles } from "./systemfiles.js";
import type { RelayClient } from "./http.js";
import { resolveIdentity, type ResolveOptions } from "./resolve.js";
import {
  CONTACT_ACCEPTED,
  CONTACT_BLOCKED,
  CONTACT_REQUESTED,
  type Contact,
  type ContactRequestEntry,
  type ContactState,
  type ContactsFile,
} from "./types.js";

export const CONTACTS_PATH = ".poweur/relay/contacts.json";
export const MAX_CONTACTS = 10_000;

export function emptyContactsFile(): ContactsFile {
  return { version: 1, contacts: [] };
}

/** Structural validation mirroring `ContactsFile.Validate`. */
export function validateContactsFile(file: ContactsFile): void {
  if (file.version !== 0 && file.version !== 1) {
    throw new PoweurError("invalid_document", `unsupported contacts version ${file.version}`);
  }
  if (file.contacts.length > MAX_CONTACTS) {
    throw new PoweurError("invalid_document", `contacts exceed ${MAX_CONTACTS} entries`);
  }
  const seen = new Set<string>();
  file.contacts.forEach((contact, index) => {
    const id = contact.identity?.trim().toLowerCase();
    if (!id) throw new PoweurError("invalid_document", `contact ${index}: identity is required`);
    if (seen.has(id)) throw new PoweurError("invalid_document", `duplicate contact "${id}"`);
    seen.add(id);
    if (![CONTACT_REQUESTED, CONTACT_ACCEPTED, CONTACT_BLOCKED].includes(contact.state)) {
      throw new PoweurError(
        "invalid_document",
        `contact "${id}": invalid state "${contact.state}"`,
      );
    }
    if (contact.pinned_key) parseEd25519PublicKey(contact.pinned_key);
  });
}

export function findContact(file: ContactsFile, identity: string): Contact | null {
  const wanted = identity.trim().toLowerCase();
  return file.contacts.find((c) => c.identity.trim().toLowerCase() === wanted) ?? null;
}

/** Replace or append an entry, returning a new file (no mutation). */
export function upsertContact(file: ContactsFile, contact: Contact): ContactsFile {
  const contacts = [...file.contacts];
  const index = contacts.findIndex(
    (c) => c.identity.trim().toLowerCase() === contact.identity.trim().toLowerCase(),
  );
  if (index >= 0) contacts[index] = contact;
  else contacts.push(contact);
  return { version: file.version || 1, contacts };
}

export function removeContact(file: ContactsFile, identity: string): { file: ContactsFile; removed: boolean } {
  const wanted = identity.trim().toLowerCase();
  const contacts = file.contacts.filter((c) => c.identity.trim().toLowerCase() !== wanted);
  return {
    file: { version: file.version || 1, contacts },
    removed: contacts.length !== file.contacts.length,
  };
}

export interface PinCheckResult {
  status: "ok" | "unpinned" | "rotated" | "mismatch";
  pinnedKey?: string;
  resolvedKey?: string;
}

/**
 * What the post-quantum pin rule (PCP-0012 §4, EPIC-032 E32-T13) said about a
 * contact, after storing any change:
 * - `unchanged` / `first_seen` / `key_changed`: fine to send; `postQuantum`
 *   says whether the message will be sealed post-quantum.
 * - `downgrade`: the contact was post-quantum and its document no longer
 *   advertises a key. Nothing stored; send only after the user agrees, by
 *   calling again with `acceptDowngrade`, which answers `cleared`.
 * - `not_contact`: no entry to pin.
 */
export interface PQPinResult {
  status: "unchanged" | "first_seen" | "key_changed" | "downgrade" | "cleared" | "not_contact";
  postQuantum: boolean;
}

export class Contacts {
  readonly #files: SystemFiles;
  readonly #resolve: ResolveOptions;

  readonly #maxStaleMs: number;

  /**
   * `maxStaleMs` lets `checkPin` compare against a stored identity document
   * when the contact can't be resolved (it needs `resolveOptions.store`).
   * Pinning a key (`resolvePin`) always resolves fresh.
   */
  constructor(files: SystemFiles, resolveOptions: ResolveOptions = {}, maxStaleMs = 0) {
    this.#maxStaleMs = maxStaleMs;
    this.#files = files;
    this.#resolve = resolveOptions;
  }

  async load(): Promise<ContactsFile> {
    const raw = await this.#files.readOptional(CONTACTS_PATH);
    if (!raw) return emptyContactsFile();
    const file = JSON.parse(raw) as ContactsFile;
    validateContactsFile(file);
    return file;
  }

  async save(file: ContactsFile): Promise<void> {
    validateContactsFile(file);
    await this.#files.writeJson(CONTACTS_PATH, file);
  }

  /** The contact's current signing key, in `ed25519:` form, for pinning. */
  async resolvePin(identity: string): Promise<string> {
    const { document } = await resolveIdentity(identity, this.#resolve);
    return withEd25519Prefix(toBase64url(parseEd25519PublicKey(document.public_key)));
  }

  /**
   * Write a contact in the given state. `accepted` pins the currently
   * resolved key; existing petnames and pins survive a re-write.
   *
   * `pin` forces the same TOFU pin for a non-accepted state — what an
   * outbound request does, so the key you addressed is the key you keep.
   */
  async set(
    identity: string,
    state: ContactState,
    options: { petname?: string; pin?: boolean } = {},
  ): Promise<Contact> {
    const target = identity.trim().toLowerCase();
    const file = await this.load();
    const existing = findContact(file, target);
    const entry: Contact = {
      identity: target,
      state,
      added_at: existing?.added_at ?? rfc3339(),
    };
    if (state === CONTACT_ACCEPTED || options.pin) {
      entry.pinned_key = await this.resolvePin(target);
    } else if (existing?.pinned_key) {
      entry.pinned_key = existing.pinned_key;
    }
    const petname = options.petname || existing?.petname;
    if (petname) entry.petname = petname;
    await this.save(upsertContact(file, entry));
    return entry;
  }

  /** Finish only handshakes we started, preserving the key pinned at request time. */
  async promoteAccepted(senders: string[]): Promise<string[]> {
    const file = await this.load();
    const promoted: string[] = [];
    for (const sender of new Set(senders.map((value) => value.trim().toLowerCase()))) {
      const contact = findContact(file, sender);
      if (contact?.state !== CONTACT_REQUESTED) continue;
      // Resolution failure or a changed key must never silently establish trust.
      const pin = await this.resolvePin(sender).catch(() => null);
      if (!pin || (contact.pinned_key && stripKeyPrefix(contact.pinned_key) !== stripKeyPrefix(pin))) continue;
      contact.state = CONTACT_ACCEPTED;
      contact.pinned_key = pin;
      promoted.push(sender);
    }
    if (promoted.length) await this.save(file);
    return promoted;
  }

  async remove(identity: string): Promise<boolean> {
    const { file, removed } = removeContact(await this.load(), identity);
    if (removed) await this.save(file);
    return removed;
  }

  /**
   * Check a recipient against their pin before sending.
   *
   * `rotated` means the pinned key appears in the resolved document's
   * `previous_keys`, i.e. a legitimate rotation the caller should re-pin.
   * `mismatch` is the dangerous case: a changed key with no rotation
   * statement, which is what a compromised relay or registrar looks like.
   */
  async checkPin(recipient: string): Promise<PinCheckResult> {
    const file = await this.load().catch(() => emptyContactsFile());
    const contact = findContact(file, recipient);
    if (!contact?.pinned_key) return { status: "unpinned" };

    // A stored document is enough to compare against the pin: the send that
    // follows encrypts to that same document.
    const { document } = await resolveIdentity(
      recipient,
      this.#maxStaleMs > 0 ? { ...this.#resolve, maxStaleMs: this.#maxStaleMs } : this.#resolve,
    );
    const pinned = stripKeyPrefix(contact.pinned_key);
    const resolved = stripKeyPrefix(document.public_key);
    if (pinned === resolved) {
      return { status: "ok", pinnedKey: contact.pinned_key, resolvedKey: document.public_key };
    }
    for (const previous of document.previous_keys ?? []) {
      if (stripKeyPrefix(previous.public_key) === pinned) {
        return {
          status: "rotated",
          pinnedKey: contact.pinned_key,
          resolvedKey: document.public_key,
        };
      }
    }
    return {
      status: "mismatch",
      pinnedKey: contact.pinned_key,
      resolvedKey: document.public_key,
    };
  }

  /** Apply the post-quantum pin rule to a contact before sending to it. */
  async checkPQPin(recipient: string, options: { acceptDowngrade?: boolean } = {}): Promise<PQPinResult> {
    const { document } = await resolveIdentity(
      recipient,
      this.#maxStaleMs > 0 ? { ...this.#resolve, maxStaleMs: this.#maxStaleMs } : this.#resolve,
    );
    const kem = kemKeyOf(document);
    const file = await this.load().catch(() => null);
    const contact = file ? findContact(file, recipient) : undefined;
    if (!file || !contact) return { status: "not_contact", postQuantum: kem !== null };
    let kemChange: PQPinChange;
    let updated: Contact;
    try {
      ({ contact: updated, change: kemChange } = checkContactPQ(contact, kem));
    } catch (error) {
      if (!(error instanceof PoweurError) || error.code !== "pq_downgrade") throw error;
      if (!options.acceptDowngrade) return { status: "downgrade", postQuantum: false };
      const { pinned_kem_key: _dropped, pinned_pq_sig_key: _sig, ...rest } = contact;
      await this.save(upsertContact(file, { ...rest, pq: false }));
      return { status: "cleared", postQuantum: false };
    }
    // PCP-0013: the same rule for the ML-DSA key that signs the document.
    let sigChange: PQPinChange;
    try {
      ({ contact: updated, change: sigChange } = checkContactPQSig(updated, document));
    } catch (error) {
      if (!(error instanceof PoweurError) || error.code !== "pq_downgrade") throw error;
      if (!options.acceptDowngrade) return { status: "downgrade", postQuantum: kem !== null };
      const { pinned_pq_sig_key: _sig, ...rest } = updated;
      await this.save(upsertContact(file, rest as Contact));
      return { status: "cleared", postQuantum: kem !== null };
    }
    const change = kemChange !== "unchanged" ? kemChange : sigChange;
    if (change !== "unchanged") await this.save(upsertContact(file, updated));
    return { status: change, postQuantum: kem !== null };
  }

  /** Move a contact's pin to a new key (after a rotation, or on instruction). */
  async repin(identity: string, newKey: string): Promise<void> {
    const file = await this.load();
    const contact = findContact(file, identity);
    if (!contact) return;
    await this.save(
      upsertContact(file, {
        ...contact,
        pinned_key: withEd25519Prefix(toBase64url(parseEd25519PublicKey(newKey))),
      }),
    );
  }
}

/**
 * Drain the pending contact-request queue. Challenge-signed with the identity
 * key, the same shape as the inbox fetch.
 */
/**
 * Drain the pending contact-request queue.
 *
 * With a `decryptor`, each entry's intro is opened into `plaintext`. Under
 * `contacts_and_requests` — the policy humans are told to pick — the queue is
 * the *only* place a request appears, so leaving the intro sealed means being
 * asked to accept or block a stranger with nothing but their name to go on.
 * The envelope is an ordinary E2E-encrypted message; only the routing differs.
 */
export async function fetchRequests(
  client: RelayClient,
  signer: Signer,
  decryptor?: Decryptor | null,
): Promise<ContactRequestEntry[]> {
  const response = await client.request<{ requests?: ContactRequestEntry[] }>({
    method: "GET",
    path: `/requests/${encodeURIComponent(signer.identity)}`,
    sign: { signer },
  });
  const requests = response.requests ?? [];
  if (!decryptor) return requests;
  const key = await decryptionKeysOf(decryptor);
  return requests.map((entry) => {
    if (!entry.encryption) return { ...entry, plaintext: null };
    try {
      return { ...entry, plaintext: decryptMessage(key, entry.payload, entry.encryption) };
    } catch {
      // An intro we cannot read is not a request we should hide.
      return { ...entry, plaintext: null };
    }
  });
}
