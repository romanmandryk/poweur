/**
 * Contacts and the requests queue (EPIC-007), from app.js. Messages needs these
 * for the Requests tray and for marking strangers; the Contacts destination
 * (E21-T8) builds on the same actions.
 */
import { markRead } from "@poweur/client";
import { confirmKeyChange, confirmPQDowngrade } from "../components/KeyMismatchDialog";
import { contactFor, contactRequestMarkKey } from "../state/badges";
import { useData, type Contact, type DataFields } from "../state/data";
import { useSession } from "../state/session";
import { setLoading, toast } from "../state/ui";
import { trackAction } from "../lib/observability";
import { loadSnapshot, saveSnapshot } from "../lib/snapshot";
import { activeClient, errorMessage, mergeInto, parseMessage } from "./relay";

const setContacts = (patch: Partial<DataFields["contacts"]>) =>
  useData.setState((state) => ({ contacts: { ...state.contacts, ...patch } }));
const setRequests = (patch: Partial<DataFields["requests"]>) =>
  useData.setState((state) => ({ requests: { ...state.requests, ...patch } }));

/** This device's copy of the contact list (`lib/snapshot`), for when the relay is unreachable. */
const CONTACTS_SNAPSHOT = "contacts";
type ContactsSnapshot = { list: Contact[]; syncedAt: number };

let contactsInFlight: Promise<void> | null = null;
export function loadContacts({ force = false } = {}): Promise<void> {
  if (contactsInFlight) {
    return force ? contactsInFlight.then(() => loadContacts({ force: true })) : contactsInFlight;
  }
  contactsInFlight = readContacts({ force }).finally(() => { contactsInFlight = null; });
  return contactsInFlight;
}

async function readContacts({ force = false } = {}) {
  const current = useData.getState().contacts;
  if (current.loaded && !force) return;
  const client = activeClient();
  if (!client) return;

  setContacts({ loading: true, error: null });
  const identity = useSession.getState().identity ?? "";
  // What this device saw last shows at once; the relay's answer follows. The
  // two run side by side, so a saved copy never delays the relay read.
  const savedShown =
    !current.loaded && current.list.length === 0
      ? loadSnapshot<ContactsSnapshot>(identity, CONTACTS_SNAPSHOT).then((snapshot) => {
          const now = useData.getState().contacts;
          if (snapshot && !now.loaded && now.list.length === 0 && useSession.getState().identity === identity) {
            setContacts({ list: snapshot.list, saved: true, syncedAt: snapshot.syncedAt });
          }
        })
      : Promise.resolve();
  try {
    const contacts = await client.contacts();
    const file = await contacts.load();
    const list: Contact[] = (file.contacts ?? []).map((entry: any) => ({
      identity: entry.identity,
      petname: entry.petname ?? null,
      state: entry.state ?? "accepted",
      pinnedKey: entry.pinned_key ?? null,
      pq: entry.pq === true,
    }));
    const syncedAt = Date.now();
    setContacts({ list, loaded: true, saved: false, syncedAt });
    // Every write re-reads the list (refreshContacts), so this keeps the
    // saved copy in step with both reads and writes.
    void saveSnapshot(identity, CONTACTS_SNAPSHOT, { list, syncedAt } satisfies ContactsSnapshot);
  } catch (error) {
    // With a saved copy on screen the "last synced" line says what happened.
    await savedShown;
    if (!useData.getState().contacts.saved) setContacts({ error: `Could not read contacts: ${errorMessage(error)}` });
  } finally {
    setContacts({ loading: false });
  }
}

/** A drain is about *new* items, so "loaded once" is no reason to skip — only a short floor. */
const REQUEST_DRAIN_INTERVAL_MS = 2000;
let requestsInFlight: Promise<void> | null = null;
let requestsPending = false;

/** Drain the relay's contact-request queue (serialized with every other challenge read). */
export function loadRequests({ force = false } = {}): Promise<void> {
  if (requestsInFlight) {
    // A push that lands mid-drain must not be dropped: the in-flight GET may
    // have left the relay before the item was queued.
    if (force) requestsPending = true;
    return requestsInFlight;
  }
  const { fetchedAt } = useData.getState().requests;
  if (!force && fetchedAt && Date.now() - fetchedAt < REQUEST_DRAIN_INTERVAL_MS) return Promise.resolve();
  const client = activeClient();
  if (!client) return Promise.resolve();

  setRequests({ loading: true });
  requestsInFlight = (async () => {
    try {
      const { requests: incoming, lost } = await client.requestsAndArchive();
      setRequests({ incoming: mergeInto(useData.getState().requests.incoming, incoming), loaded: true, error: null });
      if (lost) toast(`${lost} request${lost === 1 ? "" : "s"} could not be saved to your history`, "warning", 8000);
      await processContactAccepts();
    } catch (error) {
      setRequests({ error: `Could not read requests: ${errorMessage(error)}` });
    } finally {
      setRequests({ loading: false, fetchedAt: Date.now() });
      requestsInFlight = null;
      const again = requestsPending;
      requestsPending = false;
      // After this read settles, not from inside it.
      if (again) queueMicrotask(() => void loadRequests({ force: true }));
    }
  })();
  return requestsInFlight;
}

/** Pull-to-refresh on Contacts: the list and the request queue, read again now. */
export function refreshContactsScreen(): Promise<void> {
  return Promise.allSettled([loadContacts({ force: true }), loadRequests({ force: true })]).then(() => {});
}

/** Refresh everything a contact write invalidates. */
export async function refreshContacts() {
  setContacts({ loaded: false, saved: false });
  await loadContacts({ force: true });
  if (useData.getState().tray === "requests") await loadRequests({ force: true });
}

/**
 * Complete the handshake when someone answers our request: promote only
 * people we asked, and only while the key we pinned is still theirs.
 */
export async function processContactAccepts() {
  const client = activeClient();
  if (!client) return;
  const self = useSession.getState().identity;
  const { messages, requests } = useData.getState();
  const answers = [...messages.map(parseMessage), ...requests.incoming]
    .filter((entry: any) => entry.type === "sys.contact.accept" && entry.sender !== self);
  if (!answers.length) return;
  await client.processContactAccepts(answers);
  // The SDK may already have promoted these while draining. Always refresh.
  await loadContacts({ force: true });
  for (const sender of new Set(answers.map((entry: any) => entry.sender as string))) {
    if (contactFor(useData.getState().contacts.list, sender)?.state === "requested") {
      toast(`${sender} accepted, but their key could not be verified — review it in Contacts`, "warning", 8000);
    }
  }
}

/** Drop a handshake just answered so it does not linger after Accept/Block. */
export function dropIncomingRequest(identity: string) {
  const wanted = String(identity ?? "").toLowerCase();
  useData.setState((state) => ({
    requests: {
      ...state.requests,
      incoming: state.requests.incoming.filter((entry: any) => String(entry.sender ?? "").toLowerCase() !== wanted ||
        (entry.type && entry.type !== "sys.contact.request" && entry.type !== "sys.contact.accept")),
    },
    messages: state.messages.filter((raw) => {
      const message = parseMessage(raw);
      return !(String(message.sender ?? "").toLowerCase() === wanted && message.type === "sys.contact.request");
    }),
  }));
}

/** Keep answered request watermarks in the existing encrypted, synced read state. */
async function rememberAnsweredRequest(client: any, identity: string) {
  const wanted = identity.toLowerCase();
  const data = useData.getState();
  const entries = [...data.requests.incoming, ...data.messages.map(parseMessage)]
    .filter((entry: any) => String(entry.sender ?? "").toLowerCase() === wanted &&
      (!entry.type || entry.type === "sys.contact.request"));
  if (!entries.length) return;
  const history = await client.history();
  let state = await history.readState();
  for (const entry of entries) {
    state = markRead(state, contactRequestMarkKey(identity), entry.timestamp, entry.id ?? "");
  }
  await history.putReadState(state);
  useData.setState((data) => ({ history: { ...data.history, readState: state } }));
}

const contactAnswers = new Map<string, Promise<boolean>>();
function answerContact(identity: string, label: string, work: (client: any) => Promise<void>): Promise<boolean> {
  const key = identity.trim().toLowerCase();
  const existing = contactAnswers.get(key);
  if (existing) return existing;
  const pending = withClient(label, work).finally(() => contactAnswers.delete(key));
  contactAnswers.set(key, pending);
  return pending;
}

async function withClient(label: string, work: (client: any) => Promise<void>): Promise<boolean> {
  const client = activeClient();
  if (!client) {
    toast("Unlock your identity first", "warning");
    return false;
  }
  setLoading(true, label);
  try {
    await work(client);
    return true;
  } catch (error) {
    toast(errorMessage(error), "error");
    return false;
  } finally {
    setLoading(false);
  }
}

export function requestContact(identity: string, { intro, petname }: { intro?: string; petname?: string } = {}) {
  return withClient(`Requesting ${identity}…`, async (client) => {
    await client.requestContact(identity, { ...(intro ? { intro } : {}), ...(petname ? { petname } : {}) });
    toast(`Contact request sent to ${identity}`, "success");
    trackAction("contact", { kind: "request" });
    await refreshContacts();
  });
}

/** Accept (or, `silent`, unblock): pin their key now; tell them unless unblocking. */
export function acceptContact(identity: string, { silent = false, petname }: { silent?: boolean; petname?: string } = {}) {
  return answerContact(identity, `Accepting ${identity}…`, async (client) => {
    if (silent) {
      const contacts = await client.contacts();
      await contacts.set(identity, "accepted", petname ? { petname } : {});
      toast(`${identity} unblocked`, "success");
    } else {
      const { notified } = await client.acceptContact(identity, petname ? { petname } : {});
      toast(
        notified ? `${identity} is now a contact` : `${identity} is now a contact — they could not be notified`,
        notified ? "success" : "warning",
      );
    }
    trackAction("contact", { kind: silent ? "unblock" : "accept" });
    await rememberAnsweredRequest(client, identity);
    dropIncomingRequest(identity);
    await refreshContacts();
  });
}

export function blockContact(identity: string) {
  return answerContact(identity, `Blocking ${identity}…`, async (client) => {
    await client.blockContact(identity);
    toast(`${identity} blocked`, "success");
    trackAction("contact", { kind: "block" });
    await rememberAnsweredRequest(client, identity);
    dropIncomingRequest(identity);
    await refreshContacts();
  });
}

export function removeContact(identity: string) {
  return withClient(`Removing ${identity}…`, async (client) => {
    const contacts = await client.contacts();
    await contacts.remove(identity);
    toast(`Removed ${identity}`, "success");
    trackAction("contact", { kind: "remove" });
    await refreshContacts();
  });
}

/** What you call someone; the state they are in does not change. */
export async function setPetname(identity: string, petname: string) {
  const client = activeClient();
  if (!client) return;
  const existing = contactFor(useData.getState().contacts.list, identity);
  try {
    const contacts = await client.contacts();
    await contacts.set(identity, existing?.state ?? "accepted", { petname });
    await refreshContacts();
  } catch (error) {
    toast(errorMessage(error), "error");
  }
}

/**
 * Gate a send on the recipient's pin. False only when the user saw a mismatch
 * and declined; every other failure fails open — pinning is defence in depth,
 * not the security boundary.
 */
export async function checkPinBeforeSend(client: any, recipient: string): Promise<boolean> {
  if (!(await checkSigningPin(client, recipient))) return false;
  return checkPQPin(client, recipient);
}

/**
 * The post-quantum pin rule (PCP-0012 §4, EPIC-032 E32-T13): a contact first
 * seen with a post-quantum key is pinned; one that drops it asks the user.
 * Fails open on errors, like the signing pin.
 */
async function checkPQPin(client: any, recipient: string): Promise<boolean> {
  let contacts: any;
  let result: any;
  try {
    contacts = await client.contacts();
    result = await contacts.checkPQPin(recipient);
  } catch {
    return true;
  }
  if (result.status === "first_seen" || result.status === "key_changed") await refreshContacts();
  if (result.status !== "downgrade") return true;
  if (!(await confirmPQDowngrade(recipient))) return false;
  await contacts.checkPQPin(recipient, { acceptDowngrade: true }).catch(() => {});
  await refreshContacts();
  return true;
}

async function checkSigningPin(client: any, recipient: string): Promise<boolean> {
  let contacts: any;
  let pin: any;
  try {
    contacts = await client.contacts();
    pin = await contacts.checkPin(recipient);
  } catch {
    return true;
  }
  if (pin.status === "ok" || pin.status === "unpinned") return true;

  if (pin.status === "rotated" && pin.resolvedKey) {
    // Covered by a signed rotation (E01-T5): re-pin and say so, don't block.
    await contacts.repin(recipient, pin.resolvedKey).catch(() => {});
    toast(`${recipient} rotated their key — re-pinned`, "info");
    await refreshContacts();
    return true;
  }

  const trusted = await confirmKeyChange({ recipient, pinnedKey: pin.pinnedKey, resolvedKey: pin.resolvedKey });
  if (!trusted) return false;
  if (pin.resolvedKey) {
    await contacts.repin(recipient, pin.resolvedKey).catch(() => {});
    await refreshContacts();
  }
  return true;
}

/** Test seam. */
export function resetContactsForTests() {
  requestsInFlight = null;
  requestsPending = false;
  contactAnswers.clear();
  contactsInFlight = null;
}
