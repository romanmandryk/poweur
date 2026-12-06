/**
 * The identity's own settings documents: inbox policy and public profile.
 * Loaded once per identity, forced after a save (from app.js).
 */
import { clientFor } from "../lib/client.js";
import { validAvatarName } from "@poweur/client";
import { blobToDataUrl, contentTag, extensionFor } from "../lib/avatar-image";
import { primeProfile } from "../lib/profiles.js";
import { relayUrlFor } from "../lib/storage.js";
import type { InboxPolicy } from "../lib/policy";
import { useData } from "../state/data";
import { forgetAvatar, saveLocalAvatar } from "../state/avatars";
import { useSession } from "../state/session";
import { trackAction } from "../lib/observability";
import { loadSnapshot, saveSnapshot } from "../lib/snapshot";
import { syncOwnAvatar } from "./avatars";

/** This device's copy of the inbox policy (`lib/snapshot`). */
const POLICY_SNAPSHOT = "policy";

const activeClient = (): any => {
  const identity = useSession.getState().identity;
  return identity ? clientFor(identity) : null;
};

export async function loadPolicy({ force = false } = {}) {
  const current = useData.getState().policy;
  if (current.loading || (current.loaded && !force)) return;
  const client = activeClient();
  if (!client) return;
  useData.setState({ policy: { ...current, loading: true } });
  const identity = useSession.getState().identity ?? "";
  try {
    const { policy, explicit } = await client.policy();
    useData.setState({ policy: { doc: policy, explicit, loaded: true, loading: false, saved: false } });
    void saveSnapshot(identity, POLICY_SNAPSHOT, { policy, explicit });
  } catch (error) {
    console.warn("Policy read failed:", (error as Error).message);
    // The relay can't be read: fall back to what this device saw last
    // (EPIC-029), so read receipts and the settings screen keep their answer.
    const snapshot = useData.getState().policy.doc
      ? null
      : await loadSnapshot<{ policy: InboxPolicy; explicit: boolean }>(identity, POLICY_SNAPSHOT);
    useData.setState((state) => ({
      policy:
        snapshot && !state.policy.doc && useSession.getState().identity === identity
          ? { ...state.policy, doc: snapshot.policy, explicit: snapshot.explicit, saved: true, loading: false }
          : { ...state.policy, loading: false },
    }));
  }
}

export async function savePolicy(document: InboxPolicy) {
  const client = activeClient();
  if (!client) throw new Error("Unlock your identity first");
  const trusted = document.trusted_auth_services?.length ? document.trusted_auth_services : undefined;
  // The email block is the Email setting's to change; whatever is saved here keeps it.
  const email = document.email ?? useData.getState().policy.doc?.email;
  const args: unknown[] = [document.mode, document.anonymous, document.read_receipts, trusted, email];
  if (document.require_pq) args.push({ requirePQ: true });
  while (args.length > 3 && args.at(-1) === undefined) args.pop();
  await client.setPolicy(...args);
  await loadPolicy({ force: true });
  trackAction("save-policy");
}

export async function loadProfile({ force = false } = {}) {
  const current = useData.getState().profile;
  if (current.loading || (current.loaded && !force)) return current.doc;
  const client = activeClient();
  if (!client) return null;
  useData.setState({ profile: { ...current, loading: true } });
  try {
    const { profile, explicit } = await client.profile();
    useData.setState({ profile: { doc: profile, explicit, loaded: true, loading: false } });
    void syncOwnAvatar(useSession.getState().identity ?? "", profile?.avatar);
  } catch (error) {
    console.warn("Profile read failed:", (error as Error).message);
    // Loaded either way, or a failed read retries on every render.
    useData.setState((state) => ({ profile: { ...state.profile, loaded: true, loading: false } }));
  }
  return useData.getState().profile.doc;
}

export interface ProfileDraft {
  displayName: string;
  bio: string;
  avatarFile: Blob | null;
  avatarPath: string | null;
  linkLabel: string;
  linkUrl: string;
  identityPage: {
    enabled: boolean;
    indexable: boolean;
    advertise_anonymous_messages: boolean;
  };
}

/**
 * Uploaded avatars are image files in the identity's `.poweur/public/`, served
 * at `/.well-known/poweur/<name>`; the profile names the file.
 */
export const AVATAR_DIR = ".poweur/public";

/** Upload the photo (if one was picked) and write the profile. */
export async function saveProfile(draft: ProfileDraft, onStatus: (text: string) => void = () => {}) {
  const identity = useSession.getState().identity;
  const client = activeClient();
  if (!identity || !client) throw new Error("Unlock your identity first");

  const previous: string | null = useData.getState().profile.doc?.avatar ?? null;
  let avatarPath = draft.avatarPath;
  let avatarDataUrl: string | null = null;
  if (draft.avatarFile) {
    onStatus("Uploading photo…");
    // A content-named file: a new photo is a new URL, never a stale cached one.
    const name = `avatar-${await contentTag(draft.avatarFile)}.${extensionFor(draft.avatarFile.type)}`;
    await client.system().write(`${AVATAR_DIR}/${name}`, new Uint8Array(await draft.avatarFile.arrayBuffer()));
    avatarPath = name;
    avatarDataUrl = await blobToDataUrl(draft.avatarFile).catch(() => null);
  }
  onStatus("Saving…");
  const saved = await client.setProfile({
    version: 1,
    display_name: draft.displayName,
    bio: draft.bio,
    ...(avatarPath ? { avatar: avatarPath } : {}),
    links: [{ label: draft.linkLabel, url: draft.linkUrl }],
    identity_page: draft.identityPage,
  });
  useData.setState({ profile: { doc: saved, explicit: true, loaded: true, loading: false } });
  // Every circle of ours shows the new photo at once, on every screen.
  if (saved.avatar && avatarDataUrl) saveLocalAvatar(identity, saved.avatar, avatarDataUrl);
  else if (!saved.avatar) forgetAvatar(identity);
  // A replaced or removed upload is not left behind in .poweur/public.
  if (previous && previous !== saved.avatar && validAvatarName(previous)) {
    void client
      .system()
      .remove(`${AVATAR_DIR}/${previous}`)
      .catch(() => {});
  }
  // Every card that shows us should show the new name immediately.
  primeProfile(identity, saved, relayUrlFor(identity));
  trackAction("save-profile");
  return saved;
}
