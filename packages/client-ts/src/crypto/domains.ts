/**
 * Seal domains and their context rules, shared by seal v1
 * (`x25519-chacha20-poly1305`) and seal v2 (`xwing-chacha20-poly1305`,
 * PCP-0012). Mirrors `validateSealDomain` in `packages/identity/seal.go`.
 */

import { PoweurError } from "../errors.js";

export type SealDomain = "poweur/msg/v1" | "poweur/drive/seal/v1" | "poweur/drive/name/v1" | "poweur/drive/record/v1" | "poweur/group/key/v1" | "poweur/email/blob/v1" | "poweur/email/upload/v1" | "poweur/pairing/seed/v1";

export function validateSealDomain(domain: SealDomain, context: Uint8Array): void {
  if (domain === "poweur/msg/v1") {
    if (context.length !== 0) throw new PoweurError("invalid_argument", "message seals do not accept extra context");
  } else if (["poweur/drive/seal/v1", "poweur/drive/name/v1", "poweur/drive/record/v1", "poweur/group/key/v1", "poweur/email/blob/v1", "poweur/email/upload/v1", "poweur/pairing/seed/v1"].includes(domain)) {
    if (context.length === 0) throw new PoweurError("invalid_argument", "this seal domain requires context");
  } else {
    throw new PoweurError("invalid_argument", "unsupported seal domain");
  }
}
