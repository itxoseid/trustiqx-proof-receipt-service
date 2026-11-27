import { sign, verify } from "node:crypto";
import { canonical, FIELDS, type Receipt, type SignedReceipt } from "./receipt.ts";
import type { Keyring } from "./keys.ts";

export function signReceipt(r: Receipt, ring: Keyring): SignedReceipt {
  const signature = sign(null, Buffer.from(canonical(r)), ring.activePrivate).toString("base64");
  return { ...r, keyId: ring.activeId, signature };
}

/** True only if the signature is valid for the seven fields under the key the receipt names. */
export function verifyReceipt(candidate: unknown, ring: Keyring): boolean {
  if (typeof candidate !== "object" || candidate === null) return false;
  const c = candidate as Record<string, unknown>;
  if (typeof c.signature !== "string" || typeof c.keyId !== "string") return false;
  for (const k of FIELDS) if (typeof c[k] !== "string") return false;
  const key = ring.publics.get(c.keyId);
  if (!key) return false;
  const r = Object.fromEntries(FIELDS.map((k) => [k, c[k]])) as unknown as Receipt;
  try {
    return verify(null, Buffer.from(canonical(r)), key, Buffer.from(c.signature, "base64"));
  } catch {
    return false;
  }
}
