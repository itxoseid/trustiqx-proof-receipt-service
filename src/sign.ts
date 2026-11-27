import { createPrivateKey, createPublicKey, sign, verify, type KeyObject } from "node:crypto";
import { canonical, FIELDS, type Receipt, type SignedReceipt } from "./receipt.ts";

export interface Keys {
  privateKey: KeyObject;
  publicKey: KeyObject;
  publicKeyPem: string;
}

/** Keys come from settings (env). PEMs may be given with literal \n. */
export function loadKeys(privatePem: string, publicPem?: string): Keys {
  const unesc = (s: string) => s.replace(/\\n/g, "\n");
  const privateKey = createPrivateKey(unesc(privatePem));
  const publicKey = publicPem ? createPublicKey(unesc(publicPem)) : createPublicKey(privateKey);
  return { privateKey, publicKey, publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString() };
}

export function signReceipt(r: Receipt, keys: Keys): SignedReceipt {
  const signature = sign(null, Buffer.from(canonical(r)), keys.privateKey).toString("base64");
  return { ...r, signature };
}

/** True only if every one of the seven fields and the signature are exactly as signed. */
export function verifyReceipt(candidate: unknown, publicKey: KeyObject): boolean {
  if (typeof candidate !== "object" || candidate === null) return false;
  const c = candidate as Record<string, unknown>;
  if (typeof c.signature !== "string") return false;
  for (const k of FIELDS) if (typeof c[k] !== "string") return false;
  const r = Object.fromEntries(FIELDS.map((k) => [k, c[k]])) as unknown as Receipt;
  try {
    return verify(null, Buffer.from(canonical(r)), publicKey, Buffer.from(c.signature, "base64"));
  } catch {
    return false;
  }
}
