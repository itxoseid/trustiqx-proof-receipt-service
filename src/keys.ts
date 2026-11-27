import { createPrivateKey, createPublicKey, type KeyObject } from "node:crypto";

export interface Keyring {
  activeId: string;
  activePrivate: KeyObject;
  /** every key that ever signed a receipt, by ID, so old receipts keep verifying */
  publics: Map<string, KeyObject>;
}

const unesc = (s: string) => s.replace(/\\n/g, "\n");

/**
 * RECEIPT_KEYS is JSON: {"k1": {"private": "<PEM>", "public": "<PEM>"}, "k2": {...}}.
 * RECEIPT_ACTIVE_KEY names the key that signs new receipts (needs a private part).
 * To rotate: add a new key, point RECEIPT_ACTIVE_KEY at it, keep the old key (public part is enough).
 */
export function loadKeyring(keysJson: string, activeId: string): Keyring {
  const raw = JSON.parse(keysJson) as Record<string, { private?: string; public?: string }>;
  const publics = new Map<string, KeyObject>();
  let activePrivate: KeyObject | undefined;
  for (const [id, k] of Object.entries(raw)) {
    if (k.private) {
      const priv = createPrivateKey(unesc(k.private));
      publics.set(id, createPublicKey(priv));
      if (id === activeId) activePrivate = priv;
    } else if (k.public) {
      publics.set(id, createPublicKey(unesc(k.public)));
    } else {
      throw new Error(`key ${id} has neither a private nor a public part`);
    }
  }
  if (!activePrivate) throw new Error(`RECEIPT_ACTIVE_KEY "${activeId}" has no private key in RECEIPT_KEYS`);
  return { activeId, activePrivate, publics };
}

export function publicKeyList(ring: Keyring) {
  return [...ring.publics].map(([keyId, key]) => ({
    keyId,
    publicKey: key.export({ type: "spki", format: "pem" }).toString(),
    active: keyId === ring.activeId,
  }));
}
