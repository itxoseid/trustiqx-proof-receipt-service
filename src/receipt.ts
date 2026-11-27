import { createHash, randomBytes } from "node:crypto";

/** The seven fields. Nothing else ever goes into the signed part of a receipt. */
export interface Receipt {
  result: string;
  proofId: string;
  domain: string;
  timestamp: string; // ISO 8601 UTC, e.g. 2026-11-26T16:00:00.000Z
  method: string;
  verifier: string;
  proofFingerprint: string; // full SHA-256 hex of the proof
}

/** The seven fields plus which key signed them (not part of what is signed) and the signature. */
export interface SignedReceipt extends Receipt {
  keyId: string;
  signature: string; // base64 Ed25519 over canonical(receipt)
}

/** Fixed order. The signature covers exactly these, in exactly this order. */
export const FIELDS = [
  "result",
  "proofId",
  "domain",
  "timestamp",
  "method",
  "verifier",
  "proofFingerprint",
] as const;

export function canonical(r: Receipt): string {
  return JSON.stringify(FIELDS.map((k) => [k, r[k]]));
}

const B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // Crockford

/** prf_ + 10 time chars + 16 random chars. Sortable by time, never repeats in practice. */
export function newProofId(now = Date.now()): string {
  let t = "";
  for (let n = now, i = 0; i < 10; i++, n = Math.floor(n / 32)) t = B32[n % 32] + t;
  const rnd = randomBytes(16);
  let r = "";
  for (let i = 0; i < 16; i++) r += B32[rnd[i] % 32];
  return `prf_${t}${r}`;
}

/** Short code calculated from the proof. The proof itself is not kept. */
export function fingerprint(proof: string | Uint8Array): string {
  return createHash("sha256").update(proof).digest("hex");
}
