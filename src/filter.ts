/**
 * The personal data filter.
 * Allow-list, not block-list: anything not named here is dropped before it
 * can be saved, logged or returned. A name or birthday has no way through,
 * not even inside an allowed field, because every label must match a fixed shape.
 */
export interface CheckInput {
  result: string;
  domain: string;
  method: string;
  verifier: string;
  proof: string;
}

const ALLOWED = ["result", "domain", "method", "verifier", "proof"] as const;
const MAX_PROOF = 1_000_000;

/** Checking methods that may appear in a receipt. Extend via RECEIPT_METHODS (comma separated). */
const DEFAULT_METHODS = ["face", "fingerprint", "iris", "voice", "document", "pin", "otp"];
const METHODS = new Set(
  (process.env.RECEIPT_METHODS ?? DEFAULT_METHODS.join(",")).split(",").map((m) => m.trim()).filter(Boolean),
);

const SHAPES: Record<string, (v: string) => boolean> = {
  result: (v) => /^[A-Z][A-Z_]{1,19}$/.test(v), // VERIFIED, DENIED
  domain: (v) => /^[A-Z]{2,6}$/.test(v), // HT
  verifier: (v) => /^acct_[a-z0-9_]{1,60}$/.test(v), // acct_test_bank
  method: (v) => {
    const parts = v.split(" + ");
    return parts.length <= 4 && new Set(parts).size === parts.length && parts.every((p) => METHODS.has(p));
  }, // face + fingerprint
};

export class InputError extends Error {}

export function filterInput(raw: unknown): CheckInput {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new InputError("body must be a JSON object");
  }
  const src = raw as Record<string, unknown>;
  const out: Record<string, string> = {};
  for (const k of ALLOWED) {
    const v = src[k];
    if (typeof v !== "string" || v.length === 0) throw new InputError(`missing or invalid field: ${k}`);
    if (k === "proof") {
      if (v.length > MAX_PROOF) throw new InputError("proof too large");
    } else if (!SHAPES[k](v)) {
      throw new InputError(`invalid value for ${k}`);
    }
    out[k] = v;
  }
  return out as unknown as CheckInput; // every other key in `raw` is simply never copied
}
