/**
 * The personal data filter.
 * Allow-list, not block-list: anything not named here is dropped before it
 * can be saved, logged or returned. A name or birthday has no way through.
 */
export interface CheckInput {
  result: string;
  domain: string;
  method: string;
  verifier: string;
  proof: string;
}

const ALLOWED = ["result", "domain", "method", "verifier", "proof"] as const;
const MAX_LEN = 200; // short labels only; a long free-text value is not a label
const MAX_PROOF = 1_000_000;
const LABEL = /^[A-Za-z0-9 _.+:\-]+$/; // plain labels, no free text like "Jane Doe, 1999-01-01"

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
    } else {
      if (v.length > MAX_LEN || !LABEL.test(v)) throw new InputError(`invalid value for ${k}`);
    }
    out[k] = v;
  }
  return out as unknown as CheckInput; // every other key in `raw` is simply never copied
}
