import type { Lists } from "./lists.ts";

/**
 * The personal data filter.
 * Allow-list, not block-list. Only five inputs are ever read, and every label must be
 * ON a fixed list (or match the account-ID shape), so free text such as a name or a
 * date has no way in. Anything else in the request is never copied.
 */
export interface CheckInput {
  result: string;
  domain: string;
  method: string;
  verifier: string;
  proof: string;
}

const MAX_PROOF = 1_000_000;
const MAX_METHODS = 4;
/** acct_ followed by letters, digits or underscores. A name or a date cannot match. */
export const VERIFIER = /^acct_[A-Za-z0-9_]{1,64}$/;

export class InputError extends Error {}

function str(src: Record<string, unknown>, k: string): string {
  const v = src[k];
  if (typeof v !== "string" || v.length === 0) throw new InputError(`missing or invalid field: ${k}`);
  return v;
}

export function filterInput(raw: unknown, lists: Lists): CheckInput {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new InputError("body must be a JSON object");
  }
  const src = raw as Record<string, unknown>;

  const domain = str(src, "domain");
  const dom = Object.hasOwn(lists, domain) ? lists[domain] : undefined;
  if (!dom) throw new InputError("invalid value for domain");

  const result = str(src, "result");
  if (!dom.results.includes(result)) throw new InputError("invalid value for result");

  const method = str(src, "method");
  const parts = method.split(" + ");
  if (parts.length > MAX_METHODS || new Set(parts).size !== parts.length || !parts.every((p) => dom.methods.includes(p))) {
    throw new InputError("invalid value for method");
  }

  const verifier = str(src, "verifier");
  if (!VERIFIER.test(verifier)) throw new InputError("invalid value for verifier");

  const proof = str(src, "proof");
  if (proof.length > MAX_PROOF) throw new InputError("proof too large");

  return { result, domain, method, verifier, proof }; // every other key in `raw` is never copied
}
