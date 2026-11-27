import { readFileSync } from "node:fs";

export interface Domain {
  name: string;
  results: string[];
  methods: string[];
}
export type Lists = Record<string, Domain>;

/** Loads the fixed lists (the six domains, their results and their methods) from the settings file. */
export function loadLists(path: string): Lists {
  const raw = JSON.parse(readFileSync(path, "utf8")) as { domains?: Lists };
  const d = raw.domains;
  if (!d || Object.keys(d).length === 0) throw new Error(`${path}: no domains defined`);
  for (const [code, dom] of Object.entries(d)) {
    if (!Array.isArray(dom.results) || !dom.results.length) throw new Error(`${path}: ${code} has no results`);
    if (!Array.isArray(dom.methods) || !dom.methods.length) throw new Error(`${path}: ${code} has no methods`);
  }
  return d;
}
