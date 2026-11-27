import { filterInput } from "./filter.ts";
import type { Keyring } from "./keys.ts";
import { publicKeyList } from "./keys.ts";
import type { Lists } from "./lists.ts";
import { fingerprint, newProofId, type SignedReceipt } from "./receipt.ts";
import { signReceipt, verifyReceipt } from "./sign.ts";
import type { Store } from "./store.ts";

/**
 * The whole service as plain functions. The HTTP server is a thin wrapper.
 * (The engine-signature check on the create door lives in the server; this class
 * trusts whoever calls it, so only wire it behind that check.)
 */
export class ReceiptService {
  private store: Store;
  private ring: Keyring;
  private lists: Lists;
  private clock: () => Date;
  constructor(store: Store, ring: Keyring, lists: Lists, clock: () => Date = () => new Date()) {
    this.store = store;
    this.ring = ring;
    this.lists = lists;
    this.clock = clock;
  }

  create(rawInput: unknown): SignedReceipt {
    const input = filterInput(rawInput, this.lists); // checked against the fixed lists first
    const now = this.clock();
    const receipt = {
      result: input.result,
      proofId: newProofId(now.getTime()),
      domain: input.domain,
      timestamp: now.toISOString(),
      method: input.method,
      verifier: input.verifier,
      proofFingerprint: fingerprint(input.proof), // the proof itself is never stored
    };
    const signed = signReceipt(receipt, this.ring); // records which key signed
    this.store.saveWithOutbox(signed); // receipt + outbox entry in one step
    return signed;
  }

  verify(candidate: unknown): boolean {
    return verifyReceipt(candidate, this.ring);
  }

  lookup(proofId: string): SignedReceipt | null {
    return this.store.get(proofId);
  }

  publicKeys() {
    return publicKeyList(this.ring);
  }
}
