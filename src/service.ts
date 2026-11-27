import { filterInput } from "./filter.ts";
import { fingerprint, newProofId, type SignedReceipt } from "./receipt.ts";
import { signReceipt, verifyReceipt, type Keys } from "./sign.ts";
import type { Store } from "./store.ts";

/**
 * The whole service as plain functions. The HTTP server is a thin wrapper, so
 * Abdullah can also import this directly into the engine instead of calling HTTP.
 */
export class ReceiptService {
  private store: Store;
  private keys: Keys;
  private clock: () => Date;
  constructor(store: Store, keys: Keys, clock: () => Date = () => new Date()) {
    this.store = store;
    this.keys = keys;
    this.clock = clock;
  }

  /** Steps 1-7 from the brief. */
  create(rawInput: unknown): SignedReceipt {
    const input = filterInput(rawInput); // 5. personal data dropped (done first so nothing else ever sees it)
    const now = this.clock();
    const receipt = {
      result: input.result,
      proofId: newProofId(now.getTime()), // 2. new proof ID
      domain: input.domain,
      timestamp: now.toISOString(), // 3. time
      method: input.method,
      verifier: input.verifier,
      proofFingerprint: fingerprint(input.proof), // 4. fingerprint; the proof is never stored
    };
    const signed = signReceipt(receipt, this.keys); // 6. sign
    this.store.save(signed); // 7. save, then return
    return signed;
  }

  verify(candidate: unknown): boolean {
    return verifyReceipt(candidate, this.keys.publicKey);
  }

  lookup(proofId: string): SignedReceipt | null {
    return this.store.get(proofId);
  }

  publicKeyPem(): string {
    return this.keys.publicKeyPem;
  }
}
