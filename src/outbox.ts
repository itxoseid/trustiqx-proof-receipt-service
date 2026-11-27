import type { Store } from "./store.ts";

export interface SenderOptions {
  fetchFn?: typeof fetch;
  now?: () => number;
  baseDelayMs?: number; // first retry wait; doubles each try
  maxDelayMs?: number;
  timeoutMs?: number;
}

/**
 * Delivers the outbox to the audit log's add door (POST <url>/receipts), oldest first.
 * 201 = added, 409 = already in the log: both count as delivered.
 * Anything else, or no answer, means wait (longer each time) and try again. Nothing is dropped,
 * and nothing is sent past a receipt that has not been delivered, so order is kept.
 */
export class Sender {
  private store: Store;
  private url: string;
  private o: Required<SenderOptions>;
  private running = false;
  private timer?: NodeJS.Timeout;

  constructor(store: Store, auditLogUrl: string, opts: SenderOptions = {}) {
    this.store = store;
    this.url = auditLogUrl.replace(/\/+$/, "") + "/receipts";
    this.o = {
      fetchFn: opts.fetchFn ?? fetch,
      now: opts.now ?? Date.now,
      baseDelayMs: opts.baseDelayMs ?? 1000,
      maxDelayMs: opts.maxDelayMs ?? 60_000,
      timeoutMs: opts.timeoutMs ?? 5000,
    };
  }

  private async deliver(item: ReturnType<Store["nextOutbox"]> & {}): Promise<boolean> {
    try {
      const res = await this.o.fetchFn(this.url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(item.receipt),
        signal: AbortSignal.timeout(this.o.timeoutMs),
      });
      return res.status === 201 || res.status === 409;
    } catch {
      return false; // no answer
    }
  }

  /** Sends everything that is due, oldest first. Stops at the first receipt that cannot be delivered. */
  async drain(): Promise<void> {
    if (this.running) return;
    this.running = true;
    try {
      for (;;) {
        const item = this.store.nextOutbox();
        if (!item || item.nextAttemptAt > this.o.now()) return;
        if (await this.deliver(item)) {
          this.store.markDelivered(item.seq, this.o.now());
        } else {
          const wait = Math.min(this.o.maxDelayMs, this.o.baseDelayMs * 2 ** item.attempts);
          this.store.markFailed(item.seq, this.o.now() + wait);
          return;
        }
      }
    } finally {
      this.running = false;
    }
  }

  start(intervalMs = 500): void {
    this.timer = setInterval(() => void this.drain(), intervalMs);
    this.timer.unref();
  }

  stop(): void {
    clearInterval(this.timer);
  }
}
