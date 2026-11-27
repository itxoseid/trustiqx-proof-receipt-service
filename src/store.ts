import { DatabaseSync } from "node:sqlite";
import type { SignedReceipt } from "./receipt.ts";

export interface OutboxItem {
  seq: number;
  receipt: SignedReceipt;
  attempts: number;
  nextAttemptAt: number; // epoch ms
}

/**
 * Receipts are append-only: no update, no delete. The outbox is the list of receipts
 * still to be delivered to the audit log. A receipt and its outbox entry are written
 * in one database step, so one can never exist without the other.
 */
export class Store {
  private db: DatabaseSync;
  constructor(path: string) {
    this.db = new DatabaseSync(path);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS receipts (
        proof_id TEXT PRIMARY KEY,
        result TEXT NOT NULL,
        domain TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        method TEXT NOT NULL,
        verifier TEXT NOT NULL,
        proof_fingerprint TEXT NOT NULL,
        key_id TEXT NOT NULL DEFAULT 'k1',
        signature TEXT NOT NULL
      );
      CREATE TRIGGER IF NOT EXISTS receipts_no_update BEFORE UPDATE ON receipts
        BEGIN SELECT RAISE(ABORT, 'receipts are immutable'); END;
      CREATE TRIGGER IF NOT EXISTS receipts_no_delete BEFORE DELETE ON receipts
        BEGIN SELECT RAISE(ABORT, 'receipts are immutable'); END;
      CREATE TABLE IF NOT EXISTS outbox (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        proof_id TEXT NOT NULL UNIQUE REFERENCES receipts(proof_id),
        attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt_at INTEGER NOT NULL DEFAULT 0,
        delivered_at INTEGER
      );
    `);
    // databases made by Part 1 have no key_id column
    const cols = this.db.prepare(`PRAGMA table_info(receipts)`).all() as { name: string }[];
    if (!cols.some((c) => c.name === "key_id")) {
      this.db.exec(`DROP TRIGGER receipts_no_update; ALTER TABLE receipts ADD COLUMN key_id TEXT NOT NULL DEFAULT 'k1';
        CREATE TRIGGER receipts_no_update BEFORE UPDATE ON receipts BEGIN SELECT RAISE(ABORT, 'receipts are immutable'); END;`);
    }
  }

  /** One database step: the receipt and its outbox entry, or neither. */
  saveWithOutbox(r: SignedReceipt): void {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db
        .prepare(`INSERT INTO receipts (proof_id,result,domain,timestamp,method,verifier,proof_fingerprint,key_id,signature) VALUES (?,?,?,?,?,?,?,?,?)`)
        .run(r.proofId, r.result, r.domain, r.timestamp, r.method, r.verifier, r.proofFingerprint, r.keyId, r.signature);
      this.db.prepare(`INSERT INTO outbox (proof_id) VALUES (?)`).run(r.proofId);
      this.db.exec("COMMIT");
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }

  private toReceipt(row: Record<string, string>): SignedReceipt {
    return {
      result: row.result,
      proofId: row.proof_id,
      domain: row.domain,
      timestamp: row.timestamp,
      method: row.method,
      verifier: row.verifier,
      proofFingerprint: row.proof_fingerprint,
      keyId: row.key_id,
      signature: row.signature,
    };
  }

  get(proofId: string): SignedReceipt | null {
    const row = this.db.prepare(`SELECT * FROM receipts WHERE proof_id = ?`).get(proofId) as Record<string, string> | undefined;
    return row ? this.toReceipt(row) : null;
  }

  /** The oldest receipt not yet delivered. Order is strict: nothing is sent past it. */
  nextOutbox(): OutboxItem | null {
    const row = this.db
      .prepare(`SELECT o.seq, o.attempts, o.next_attempt_at, r.* FROM outbox o JOIN receipts r ON r.proof_id = o.proof_id
                WHERE o.delivered_at IS NULL ORDER BY o.seq LIMIT 1`)
      .get() as Record<string, any> | undefined;
    if (!row) return null;
    return { seq: row.seq, receipt: this.toReceipt(row), attempts: row.attempts, nextAttemptAt: row.next_attempt_at };
  }

  markDelivered(seq: number, now: number): void {
    this.db.prepare(`UPDATE outbox SET delivered_at = ? WHERE seq = ?`).run(now, seq);
  }

  markFailed(seq: number, nextAttemptAt: number): void {
    this.db.prepare(`UPDATE outbox SET attempts = attempts + 1, next_attempt_at = ? WHERE seq = ?`).run(nextAttemptAt, seq);
  }

  pendingCount(): number {
    return (this.db.prepare(`SELECT COUNT(*) AS n FROM outbox WHERE delivered_at IS NULL`).get() as { n: number }).n;
  }

  close(): void {
    this.db.close();
  }
}
