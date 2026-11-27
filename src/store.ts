import { DatabaseSync } from "node:sqlite";
import type { SignedReceipt } from "./receipt.ts";

/** Append-only. There is no update and no delete: a saved receipt never changes. */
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
        signature TEXT NOT NULL
      );
      CREATE TRIGGER IF NOT EXISTS receipts_no_update BEFORE UPDATE ON receipts
        BEGIN SELECT RAISE(ABORT, 'receipts are immutable'); END;
      CREATE TRIGGER IF NOT EXISTS receipts_no_delete BEFORE DELETE ON receipts
        BEGIN SELECT RAISE(ABORT, 'receipts are immutable'); END;
    `);
  }

  save(r: SignedReceipt): void {
    this.db
      .prepare(`INSERT INTO receipts VALUES (?,?,?,?,?,?,?,?)`)
      .run(r.proofId, r.result, r.domain, r.timestamp, r.method, r.verifier, r.proofFingerprint, r.signature);
  }

  get(proofId: string): SignedReceipt | null {
    const row = this.db.prepare(`SELECT * FROM receipts WHERE proof_id = ?`).get(proofId) as
      | Record<string, string>
      | undefined;
    if (!row) return null;
    return {
      result: row.result,
      proofId: row.proof_id,
      domain: row.domain,
      timestamp: row.timestamp,
      method: row.method,
      verifier: row.verifier,
      proofFingerprint: row.proof_fingerprint,
      signature: row.signature,
    };
  }

  close(): void {
    this.db.close();
  }
}
