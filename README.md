# TrustIQX Proof Receipt Service

**Build 1 of 4.** A small backend that writes a signed, privacy-safe receipt every time the TrustIQX engine answers a check.

The engine answers questions such as "is this person over 18?" with a yes or no. On its own, that answer leaves no record. This service sits directly behind the engine and writes a **receipt**: what was checked, when, how, and for whom. It signs the receipt so anyone can confirm it came from TrustIQX and was never altered.

A receipt contains **no personal data**. It proves a check happened without saying who the person is.

```
Engine ──▶ Receipt service ──▶ Audit log ──▶ Alerts engine
 yes/no    writes + signs      chains         watches for
           (this repo)         receipts       attacks
```

## The receipt

| Field | Example | Notes |
|---|---|---|
| `result` | `VERIFIED` | The engine's answer |
| `proofId` | `prf_01M8FHC8XA8HGFP3PBD79WPXB6` | Unique, never reused |
| `domain` | `HT` | |
| `timestamp` | `2026-11-26T16:00:00.000Z` | UTC, set by the service |
| `method` | `face + fingerprint` | |
| `verifier` | `acct_test_bank` | Who asked |
| `proofFingerprint` | `ba7816bf…15ad` | Full SHA-256 of the proof. The proof itself is never stored |
| `signature` | base64 | Ed25519 over the seven fields above |

## Quick start

Requires **Node.js 22.18+** (uses built-in SQLite, no native dependencies).

```bash
npm install
npm run keygen        # prints RECEIPT_PRIVATE_KEY and RECEIPT_PUBLIC_KEY
cp .env.example .env  # paste the two keys and set RECEIPT_CREATE_TOKEN
npm start             # listens on :8787
npm test              # 8 tests
```

### Settings

| Variable | Required | Purpose |
|---|---|---|
| `RECEIPT_PRIVATE_KEY` | yes | Signing key. Lives in settings only, never in code |
| `RECEIPT_PUBLIC_KEY` | no | Derived from the private key if omitted |
| `RECEIPT_CREATE_TOKEN` | yes | Secret the engine sends to create receipts. The service will not start without it (16+ chars) |
| `RECEIPT_METHODS` | no | Allowed checking methods, comma separated. Default `face,fingerprint,iris,voice,document,pin,otp` |
| `RECEIPT_DB_PATH` | no | SQLite file. Default `./receipts.db` |
| `PORT` | no | Default `8787` |

## API

### `POST /receipts`
Create a receipt.
```bash
curl -X POST localhost:8787/receipts -H 'content-type: application/json' -H "Authorization: Bearer $RECEIPT_CREATE_TOKEN" -d '{
  "result": "VERIFIED", "domain": "HT", "method": "face + fingerprint",
  "verifier": "acct_test_bank", "proof": "<proof bytes>"
}'
```
Requires `Authorization: Bearer <RECEIPT_CREATE_TOKEN>` (`401` otherwise). Returns `201` with the signed receipt. Unknown fields are dropped. Invalid input returns `400`.

### `POST /receipts/verify`
Body: a receipt. Returns `{ "valid": true }` or `{ "valid": false }`.

### `GET /receipts/:proofId`
Returns the stored receipt, or `404`.

### `GET /public-key`
Returns the public key (PEM) so anyone can verify receipts offline.

## Integrating with TrustIQX

**Option A, call the HTTP API.** Run the service next to the engine and `POST /receipts` after each check.

**Option B, import it.** `src/service.ts` exposes the whole service as plain functions:

```ts
import { ReceiptService } from "./src/service.ts";
import { loadKeys } from "./src/sign.ts";
import { Store } from "./src/store.ts";

const svc = new ReceiptService(new Store("./receipts.db"), loadKeys(process.env.RECEIPT_PRIVATE_KEY!));
const receipt = svc.create({ result, domain, method, verifier, proof });
svc.verify(receipt);        // boolean
svc.lookup(receipt.proofId); // receipt | null
```

**Audit log (Build 2)** can read receipts through `lookup` and chain on `proofId` and `signature`.

### Verifying a receipt offline
Rebuild the signed text and check the signature with the public key:
```
JSON.stringify([["result",…],["proofId",…],["domain",…],["timestamp",…],
                ["method",…],["verifier",…],["proofFingerprint",…]])
```
Ed25519, signature is base64. The reference implementation is `canonical()` in `src/receipt.ts`.

## How it works

For every check, the service:
1. Filters the input down to five allowed fields.
2. Creates a new proof ID.
3. Stamps the time.
4. Computes the proof's fingerprint, then discards the proof.
5. Signs the seven fields with the private key.
6. Saves the receipt and returns it.

## Privacy and security

- **Allow-list filter** (`src/filter.ts`). Only `result`, `domain`, `method`, `verifier` and `proof` are read. Everything else is never copied, so it cannot be saved, logged or returned.
- **Every label has a fixed shape.** `result` like `VERIFIED`, `domain` like `HT`, `verifier` like `acct_test_bank`, and `method` built only from known methods (`face + fingerprint`). A name, email or birthday in any of them is rejected, not stored.
- **Only the engine can create receipts.** The create door needs a bearer token.
- **The proof is never stored or logged.** Only its SHA-256 fingerprint is kept.
- **Receipts are immutable.** The database refuses `UPDATE` and `DELETE`.
- **Errors never echo input.**
- **The signing key lives in settings only.** `.env` and `*.db` are git-ignored.

## Tests

`npm test` covers:
- One changed character in any field fails the signature check.
- Personal data never appears in a receipt, the database or the logs.
- 1,000 receipts made at the same millisecond all get different proof IDs.
- A receipt signed by another key does not verify.
- Stored receipts cannot be changed or deleted.
- All four endpoints, including bad input.

## Project layout

```
src/receipt.ts   fields, proof ID, fingerprint, canonical form
src/filter.ts    personal data filter
src/sign.ts      Ed25519 sign and verify
src/store.ts     append-only SQLite storage
src/service.ts   the service as plain functions
src/server.ts    HTTP endpoints
scripts/keygen.ts  key pair generator
test/            test suite
```
