# TrustIQX Proof Receipt Service

[![CI](https://github.com/itxoseid/trustiqx-proof-receipt-service/actions/workflows/ci.yml/badge.svg)](https://github.com/itxoseid/trustiqx-proof-receipt-service/actions/workflows/ci.yml) ![Node 22+](https://img.shields.io/badge/node-22%2B-3c873a) ![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178c6) ![Signing](https://img.shields.io/badge/signing-Ed25519-6c4ab6)

**Build 1 of 4.** A small backend that writes a signed, privacy-safe receipt every time the TrustIQX engine answers a check.

The engine answers questions such as "is this person over 18?" with a yes or no. On its own, that answer leaves no record. This service sits directly behind the engine and writes a **receipt**: what was checked, when, how, and for whom. It signs the receipt so anyone can confirm it came from TrustIQX and was never altered.

A receipt contains **no personal data**. It proves a check happened without saying who the person is.

```
Engine â”€â”€â–¶ Receipt service â”€â”€â–¶ Audit log â”€â”€â–¶ Alerts engine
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
| `proofFingerprint` | `ba7816bfâ€¦15ad` | Full SHA-256 of the proof. The proof itself is never stored |
| `signature` | base64 | Ed25519 over the seven fields above |

## Quick start

Requires **Node.js 22.18+** (uses built-in SQLite, no native dependencies).

```bash
npm install
npm run keygen        # prints RECEIPT_PRIVATE_KEY and RECEIPT_PUBLIC_KEY
cp .env.example .env  # paste the two keys in
npm start             # listens on :8787
npm test              # 8 tests
```

### Docker

```bash
docker build -t trustiqx-receipts .
docker run -p 8787:8787 -v receipts:/data --env-file .env trustiqx-receipts
```

### Settings

| Variable | Required | Purpose |
|---|---|---|
| `RECEIPT_PRIVATE_KEY` | yes | Signing key. Lives in settings only, never in code |
| `RECEIPT_PUBLIC_KEY` | no | Derived from the private key if omitted |
| `RECEIPT_DB_PATH` | no | SQLite file. Default `./receipts.db` |
| `PORT` | no | Default `8787` |
| `RECEIPT_CREATE_TOKEN` | no | If set, `POST /receipts` requires `Authorization: Bearer <token>`. Recommended in production so only the engine can create receipts |

## API

### `POST /receipts`
Create a receipt.
```bash
curl -X POST localhost:8787/receipts -H 'content-type: application/json' -d '{
  "result": "VERIFIED", "domain": "HT", "method": "face + fingerprint",
  "verifier": "acct_test_bank", "proof": "<proof bytes>"
}'
```
Returns `201` with the signed receipt. Unknown fields are dropped. Invalid input returns `400`.

### `POST /receipts/verify`
Body: a receipt. Returns `{ "valid": true }` or `{ "valid": false }`.

### `GET /receipts/:proofId`
Returns the stored receipt, or `404`.

### `GET /public-key`
Returns the public key (PEM) so anyone can verify receipts offline.

### `GET /health`
Returns `{ "ok": true }`.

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
JSON.stringify([["result",â€¦],["proofId",â€¦],["domain",â€¦],["timestamp",â€¦],
                ["method",â€¦],["verifier",â€¦],["proofFingerprint",â€¦]])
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
- **Labels must be plain.** A name, email or birthday pasted into a label field is rejected, not stored.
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
- All four endpoints, including auth and bad input.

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

