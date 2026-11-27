# TrustIQX Proof Receipt Service

A small backend that writes a signed, privacy-safe receipt every time the TrustIQX engine answers a check, and delivers every receipt to the audit log.

A receipt proves that a check happened without saying who the person is. It holds **no personal data**.

```
Engine ──signed request──▶ Receipt service ──outbox──▶ Audit log
 yes/no                    checks, signs, saves        keeps every receipt
```

## What it guarantees

| Promise | How |
|---|---|
| Only the engine can create a receipt | The create door needs the engine's signature (HMAC) and a request under 5 minutes old |
| Nothing personal can get in | Every field is checked against fixed lists. Free text, names and dates have no way in |
| Every receipt reaches the audit log | A receipt and its outbox entry are saved in one database step. A sender delivers them oldest first and retries until the log answers |
| Old receipts keep verifying | Each receipt records which key signed it. The public-key door lists every key |
| A receipt cannot be changed | Ed25519 signature, append-only table that refuses `UPDATE` and `DELETE` |

## Quick start

Needs **Node.js 22.18+** (built-in SQLite, no native dependencies).

```bash
npm install
npm run keygen      # creates .env with a signing key and the engine secret
npm start           # reads .env, listens on :8787
npm test            # 11 tests
```

Then open `.env` and set `RECEIPT_AUDIT_LOG_URL` to the audit log's address, and give `RECEIPT_ENGINE_SECRET` to the engine.

### Settings (`.env`)

| Variable | Purpose |
|---|---|
| `RECEIPT_KEYS` | JSON of signing keys by ID. `npm run keygen` makes `k1` |
| `RECEIPT_ACTIVE_KEY` | The key ID that signs new receipts |
| `RECEIPT_ENGINE_SECRET` | Shared secret (32+ chars) the engine signs requests with |
| `RECEIPT_AUDIT_LOG_URL` | Audit log base URL. Receipts are sent to `POST <url>/receipts` |
| `RECEIPT_DB_PATH` | SQLite file. Default `./receipts.db` |
| `RECEIPT_LISTS_PATH` | Fixed lists file. Default `./settings/lists.json` |
| `PORT` | Default `8787` |

The private key lives in settings only, never in code. `.env` and `*.db` are git-ignored.

## API

### `POST /receipts` (engine only)
Body: `{ "result", "domain", "method", "verifier", "proof" }`. Returns `201` with the receipt.

The engine signs every request. Send two headers:

| Header | Value |
|---|---|
| `X-Receipt-Timestamp` | Current Unix time in seconds |
| `X-Receipt-Signature` | Hex `HMAC-SHA256(secret, "<timestamp>.<raw request body>")` |

```js
import { createHmac } from "node:crypto";
const body = JSON.stringify({ result: "VERIFIED", domain: "HT", method: "face + fingerprint", verifier: "acct_test_bank", proof });
const ts = String(Math.floor(Date.now() / 1000));
const sig = createHmac("sha256", process.env.RECEIPT_ENGINE_SECRET).update(`${ts}.${body}`).digest("hex");
await fetch("http://localhost:8787/receipts", { method: "POST", body,
  headers: { "content-type": "application/json", "x-receipt-timestamp": ts, "x-receipt-signature": sig } });
```

`401` if the signature is missing or wrong or the request is older than 5 minutes (nothing is written). `400` if any value is not on the fixed lists.

### `POST /receipts/verify` (open)
Body: a receipt. Returns `{ "valid": true | false }`.

### `GET /receipts/:proofId` (open)
The saved receipt, or `404`.

### `GET /public-key` (open)
Every key by its ID, so a receipt signed last year still verifies after a new key is added.
```json
{ "keys": [ { "keyId": "k1", "publicKey": "-----BEGIN PUBLIC KEY-----…", "active": true } ] }
```

## The receipt

`result`, `proofId`, `domain`, `timestamp`, `method`, `verifier`, `proofFingerprint` (the seven signed fields), plus `keyId` and `signature`.

- `proofId`: `prf_` + 26 characters, never reused.
- `proofFingerprint`: full SHA-256 of the proof. The proof itself is never stored.
- `signature`: base64 Ed25519 over the seven fields in fixed order. `keyId` is not signed. It only says which key to check against.
- Offline check: rebuild `JSON.stringify([["result",…],["proofId",…],["domain",…],["timestamp",…],["method",…],["verifier",…],["proofFingerprint",…]])` and verify the signature with the public key named by `keyId`.

## The fixed lists

`settings/lists.json` holds the six domains, the results each can give, and the methods each can use. A value is accepted only if it is on the list for that receipt's domain.

| Domain | Results |
|---|---|
| HT Human Trust | VERIFIED / NOT VERIFIED |
| DV Device Trust | AUTHORISED / REJECTED |
| DT Digital Trust | UNMODIFIED / MODIFIED |
| ET Enterprise Trust | COMPLIANT / NON-COMPLIANT |
| AI AI Trust | ALLOWED / BLOCKED |
| PW Physical Trust | GENUINE / COUNTERFEIT |

- `method` is one registered method for the domain, or several joined with ` + ` (for example `face + fingerprint`).
- `verifier` must look like an account ID: `acct_` followed by letters, digits or underscores.
- **The method lists are placeholders.** The brief names the domains and results but not the methods. Edit `settings/lists.json` to match what each domain really uses. No code change is needed.

## Delivery to the audit log

1. Saving a receipt also adds it to the **outbox**, in the same database step.
2. A sender takes receipts from the outbox oldest first and posts each one, as it is, to the audit log's add door.
3. `201` (added) and `409` (already in the log) both count as delivered.
4. If the log does not answer, the sender waits (1s, 2s, 4s … up to 60s) and tries again. Nothing is sent past a receipt that is still waiting, so order is kept, and nothing is dropped. After a restart it carries on from where it stopped.

## Rotating the signing key

1. Run `npm run keygen` in a scratch folder to get a new key pair, or generate one yourself.
2. Add it to `RECEIPT_KEYS` as `k2`. Keep `k1` (its public part is enough).
3. Set `RECEIPT_ACTIVE_KEY=k2` and restart.

New receipts are signed with `k2`. Old receipts still verify with `k1`.

## Project layout

```
settings/lists.json   the six domains, their results and methods
src/lists.ts          loads the lists
src/filter.ts         personal data filter (fixed lists + account-ID shape)
src/auth.ts           engine request signature check
src/receipt.ts        fields, proof ID, fingerprint, canonical form
src/keys.ts           key ring (key ID to key)
src/sign.ts           Ed25519 sign and verify
src/store.ts          SQLite: receipts (append-only) and outbox
src/outbox.ts         the sender
src/service.ts        the service as plain functions
src/server.ts         HTTP doors and start-up
scripts/keygen.ts     creates .env
test/                 11 tests
```

## Tests

`npm test` proves, among others:
- A name or a date in any field is refused.
- A result or method that does not belong to its domain is refused.
- A create request with no signature, a wrong one, or one older than 5 minutes is refused, and nothing is written.
- A receipt signed with the old key still verifies after a new key is added.
- With the audit log switched off, 100 receipts are created. When it comes back, all 100 arrive, once each and in order.
- One changed character in a receipt fails verification, and 1,000 receipts made at the same moment get different proof IDs.
