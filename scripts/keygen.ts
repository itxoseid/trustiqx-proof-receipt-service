import { generateKeyPairSync, randomBytes } from "node:crypto";
import { existsSync, writeFileSync } from "node:fs";

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const pem = (k: typeof privateKey | typeof publicKey, type: "pkcs8" | "spki") => k.export({ type, format: "pem" }).toString().trim();
const keys = JSON.stringify({ k1: { private: pem(privateKey, "pkcs8"), public: pem(publicKey, "spki") } });
const secret = randomBytes(32).toString("hex");

const env = `# Made by npm run keygen. Keep this file private. Never commit it.
RECEIPT_KEYS='${keys}'
RECEIPT_ACTIVE_KEY=k1
# Shared with the engine only. The engine signs each create request with it.
RECEIPT_ENGINE_SECRET=${secret}
# Where receipts are delivered. Usman's audit log, no trailing path.
RECEIPT_AUDIT_LOG_URL=http://localhost:3000
RECEIPT_DB_PATH=./receipts.db
PORT=8787
`;

if (existsSync(".env")) {
  console.error(".env already exists, so I did not touch it. Delete it first if you want new keys.");
  process.exit(1);
}
writeFileSync(".env", env, { mode: 0o600 });
console.log("Created .env with a new signing key (k1) and an engine secret.");
console.log("Give RECEIPT_ENGINE_SECRET to the engine. Set RECEIPT_AUDIT_LOG_URL to the audit log's address.");
