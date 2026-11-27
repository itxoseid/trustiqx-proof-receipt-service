import { generateKeyPairSync } from "node:crypto";

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const esc = (k: typeof privateKey | typeof publicKey, type: "pkcs8" | "spki") =>
  k.export({ type, format: "pem" }).toString().trim().replace(/\n/g, "\\n");
console.log(`RECEIPT_PRIVATE_KEY="${esc(privateKey, "pkcs8")}"`);
console.log(`RECEIPT_PUBLIC_KEY="${esc(publicKey, "spki")}"`);
