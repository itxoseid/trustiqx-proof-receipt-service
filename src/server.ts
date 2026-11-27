import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { timingSafeEqual } from "node:crypto";
import { InputError } from "./filter.ts";
import { ReceiptService } from "./service.ts";
import { loadKeys } from "./sign.ts";
import { Store } from "./store.ts";

const MAX_BODY = 2_000_000;

function send(res: ServerResponse, code: number, body: unknown, type = "application/json") {
  res.writeHead(code, { "content-type": type, "cache-control": "no-store" });
  res.end(type === "application/json" ? JSON.stringify(body) : String(body));
}

async function readJson(req: IncomingMessage): Promise<unknown> {
  let size = 0;
  const chunks: Buffer[] = [];
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > MAX_BODY) throw new InputError("body too large");
    chunks.push(c as Buffer);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new InputError("body is not valid JSON");
  }
}

function authorized(req: IncomingMessage, token: string): boolean {
  const got = Buffer.from(String(req.headers.authorization ?? ""));
  const want = Buffer.from(`Bearer ${token}`);
  return got.length === want.length && timingSafeEqual(got, want);
}

/** Only the engine may create receipts: POST /receipts needs `Authorization: Bearer <createToken>`. */
export function makeServer(svc: ReceiptService, createToken: string) {
  if (!createToken) throw new Error("a create token is required");
  return createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", "http://x");
      const path = url.pathname;

      if (req.method === "GET" && path === "/public-key")
        return send(res, 200, svc.publicKeyPem(), "application/x-pem-file");

      // create door
      if (req.method === "POST" && path === "/receipts") {
        if (!authorized(req, createToken)) return send(res, 401, { error: "unauthorized" });
        return send(res, 201, svc.create(await readJson(req)));
      }
      // verify door
      if (req.method === "POST" && path === "/receipts/verify") {
        return send(res, 200, { valid: svc.verify(await readJson(req)) });
      }
      // lookup door
      const m = req.method === "GET" && path.match(/^\/receipts\/(prf_[0-9A-Z]{26})$/);
      if (m) {
        const r = svc.lookup(m[1]);
        return r ? send(res, 200, r) : send(res, 404, { error: "not found" });
      }
      send(res, 404, { error: "not found" });
    } catch (e) {
      if (e instanceof InputError) return send(res, 400, { error: e.message });
      // never echo the input; log only the error class
      console.error("internal error:", e instanceof Error ? e.name : "unknown");
      send(res, 500, { error: "internal error" });
    }
  });
}

// run directly: settings come from the environment
if (import.meta.url === `file://${process.argv[1]}`) {
  const priv = process.env.RECEIPT_PRIVATE_KEY;
  if (!priv) {
    console.error("RECEIPT_PRIVATE_KEY is not set. Run `npm run keygen` and put the output in your settings.");
    process.exit(1);
  }
  const token = process.env.RECEIPT_CREATE_TOKEN;
  if (!token || token.length < 16) {
    console.error("RECEIPT_CREATE_TOKEN is not set (min 16 chars). Generate one: node -e \"console.log(require('crypto').randomBytes(32).toString('hex'))\"");
    process.exit(1);
  }
  const svc = new ReceiptService(
    new Store(process.env.RECEIPT_DB_PATH ?? "./receipts.db"),
    loadKeys(priv, process.env.RECEIPT_PUBLIC_KEY),
  );
  const port = Number(process.env.PORT ?? 8787);
  makeServer(svc, token).listen(port, () =>
    console.log(`proof receipt service on :${port}`),
  );
}
