import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { checkEngineRequest } from "./auth.ts";
import { InputError } from "./filter.ts";
import { loadKeyring } from "./keys.ts";
import { loadLists } from "./lists.ts";
import { Sender } from "./outbox.ts";
import { ReceiptService } from "./service.ts";
import { Store } from "./store.ts";

const MAX_BODY = 2_000_000;

function send(res: ServerResponse, code: number, body: unknown) {
  res.writeHead(code, { "content-type": "application/json", "cache-control": "no-store" });
  res.end(JSON.stringify(body));
}

async function readBody(req: IncomingMessage): Promise<string> {
  let size = 0;
  const chunks: Buffer[] = [];
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > MAX_BODY) throw new InputError("body too large");
    chunks.push(c as Buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function parse(body: string): unknown {
  try {
    return JSON.parse(body);
  } catch {
    throw new InputError("body is not valid JSON");
  }
}

/**
 * POST /receipts          create (engine only: signed request, see README)
 * POST /receipts/verify   open
 * GET  /receipts/:proofId open
 * GET  /public-key        open, returns every key by its ID
 */
export function makeServer(svc: ReceiptService, engineSecret: string, onCreated?: () => void) {
  if (!engineSecret) throw new Error("an engine secret is required");
  return createServer(async (req, res) => {
    try {
      const path = new URL(req.url ?? "/", "http://x").pathname;

      if (req.method === "GET" && path === "/public-key") return send(res, 200, { keys: svc.publicKeys() });

      if (req.method === "POST" && path === "/receipts") {
        const body = await readBody(req);
        const ok = checkEngineRequest(
          engineSecret,
          req.headers["x-receipt-timestamp"] as string | undefined,
          req.headers["x-receipt-signature"] as string | undefined,
          body,
        );
        if (!ok) return send(res, 401, { error: "unauthorized" }); // refuse; nothing is written
        const receipt = svc.create(parse(body));
        onCreated?.();
        return send(res, 201, receipt);
      }

      if (req.method === "POST" && path === "/receipts/verify") {
        return send(res, 200, { valid: svc.verify(parse(await readBody(req))) });
      }

      const m = req.method === "GET" && path.match(/^\/receipts\/(prf_[0-9A-Z]{26})$/);
      if (m) {
        const r = svc.lookup(m[1]);
        return r ? send(res, 200, r) : send(res, 404, { error: "not found" });
      }
      send(res, 404, { error: "not found" });
    } catch (e) {
      if (e instanceof InputError) return send(res, 400, { error: e.message });
      console.error("internal error:", e instanceof Error ? e.name : "unknown"); // never echo input
      send(res, 500, { error: "internal error" });
    }
  });
}

function need(name: string): string {
  const v = process.env[name];
  if (!v) {
    console.error(`${name} is not set. Run \`npm run keygen\` to create a .env, or set it in your settings.`);
    process.exit(1);
  }
  return v;
}

// run directly: settings come from the environment (npm start loads .env)
if (import.meta.url === `file://${process.argv[1]}`) {
  const secret = need("RECEIPT_ENGINE_SECRET");
  if (secret.length < 32) {
    console.error("RECEIPT_ENGINE_SECRET must be at least 32 characters.");
    process.exit(1);
  }
  const ring = loadKeyring(need("RECEIPT_KEYS"), need("RECEIPT_ACTIVE_KEY"));
  const lists = loadLists(process.env.RECEIPT_LISTS_PATH ?? "./settings/lists.json");
  const store = new Store(process.env.RECEIPT_DB_PATH ?? "./receipts.db");
  const sender = new Sender(store, need("RECEIPT_AUDIT_LOG_URL"));
  sender.start();
  void sender.drain(); // deliver anything left over from before a restart
  const port = Number(process.env.PORT ?? 8787);
  makeServer(new ReceiptService(store, ring, lists), secret, () => void sender.drain()).listen(port, () =>
    console.log(`proof receipt service on :${port}`),
  );
}
