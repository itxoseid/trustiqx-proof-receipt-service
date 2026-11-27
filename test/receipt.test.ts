import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { generateKeyPairSync } from "node:crypto";
import type { AddressInfo } from "node:net";
import { ReceiptService } from "../src/service.ts";
import { loadKeyring, type Keyring } from "../src/keys.ts";
import { loadLists } from "../src/lists.ts";
import { Store } from "../src/store.ts";
import { Sender } from "../src/outbox.ts";
import { makeServer } from "../src/server.ts";
import { signRequest } from "../src/auth.ts";

const lists = loadLists("./settings/lists.json");
const pem = (k: any, t: "pkcs8" | "spki") => k.export({ type: t, format: "pem" }).toString();
function newKey() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return { private: pem(privateKey, "pkcs8"), public: pem(publicKey, "spki") };
}
function ring(keys: Record<string, { private?: string; public?: string }>, active: string): Keyring {
  return loadKeyring(JSON.stringify(keys), active);
}
function mk(clock?: () => Date) {
  const store = new Store(":memory:");
  const svc = new ReceiptService(store, ring({ k1: newKey() }, "k1"), lists, clock);
  return { svc, store };
}
const input = { result: "VERIFIED", domain: "HT", method: "face + fingerprint", verifier: "acct_test_bank", proof: "secret-proof-bytes" };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

test("receipt has the seven fields, a key ID and a signature, and verifies", () => {
  const { svc } = mk();
  const r = svc.create(input);
  assert.deepEqual(Object.keys(r).sort(), ["domain", "keyId", "method", "proofFingerprint", "proofId", "result", "signature", "timestamp", "verifier"]);
  assert.equal(r.keyId, "k1");
  assert.match(r.proofId, /^prf_[0-9A-Z]{26}$/);
  assert.equal(svc.verify(r), true);
});

test("one changed character fails the signature check (every signed field)", () => {
  const { svc } = mk();
  const r = svc.create(input);
  for (const k of ["result", "proofId", "domain", "timestamp", "method", "verifier", "proofFingerprint", "signature"] as const) {
    const v = r[k];
    assert.equal(svc.verify({ ...r, [k]: (v[0] === "A" ? "B" : "A") + v.slice(1) }), false, `tampering ${k} must fail`);
  }
  assert.equal(svc.verify({ ...r, keyId: "nope" }), false);
  assert.equal(svc.verify({ ...r, signature: undefined }), false);
});

test("a name or a date in ANY field is refused", () => {
  const { svc } = mk();
  const bad = ["Jane Doe", "jane", "Jane Doe 1999-01-01", "1999-01-01", "jane@x.com", "face + Jane"];
  for (const field of ["result", "domain", "method", "verifier"] as const) {
    for (const v of bad) assert.throws(() => svc.create({ ...input, [field]: v }), `${field}=${v} must be refused`);
  }
  assert.throws(() => svc.create({ ...input, verifier: "acct_jane doe" }));
  assert.throws(() => svc.create({ ...input, verifier: "acct_" }));
});

test("a result or method that does not belong to its domain is refused", () => {
  const { svc } = mk();
  assert.throws(() => svc.create({ ...input, result: "ALLOWED" }), "AI result under HT");
  assert.throws(() => svc.create({ ...input, domain: "AI" }), "HT result under AI");
  assert.throws(() => svc.create({ ...input, method: "tag_scan" }), "PW method under HT");
  assert.throws(() => svc.create({ ...input, domain: "XX" }));
  for (const [code, d] of Object.entries(lists)) {
    const r = svc.create({ ...input, domain: code, result: d.results[1], method: d.methods[0] });
    assert.equal(r.domain, code);
  }
});

test("extra personal fields are never copied, saved or logged", () => {
  const { svc, store } = mk();
  const logs: string[] = [];
  const orig = [console.log, console.error, console.warn];
  console.log = console.error = console.warn = (...a: unknown[]) => logs.push(a.join(" "));
  let r;
  try {
    r = svc.create({ ...input, name: "Jane Doe", birthday: "1999-01-01", email: "jane@x.com", nested: { name: "Jane Doe" } });
  } finally {
    [console.log, console.error, console.warn] = orig;
  }
  const all = JSON.stringify(r) + JSON.stringify(store.get(r.proofId)) + JSON.stringify(store.nextOutbox()) + logs.join("\n");
  for (const pii of ["Jane", "Doe", "1999", "jane@x.com", "secret-proof-bytes"]) assert.ok(!all.includes(pii), `${pii} leaked`);
});

test("1,000 receipts at the same moment all get different proof IDs", () => {
  const { svc } = mk(() => new Date("2026-11-26T16:00:00Z"));
  assert.equal(new Set(Array.from({ length: 1000 }, () => svc.create(input).proofId)).size, 1000);
});

test("saved receipts cannot be changed; a failed save leaves no outbox entry", () => {
  const { svc, store } = mk();
  const r = svc.create(input);
  assert.deepEqual(svc.lookup(r.proofId), r);
  assert.throws(() => (store as any).db.exec(`UPDATE receipts SET result='X'`));
  assert.throws(() => (store as any).db.exec(`DELETE FROM receipts`));
  assert.equal(store.pendingCount(), 1);
  assert.throws(() => store.saveWithOutbox(r)); // duplicate id: whole step rolls back
  assert.equal(store.pendingCount(), 1);
});

test("a receipt signed with the old key still verifies after a new key is added", () => {
  const k1 = newKey(), k2 = newKey();
  const store = new Store(":memory:");
  const old = new ReceiptService(store, ring({ k1 }, "k1"), lists).create(input);
  const rotated = new ReceiptService(store, ring({ k1: { public: k1.public }, k2 }, "k2"), lists);
  const fresh = rotated.create(input);
  assert.equal(fresh.keyId, "k2");
  assert.equal(rotated.verify(old), true, "last year's receipt");
  assert.equal(rotated.verify(fresh), true);
  assert.deepEqual(rotated.publicKeys().map((k) => [k.keyId, k.active]), [["k1", false], ["k2", true]]);
  assert.equal(rotated.verify({ ...old, keyId: "k2" }), false, "swapping the key ID breaks it");
});

test("create door: refuses no signature, a wrong signature and an old request, writes nothing; the other doors stay open", async () => {
  const { svc, store } = mk();
  const secret = "s".repeat(40);
  const server = makeServer(svc, secret);
  await new Promise<void>((r) => server.listen(0, r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const body = JSON.stringify(input);
  const post = (ts: string | null, sig: string | null, b = body) =>
    fetch(`${base}/receipts`, { method: "POST", headers: { "content-type": "application/json", ...(ts ? { "x-receipt-timestamp": ts } : {}), ...(sig ? { "x-receipt-signature": sig } : {}) }, body: b });
  const now = () => String(Math.floor(Date.now() / 1000));
  try {
    assert.equal((await post(null, null)).status, 401, "no signature");
    const t = now();
    assert.equal((await post(t, "0".repeat(64))).status, 401, "wrong signature");
    assert.equal((await post(t, signRequest("another-secret-another-secret-another", t, body))).status, 401, "wrong secret");
    assert.equal((await post(t, signRequest(secret, t, body), body + " ")).status, 401, "body changed after signing");
    const old = String(Math.floor(Date.now() / 1000) - 301);
    assert.equal((await post(old, signRequest(secret, old, body))).status, 401, "older than 5 minutes");
    assert.equal(store.pendingCount(), 0, "nothing was written");

    const res = await post(t, signRequest(secret, t, body));
    assert.equal(res.status, 201);
    const r = await res.json();
    const fresh = String(Math.floor(Date.now() / 1000) - 299);
    assert.equal((await post(fresh, signRequest(secret, fresh, body))).status, 201, "just inside 5 minutes");

    assert.deepEqual(await (await fetch(`${base}/receipts/${r.proofId}`)).json(), r);
    assert.equal((await fetch(`${base}/receipts/prf_00000000000000000000000000`)).status, 404);
    const v = (b: unknown) => fetch(`${base}/receipts/verify`, { method: "POST", body: JSON.stringify(b) }).then((x) => x.json());
    assert.deepEqual(await v(r), { valid: true });
    assert.deepEqual(await v({ ...r, result: "NOT VERIFIED" }), { valid: false });
    const pk = await (await fetch(`${base}/public-key`)).json();
    assert.equal(pk.keys[0].keyId, "k1");
    assert.match(pk.keys[0].publicKey, /BEGIN PUBLIC KEY/);
    const t2 = now();
    const bad = JSON.stringify({ result: "VERIFIED" });
    assert.equal((await post(t2, signRequest(secret, t2, bad), bad)).status, 400, "signed but invalid input");
  } finally {
    server.close();
  }
});

test("audit log switched off: 100 receipts made, all 100 arrive when it returns, once each and in order", async () => {
  const { svc, store } = mk();
  // a port with nothing listening = audit log is off
  const probe = createServer();
  await new Promise<void>((r) => probe.listen(0, r));
  const port = (probe.address() as AddressInfo).port;
  await new Promise<void>((r) => probe.close(() => r()));

  const ids = Array.from({ length: 100 }, () => svc.create(input).proofId);
  const sender = new Sender(store, `http://127.0.0.1:${port}`, { baseDelayMs: 5, maxDelayMs: 20, timeoutMs: 500 });
  await sender.drain();
  await sleep(30);
  await sender.drain();
  assert.equal(store.pendingCount(), 100, "nothing delivered, nothing dropped");

  const got: string[] = [];
  const seen = new Set<string>();
  const audit = createServer((req, res) => {
    let b = "";
    req.on("data", (c) => (b += c));
    req.on("end", () => {
      const id = JSON.parse(b).proofId as string;
      if (seen.has(id)) return res.writeHead(409).end();
      seen.add(id);
      got.push(id);
      res.writeHead(201).end();
    });
  });
  await new Promise<void>((r) => audit.listen(port, r));
  try {
    for (let i = 0; i < 100 && store.pendingCount() > 0; i++) {
      await sender.drain();
      await sleep(25);
    }
    assert.equal(store.pendingCount(), 0);
    assert.deepEqual(got, ids, "all 100, once each, oldest first");
    await sender.drain(); // sending again changes nothing
    assert.equal(got.length, 100);
  } finally {
    audit.close();
  }
});

test("409 'already in the log' counts as delivered; other errors are retried", async () => {
  const { svc, store } = mk();
  svc.create(input);
  const answers = [500, 503, 409];
  const sender = new Sender(store, "http://x", { baseDelayMs: 1, maxDelayMs: 2, fetchFn: (async () => new Response(null, { status: answers.shift() })) as typeof fetch });
  for (let i = 0; i < 20 && store.pendingCount(); i++) {
    await sender.drain();
    await sleep(5);
  }
  assert.equal(store.pendingCount(), 0);
  assert.equal(answers.length, 0, "tried 3 times");
});
