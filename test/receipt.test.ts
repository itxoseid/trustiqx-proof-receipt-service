import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { ReceiptService } from "../src/service.ts";
import { loadKeys } from "../src/sign.ts";
import { Store } from "../src/store.ts";
import { makeServer } from "../src/server.ts";

function mk() {
  const { privateKey } = generateKeyPairSync("ed25519");
  const keys = loadKeys(privateKey.export({ type: "pkcs8", format: "pem" }).toString());
  const store = new Store(":memory:");
  return { svc: new ReceiptService(store, keys), store, keys };
}
const input = { result: "VERIFIED", domain: "HT", method: "face + fingerprint", verifier: "acct_test_bank", proof: "secret-proof-bytes" };

test("receipt has seven fields + signature and verifies", () => {
  const { svc } = mk();
  const r = svc.create(input);
  assert.equal(Object.keys(r).length, 8);
  assert.match(r.proofId, /^prf_[0-9A-Z]{26}$/);
  assert.equal(r.proofFingerprint.length, 64);
  assert.equal(svc.verify(r), true);
});

test("one changed character fails the signature check (every field)", () => {
  const { svc } = mk();
  const r = svc.create(input);
  for (const k of ["result", "proofId", "domain", "timestamp", "method", "verifier", "proofFingerprint", "signature"] as const) {
    const v = r[k];
    const tampered = { ...r, [k]: (v[0] === "A" ? "B" : "A") + v.slice(1) };
    assert.equal(svc.verify(tampered), false, `tampering ${k} must fail`);
  }
  assert.equal(svc.verify({ ...r, signature: undefined }), false);
  assert.equal(svc.verify("nope"), false);
});

test("a receipt signed by another key does not verify", () => {
  const a = mk(), b = mk();
  assert.equal(b.svc.verify(a.svc.create(input)), false);
});

test("personal data never appears anywhere", () => {
  const { svc, store } = mk();
  const logs: string[] = [];
  const orig = [console.log, console.error, console.warn];
  console.log = console.error = console.warn = (...a: unknown[]) => logs.push(a.join(" "));
  let r;
  try {
    r = svc.create({ ...input, name: "Jane Doe", birthday: "1999-01-01", dob: "1999-01-01", email: "jane@x.com", nested: { name: "Jane Doe" } });
  } finally {
    [console.log, console.error, console.warn] = orig;
  }
  const everything = JSON.stringify(r) + JSON.stringify(store.get(r.proofId)) + logs.join("\n");
  for (const pii of ["Jane", "Doe", "1999", "jane@x.com", "secret-proof-bytes"]) {
    assert.ok(!everything.includes(pii), `${pii} leaked`);
  }
  assert.deepEqual(Object.keys(r).sort(), ["domain", "method", "proofFingerprint", "proofId", "result", "signature", "timestamp", "verifier"]);
});

test("a name or birthday typed into ANY label field is rejected", () => {
  const { svc } = mk();
  for (const field of ["result", "domain", "method", "verifier"] as const) {
    for (const bad of ["Jane Doe", "jane doe", "jane", "Jane", "1999-01-01", "jane@x.com", "face + Jane", "acct_jane doe"]) {
      assert.throws(() => svc.create({ ...input, [field]: bad }), `${field}=${bad} must be rejected`);
    }
  }
  assert.ok(svc.create({ ...input, method: "face" }));
  assert.ok(svc.create({ ...input, method: "face + fingerprint + voice" }));
});

test("1,000 receipts at the same moment get different proof IDs", () => {
  const { keys } = mk();
  const svc = new ReceiptService(new Store(":memory:"), keys, () => new Date("2026-11-26T16:00:00Z"));
  const ids = new Set(Array.from({ length: 1000 }, () => svc.create(input).proofId));
  assert.equal(ids.size, 1000);
});

test("saved receipt is found by proof ID and cannot be changed", () => {
  const { svc, store } = mk();
  const r = svc.create(input);
  assert.deepEqual(svc.lookup(r.proofId), r);
  assert.equal(svc.lookup("prf_00000000000000000000000000"), null);
  assert.throws(() => (store as any).db.exec(`UPDATE receipts SET result='DENIED'`));
  assert.throws(() => (store as any).db.exec(`DELETE FROM receipts`));
});

test("HTTP: create, lookup, verify, public key, bad input", async () => {
  const { svc } = mk();
  const server = makeServer(svc, "test-token-0123456789");
  await new Promise<void>((r) => server.listen(0, r));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;
  const auth = { authorization: "Bearer test-token-0123456789" };
  const post = (p: string, body: unknown, h: Record<string, string> = {}) =>
    fetch(base + p, { method: "POST", headers: { "content-type": "application/json", ...h }, body: JSON.stringify(body) });
  try {
    assert.equal((await post("/receipts", input)).status, 401, "no token");
    assert.equal((await post("/receipts", input, { authorization: "Bearer wrong" })).status, 401, "wrong token");
    const res = await post("/receipts", input, auth);
    assert.equal(res.status, 201);
    const r = await res.json();
    assert.deepEqual(await (await fetch(`${base}/receipts/${r.proofId}`)).json(), r);
    assert.equal((await fetch(`${base}/receipts/prf_00000000000000000000000000`)).status, 404);
    assert.deepEqual(await (await post("/receipts/verify", r)).json(), { valid: true });
    assert.deepEqual(await (await post("/receipts/verify", { ...r, result: "DENIED" })).json(), { valid: false });
    assert.match(await (await fetch(`${base}/public-key`)).text(), /BEGIN PUBLIC KEY/);
    assert.equal((await post("/receipts", { result: "VERIFIED" }, auth)).status, 400);
  } finally {
    server.close();
  }
});
