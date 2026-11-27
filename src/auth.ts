import { createHmac, timingSafeEqual } from "node:crypto";

export const MAX_AGE_SECONDS = 300; // requests older than 5 minutes are refused

/** HMAC-SHA256 over "<unix seconds>.<raw body>", hex. This is what the engine sends. */
export function signRequest(secret: string, timestamp: string, body: string): string {
  return createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex");
}

/** Checks the engine's signature and that the request is fresh. Constant-time compare. */
export function checkEngineRequest(
  secret: string,
  timestamp: string | undefined,
  signature: string | undefined,
  body: string,
  nowMs = Date.now(),
): boolean {
  if (!timestamp || !signature || !/^\d{1,12}$/.test(timestamp)) return false;
  if (Math.abs(nowMs / 1000 - Number(timestamp)) > MAX_AGE_SECONDS) return false;
  const want = Buffer.from(signRequest(secret, timestamp, body));
  const got = Buffer.from(signature);
  return got.length === want.length && timingSafeEqual(got, want);
}
