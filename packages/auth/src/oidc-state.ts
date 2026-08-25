import { timingSafeEqual } from "node:crypto";
import { parseJsonWithSchema, z } from "@hootifactory/core";
import type { SignedOidcState } from "./oidc-types";

function hmacHex(secret: string, body: string): string {
  const h = new Bun.CryptoHasher("sha256", secret);
  h.update(body);
  return h.digest("hex");
}

export function signHmacPayload(payload: object, secret: string): string {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${body}.${hmacHex(secret, body)}`;
}

/**
 * Shared HMAC-signed-payload verifier for base64url(JSON).hexHMAC cookie
 * values: split/guard, timing-safe signature check, strict schema parse, and
 * expiry rejection (`expiresAt < now`). Returns null on any failure.
 */
export function verifyHmacPayload<T extends { expiresAt: number }>(
  value: string | undefined,
  secret: string,
  schema: z.ZodType<T>,
  now = Date.now(),
): T | null {
  const [body, sig, extra] = value?.split(".") ?? [];
  if (!body || !sig || extra !== undefined) return null;
  const expected = hmacHex(secret, body);
  if (sig.length !== expected.length || !timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) {
    return null;
  }
  const payload = parseJsonWithSchema(schema, Buffer.from(body, "base64url").toString("utf8"));
  if (!payload || payload.expiresAt < now) return null;
  return payload;
}

export function safeOidcReturnTo(value: string | null | undefined): string {
  if (!value) return "/";
  if (!value.startsWith("/") || value.startsWith("//")) return "/";
  try {
    const parsed = new URL(value, "http://hootifactory.local");
    if (parsed.origin !== "http://hootifactory.local") return "/";
    return `${parsed.pathname}${parsed.search}${parsed.hash}` || "/";
  } catch {
    return "/";
  }
}

const SignedOidcStateSchema = z.strictObject({
  state: z.string().min(1).max(512),
  nonce: z.string().min(1).max(512),
  codeVerifier: z.string().min(1).max(512),
  returnTo: z
    .string()
    .min(1)
    .max(2048)
    .refine((value) => safeOidcReturnTo(value) === value, "unsafe return path"),
  expiresAt: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER),
});

export function signOidcState(payload: SignedOidcState, secret: string): string {
  return signHmacPayload(payload, secret);
}

export function verifyOidcState(
  value: string | undefined,
  secret: string,
  now = Date.now(),
): SignedOidcState | null {
  return verifyHmacPayload(value, secret, SignedOidcStateSchema, now);
}
