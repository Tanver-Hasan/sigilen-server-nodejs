import { CompactEncrypt, compactDecrypt, base64url } from "jose";

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function randomUrlSafe(bytes = 32): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return base64url.encode(buf);
}

export async function sha256Url(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return base64url.encode(new Uint8Array(digest));
}

/**
 * 32 bytes from WebCrypto HKDF-SHA256 over the UTF-8 secret, with an empty salt
 * (RFC 5869: an absent salt is HashLen zeros — passed explicitly for runtime
 * compatibility).
 */
export async function deriveKey(secret: string, info: string): Promise<Uint8Array> {
  const hkdfKey = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: new TextEncoder().encode(info) },
    hkdfKey,
    256,
  );
  return new Uint8Array(bits);
}

interface Envelope {
  v: number;
  iat: number;
  exp: number;
  d: unknown;
}

/** Compact JWE, alg "dir", enc "A256GCM". `iat`/`exp` (seconds) live inside the encrypted payload. */
export async function seal(data: unknown, key: Uint8Array, lifetimeSeconds: number): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const envelope: Envelope = { v: 1, iat: now, exp: now + lifetimeSeconds, d: data };
  return new CompactEncrypt(new TextEncoder().encode(JSON.stringify(envelope)))
    .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
    .encrypt(key);
}

/** Decrypts with each key in turn. Returns the payload and its embedded iat/exp, or null. */
export async function open<T>(jwe: string, keys: readonly Uint8Array[]): Promise<{ data: T; iat: number; exp: number } | null> {
  for (const key of keys) {
    try {
      const { plaintext } = await compactDecrypt(jwe, key, {
        keyManagementAlgorithms: ["dir"],
        contentEncryptionAlgorithms: ["A256GCM"],
      });
      const parsed: unknown = JSON.parse(new TextDecoder().decode(plaintext));
      if (!isRecord(parsed) || parsed["v"] !== 1) return null;
      const { iat, exp, d } = parsed;
      if (typeof iat !== "number" || typeof exp !== "number") return null;
      return { data: d as T, iat, exp };
    } catch {
      // wrong key or malformed — try the next one
    }
  }
  return null;
}

export function timingSafeEqualString(a: string, b: string): boolean {
  const ea = new TextEncoder().encode(a);
  const eb = new TextEncoder().encode(b);
  if (ea.length !== eb.length) return false;
  let diff = 0;
  for (let i = 0; i < ea.length; i++) diff |= (ea[i] ?? 0) ^ (eb[i] ?? 0);
  return diff === 0;
}
