import { base64url, decodeProtectedHeader, jwtVerify, errors as joseErrors, type JWTPayload, type JWTVerifyGetKey } from "jose";
import { SigilenServerError } from "./errors.js";
import { isRecord } from "./crypto.js";

export const SUPPORTED_ID_TOKEN_ALGS = ["ES256", "RS256", "PS256", "ML-DSA-65"] as const;

/** discovery `id_token_signing_alg_values_supported` ∩ supported. Empty advertised ⇒ all supported. */
export function algorithmsFor(advertised: readonly string[]): readonly string[] {
  const allowed = advertised.length === 0 ? SUPPORTED_ID_TOKEN_ALGS : SUPPORTED_ID_TOKEN_ALGS.filter((a) => advertised.includes(a));
  if (allowed.length === 0) {
    throw new SigilenServerError("unsupported_alg", 500, "This client cannot verify the issuer's signing algorithms.");
  }
  return allowed;
}

export interface VerifiedIdToken {
  readonly payload: JWTPayload;
  readonly subject: string;
  readonly algorithm: string;
  readonly authTime: number | null;
  readonly sid: string | null;
}

export interface IdTokenExpectation {
  readonly issuer: string;
  readonly clientId: string;
  /** Exact nonce from the transaction; undefined skips the check (refresh). */
  readonly nonce?: string;
  /** `max_age` from the transaction (seconds). Requires a recent `auth_time`. */
  readonly maxAgeSeconds?: number;
  readonly now: Date;
  readonly clockToleranceSeconds: number;
  readonly algorithms: readonly string[];
  /** When set and the token carries `at_hash`, it is checked. */
  readonly accessToken?: string;
  /** Refresh check: `sub` and `auth_time` must match the session. */
  readonly expectedSub?: string;
  readonly expectedAuthTime?: number | null;
}

function invalid(description: string, options?: { cause?: unknown }): SigilenServerError {
  return new SigilenServerError("invalid_token", 400, description, options);
}

async function mlDsaSupported(): Promise<boolean> {
  try {
    await crypto.subtle.generateKey({ name: "ML-DSA-65" } as AlgorithmIdentifier, false, ["sign", "verify"]);
    return true;
  } catch {
    return false;
  }
}

function hashAlgorithm(alg: string): "SHA-256" | "SHA-384" | "SHA-512" {
  if (alg.endsWith("256")) return "SHA-256";
  if (alg.endsWith("384")) return "SHA-384";
  if (alg.endsWith("512")) return "SHA-512";
  throw new SigilenServerError("unsupported_alg", 500, "The ID token algorithm is not supported.");
}

export async function accessTokenHash(accessToken: string, alg: string): Promise<string> {
  const digest = await crypto.subtle.digest(hashAlgorithm(alg), new TextEncoder().encode(accessToken));
  const bytes = new Uint8Array(digest);
  return base64url.encode(bytes.slice(0, bytes.byteLength / 2));
}

function assertAzp(payload: JWTPayload, clientId: string): void {
  const aud = payload.aud;
  const azp = payload["azp"];
  if (azp !== undefined && azp !== clientId) {
    throw invalid("The ID token authorized party did not match this client.");
  }
  if (Array.isArray(aud) && aud.length > 1 && azp !== clientId) {
    throw invalid("The ID token authorized party did not match this client.");
  }
}

/** Verifies an ID token per CONTRACT §3. Throws SigilenServerError. */
export async function verifyIdToken(
  token: string,
  keys: JWTVerifyGetKey,
  expected: IdTokenExpectation,
): Promise<VerifiedIdToken> {
  let header: { alg?: string };
  try {
    header = decodeProtectedHeader(token);
  } catch (e) {
    throw invalid("The ID token could not be verified.", { cause: e });
  }
  if (header.alg === "ML-DSA-65" && !(await mlDsaSupported())) {
    throw new SigilenServerError("unsupported_alg", 500, "This runtime cannot verify ML-DSA-65 ID tokens.");
  }
  let payload: JWTPayload;
  let alg: string;
  try {
    const { payload: p, protectedHeader: h } = await jwtVerify(token, keys, {
      issuer: expected.issuer,
      audience: expected.clientId,
      clockTolerance: expected.clockToleranceSeconds,
      currentDate: expected.now,
      algorithms: [...expected.algorithms],
    });
    payload = p;
    if (typeof h.alg !== "string") throw invalid("The ID token did not name a signing algorithm.");
    alg = h.alg;
  } catch (e) {
    if (e instanceof SigilenServerError) throw e;
    if (e instanceof joseErrors.JWKSNoMatchingKey) throw e;
    throw invalid("The ID token could not be verified.", { cause: e });
  }

  assertAzp(payload, expected.clientId);

  if (expected.nonce !== undefined && payload["nonce"] !== expected.nonce) {
    throw invalid("The ID token nonce did not match this sign-in.");
  }

  const sub = payload.sub;
  if (typeof sub !== "string" || sub === "") throw invalid("The ID token was missing a subject.");

  const authTimeRaw = payload["auth_time"];
  if (authTimeRaw !== undefined && (typeof authTimeRaw !== "number" || !Number.isInteger(authTimeRaw))) {
    throw invalid("The ID token auth_time was not an integer.");
  }
  const authTime = typeof authTimeRaw === "number" ? authTimeRaw : null;

  if (expected.maxAgeSeconds !== undefined) {
    const nowSec = Math.floor(expected.now.getTime() / 1000);
    if (authTime === null || nowSec - authTime > expected.maxAgeSeconds + expected.clockToleranceSeconds) {
      throw invalid("The ID token authentication is too old for the requested max_age.");
    }
  }

  const atHash = payload["at_hash"];
  if (atHash !== undefined) {
    if (typeof atHash !== "string") throw invalid("The ID token at_hash was not a string.");
    if (alg !== "ML-DSA-65" && expected.accessToken !== undefined) {
      const expectedHash = await accessTokenHash(expected.accessToken, alg);
      if (atHash !== expectedHash) throw invalid("The ID token at_hash did not match the access token.");
    }
  }

  if (expected.expectedSub !== undefined && sub !== expected.expectedSub) {
    throw invalid("The refreshed ID token named a different subject.");
  }
  if (expected.expectedSub !== undefined && expected.expectedAuthTime !== undefined && authTime !== expected.expectedAuthTime) {
    throw invalid("The refreshed ID token carried a different auth_time.");
  }

  const sid = payload["sid"];
  return {
    payload,
    subject: sub,
    algorithm: alg,
    authTime,
    sid: typeof sid === "string" && sid !== "" ? sid : null,
  };
}

/** ID token claims safe to expose as the user: protocol/token claims removed. */
export function userClaimsFromIdToken(payload: JWTPayload): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(payload)) {
    if (["nonce", "at_hash", "c_hash", "aud", "azp", "iat", "exp"].includes(key)) continue;
    if (jsonClaim(value)) out[key] = value;
  }
  return out;
}

export function organizationFromClaims(claims: Readonly<Record<string, unknown>>): { id: string; name: string | null; roles: readonly string[] } | null {
  const id = claims["org_id"];
  const name = claims["org_name"];
  const roles = claims["org_roles"];
  if (typeof id !== "string" || id.length === 0) return null;
  const roleList = Array.isArray(roles) ? roles.filter((r): r is string => typeof r === "string") : [];
  return { id, name: typeof name === "string" ? name : null, roles: roleList };
}

export { isRecord };

function jsonClaim(value: unknown): boolean {
  if (value === null || typeof value === "string" || typeof value === "number" || typeof value === "boolean") return true;
  if (Array.isArray(value)) return value.every(jsonClaim);
  if (typeof value === "object") return Object.values(value).every(jsonClaim);
  return false;
}
