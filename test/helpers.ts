import { compactDecrypt } from "jose";
import { createSigilenServer, SigilenServer, type SigilenServerOptions } from "../src/index.js";
import { deriveKey } from "../src/crypto.js";
import { BASE_URL, CLIENT_ID, CLIENT_SECRET, SESSION_SECRET, cookieJar, type FakeIssuer } from "./issuer.js";

export function makeOptions(issuer: FakeIssuer, overrides: Partial<SigilenServerOptions> = {}): SigilenServerOptions {
  return {
    issuer: issuer.issuer,
    clientId: CLIENT_ID,
    clientAuth: { method: "client_secret_basic", clientSecret: CLIENT_SECRET },
    baseUrl: BASE_URL,
    session: { secret: SESSION_SECRET },
    fetch: issuer.fetch as typeof fetch,
    ...overrides,
  };
}

export function makeServer(issuer: FakeIssuer, overrides: Partial<SigilenServerOptions> = {}): SigilenServer {
  return createSigilenServer(makeOptions(issuer, overrides));
}

/** Runs login → fake authorize → callback. Returns the callback response and a cookie jar. */
export async function completeLogin(
  server: SigilenServer,
  issuer: FakeIssuer,
  opts: { loginOptions?: Parameters<SigilenServer["login"]>[1]; claims?: Parameters<FakeIssuer["completeSignIn"]>[1]; path?: string } = {},
): Promise<{ login: Response; callback: Response; cookies: string }> {
  const loginRes = await server.login(new Request(`${BASE_URL}${opts.path ?? "/auth/login"}`), opts.loginOptions);
  const location = loginRes.headers.get("location");
  if (location === null) throw new Error("login did not redirect");
  const txnCookies = cookieJar(loginRes);
  const callbackUrl = await issuer.completeSignIn(location, opts.claims);
  const callbackRes = await server.callback(new Request(callbackUrl, { headers: { cookie: txnCookies } }));
  return { login: loginRes, callback: callbackRes, cookies: cookieJar(callbackRes) };
}

/** Decrypts a session cookie value with the test secret (session purpose). */
export async function decryptCookie(jwe: string, secret = SESSION_SECRET, info = "sigilen-server session v1"): Promise<Record<string, unknown>> {
  const key = await deriveKey(secret, info);
  const { plaintext } = await compactDecrypt(jwe, key, {
    keyManagementAlgorithms: ["dir"],
    contentEncryptionAlgorithms: ["A256GCM"],
  });
  const parsed = JSON.parse(new TextDecoder().decode(plaintext)) as Record<string, unknown>;
  return parsed;
}

/** Seals a session payload exactly like the SDK (for crafting stale/expired cookies). */
export async function sealCookie(payload: unknown, lifetimeSeconds: number, secret = SESSION_SECRET, info = "sigilen-server session v1"): Promise<string> {
  const { seal } = await import("../src/crypto.js");
  return seal(payload, await deriveKey(secret, info), lifetimeSeconds);
}

export function sessionCookieValue(cookies: string, name = "__Host-sigilen_session"): string | null {
  for (const part of cookies.split("; ")) {
    const eq = part.indexOf("=");
    if (part.slice(0, eq) === name) return part.slice(eq + 1);
  }
  return null;
}

import { SigilenServerError } from "../src/index.js";

/** assert.rejects predicate matching on SigilenServerError.code (messages never carry codes). */
export function rejectsCode(code: string): (e: unknown) => boolean {
  return (e: unknown) => e instanceof SigilenServerError && e.code === code;
}
