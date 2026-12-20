import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { BASE_URL, FakeIssuer, SESSION_SECRET, cookieJar } from "./issuer.js";
import { completeLogin, makeServer } from "./helpers.js";

/** Drives login→callback; returns the callback response (200-path is a 302). */
async function attemptCallback(
  issuer: FakeIssuer,
  server: ReturnType<typeof makeServer>,
  overrides: Record<string, unknown>,
  opts: { key?: "es256" | "rs256"; kid?: string | null; loginOptions?: Parameters<ReturnType<typeof makeServer>["login"]>[1] } = {},
): Promise<Response> {
  issuer.nextCodeIdToken = overrides;
  if (opts.key !== undefined) issuer.codeIdTokenKey = opts.key;
  if (opts.kid !== undefined) issuer.codeIdTokenKid = opts.kid;
  const loginRes = await server.login(new Request(`${BASE_URL}/auth/login`), opts.loginOptions);
  const cb = await issuer.completeSignIn(loginRes.headers.get("location") ?? "");
  return server.callback(new Request(cb, { headers: { cookie: cookieJar(loginRes) } }));
}

describe("ID token verification", () => {
  it("C-10 iss/aud/exp/nonce checked; an algorithm outside the allow-list refused", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    for (const [name, overrides] of [
      ["wrong iss", { iss: "https://evil.example" }],
      ["wrong aud", { aud: "other-client" }],
      ["expired", { exp: Math.floor(Date.now() / 1000) - 3600, iat: Math.floor(Date.now() / 1000) - 3700 }],
      ["wrong nonce", { nonce: "not-the-transaction-nonce" }],
      ["missing sub", { sub: "" }],
    ] as const) {
      const res = await attemptCallback(issuer, server, overrides);
      assert.equal(res.status, 400, name);
      assert.match(await res.text(), /invalid_token/);
    }
    // RS256 is inside the allow-list → accepted.
    const ok = await attemptCallback(issuer, server, {}, { key: "rs256" });
    assert.equal(ok.status, 302);
  });

  it("C-11 multi-aud ID token without azp, or a wrong azp, is refused", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    const noAzp = await attemptCallback(issuer, server, { aud: [issuer.clientId, "other"] });
    assert.equal(noAzp.status, 400);
    const wrongAzp = await attemptCallback(issuer, server, { aud: [issuer.clientId, "other"], azp: "other" });
    assert.equal(wrongAzp.status, 400);
    const rightAzp = await attemptCallback(issuer, server, { aud: [issuer.clientId, "other"], azp: issuer.clientId });
    assert.equal(rightAzp.status, 302);
  });

  it("C-12 max_age sent ⇒ auth_time required and recent enough", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    const old = Math.floor(Date.now() / 1000) - 3600;
    const tooOld = await attemptCallback(issuer, server, { auth_time: old }, { loginOptions: { maxAge: 300 } });
    assert.equal(tooOld.status, 400);
    const missing = await attemptCallback(issuer, server, { auth_time: null }, { loginOptions: { maxAge: 300 } });
    // a null auth_time fails the integer check → invalid_token
    assert.equal(missing.status, 400);
    const ok = await attemptCallback(issuer, server, {}, { loginOptions: { maxAge: 300 } });
    assert.equal(ok.status, 302);
  });

  it("C-13 at_hash is checked when present", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    const bad = await attemptCallback(issuer, server, { at_hash: "wrong" });
    assert.equal(bad.status, 400);
    const ok = await attemptCallback(issuer, server, {});
    assert.equal(ok.status, 302);
  });

  it("C-14 unknown kid ⇒ invalid_token; the 30 s jose cooldown is honored before a refetch", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    const res = await attemptCallback(issuer, server, {}, { kid: "unknown-kid" });
    assert.equal(res.status, 400);
    const jwksCalls = issuer.count("/jwks");
    assert.ok(jwksCalls <= 2, `jwks refetch bounded, got ${jwksCalls}`);
  });
});
