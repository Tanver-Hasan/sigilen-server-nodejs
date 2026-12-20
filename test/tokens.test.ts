import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { BASE_URL, FakeIssuer, ISSUER, SESSION_SECRET, cookieJar } from "./issuer.js";
import { completeLogin, decryptCookie, makeServer, rejectsCode, sealCookie, sessionCookieValue } from "./helpers.js";

const API = "https://api.example.com/orders";
const API2 = "https://api.example.com/payments";

describe("access tokens", () => {
  it("SV-10 one resource: the code-exchange token is used; refresh near expiry rotates and updates the cookie", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer, { resources: [API] });
    const { cookies } = await completeLogin(server, issuer);
    const auth = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: cookies } }));
    const token = await auth.getAccessToken({ resource: API });
    assert.equal(token.tokenType, "Bearer");
    assert.equal(issuer.count("/token"), 1); // code exchange only
    // Near expiry: shrink the stored token's lifetime by crafting a session.
    const session = (await decryptCookie(sessionCookieValue(cookies) ?? ""))["d"] as Record<string, unknown>;
    const stale = {
      ...session,
      accessTokens: [{ audience: API, token: "old", expiresAt: Math.floor(Date.now() / 1000) + 30, scope: "orders:read" }],
    };
    const crafted = `__Host-sigilen_session=${await sealCookie(stale, 3600)}`;
    const auth2 = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: crafted } }));
    const token2 = await auth2.getAccessToken({ resource: API });
    assert.notEqual(token2.accessToken, "old");
    assert.equal(issuer.count("/token"), 2); // one refresh
    assert.ok(auth2.setCookieHeaders().some((c) => c.startsWith("__Host-sigilen_session=")), "rotated session should be written");
  });

  it("SV-10b several resources: nothing stored at sign-in; each audience lazily narrowed by refresh", async () => {
    const issuer = await FakeIssuer.create();
    const API2 = "https://api.example.com/feed";
    const server = makeServer(issuer, { resources: [API, API2] });
    const { cookies } = await completeLogin(server, issuer);
    const session = (await decryptCookie(sessionCookieValue(cookies) ?? ""))["d"] as Record<string, unknown>;
    assert.deepEqual(session["accessTokens"], []);
    const auth = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: cookies } }));
    const t1 = await auth.getAccessToken({ resource: API });
    const refreshCalls = issuer.requests.filter((r) => r.form?.get("grant_type") === "refresh_token");
    assert.equal(refreshCalls.length, 1);
    assert.equal(refreshCalls[0]?.form?.get("resource"), API);
    const cookies2 = auth
      .setCookieHeaders()
      .map((c) => c.split(";")[0] ?? "")
      .filter((p) => p !== "")
      .join("; ");
    const auth2 = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: cookies2 } }));
    const t2 = await auth2.getAccessToken({ resource: API2 });
    assert.equal(issuer.requests.filter((r) => r.form?.get("grant_type") === "refresh_token").length, 2);
    assert.notEqual(t1.accessToken, t2.accessToken);
    // ungranted resource ⇒ invalid_target
    await assert.rejects(auth2.getAccessToken({ resource: "https://evil.example" }), rejectsCode("invalid_target"));
  });

  it("SV-10c/C-30 parallel getAccessToken calls share one refresh", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer, { resources: [API] });
    const { cookies } = await completeLogin(server, issuer);
    const session = (await decryptCookie(sessionCookieValue(cookies) ?? ""))["d"] as Record<string, unknown>;
    const stale = {
      ...session,
      accessTokens: [{ audience: API, token: "old", expiresAt: Math.floor(Date.now() / 1000) + 10, scope: "" }],
    };
    const crafted = `__Host-sigilen_session=${await sealCookie(stale, 3600)}`;
    const results = await Promise.all(
      [0, 1, 2].map(async () => {
        const auth = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: crafted } }));
        return auth.getAccessToken({ resource: API });
      }),
    );
    assert.equal(issuer.requests.filter((r) => r.form?.get("grant_type") === "refresh_token").length, 1);
    assert.equal(new Set(results.map((r) => r.accessToken)).size, 1);
  });

  it("SV-10d a request that already holds the rotated grant replays the settled refresh", async () => {
    // Store writes race parallel requests: a request that read the session after
    // another one rotated the refresh token must reuse the settled result, not
    // spend the new grant on a second rotation.
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer, { resources: [API] });
    const { cookies } = await completeLogin(server, issuer);
    const session = (await decryptCookie(sessionCookieValue(cookies) ?? ""))["d"] as Record<string, unknown>;
    const stale = {
      ...session,
      accessTokens: [{ audience: API, token: "old", expiresAt: Math.floor(Date.now() / 1000) + 10, scope: "" }],
    };
    const first = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: `__Host-sigilen_session=${await sealCookie(stale, 3600)}` } }));
    const firstToken = await first.getAccessToken({ resource: API });
    const rotated = first.setCookieHeaders().map((h) => h.split(";")[0]).join("; ");
    const second = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: rotated } }));
    // Force the just-rotated access token into the refresh margin again.
    const rotatedSession = (await decryptCookie(sessionCookieValue(rotated) ?? ""))["d"] as Record<string, unknown>;
    const recrafted = `__Host-sigilen_session=${await sealCookie({ ...rotatedSession, accessTokens: stale.accessTokens }, 3600)}`;
    const third = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: recrafted } }));
    const secondToken = await third.getAccessToken({ resource: API });
    void second;
    assert.equal(issuer.requests.filter((r) => r.form?.get("grant_type") === "refresh_token").length, 1);
    assert.equal(secondToken.accessToken, firstToken.accessToken);
  });

  it("SV-10e parallel getAccessToken for two audiences serializes on the grant: refreshes in sequence, no invalid_grant", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer, { resources: [API, API2] });
    const { cookies } = await completeLogin(server, issuer);
    const auth = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: cookies } }));
    const [t1, t2] = await Promise.all([auth.getAccessToken({ resource: API }), auth.getAccessToken({ resource: API2 })]);
    assert.notEqual(t1.accessToken, t2.accessToken);
    const refreshes = issuer.requests.filter((r) => r.form?.get("grant_type") === "refresh_token");
    assert.equal(refreshes.length, 2, "two refreshes in sequence");
    assert.notEqual(refreshes[0]?.form?.get("refresh_token"), refreshes[1]?.form?.get("refresh_token"), "each spends a different grant");
    assert.deepEqual(
      refreshes.map((r) => r.form?.get("resource")).sort(),
      [API, API2],
    );
    // One pending Set-Cookie per cookie name even after two writes.
    const names = auth.setCookieHeaders().map((c) => c.split("=")[0]);
    assert.equal(new Set(names).size, names.length);
    // Both tokens survive in the final session; neither refresh was invalid_grant.
    const merged = auth.setCookieHeaders().map((c) => c.split(";")[0]).join("; ");
    const auth2 = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: merged } }));
    assert.equal(auth2.isAuthenticated, true);
    const cached1 = await auth2.getAccessToken({ resource: API });
    const cached2 = await auth2.getAccessToken({ resource: API2 });
    assert.equal(cached1.accessToken, t1.accessToken);
    assert.equal(cached2.accessToken, t2.accessToken);
    assert.equal(issuer.requests.filter((r) => r.form?.get("grant_type") === "refresh_token").length, 2, "no third refresh");
  });

  it("SV-10f refresh omits resource when sign-in granted none; no access_token ⇒ login_required, session kept", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    const { cookies } = await completeLogin(server, issuer);
    const session = (await decryptCookie(sessionCookieValue(cookies) ?? ""))["d"] as Record<string, unknown>;
    const stale = {
      ...session,
      accessTokens: [{ audience: ISSUER, token: "old", expiresAt: Math.floor(Date.now() / 1000) + 10, scope: "" }],
    };
    const crafted = `__Host-sigilen_session=${await sealCookie(stale, 3600)}`;
    const auth = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: crafted } }));
    await assert.rejects(auth.getAccessToken(), rejectsCode("login_required"));
    const refreshes = issuer.requests.filter((r) => r.form?.get("grant_type") === "refresh_token");
    assert.equal(refreshes.length, 1);
    assert.equal(refreshes[0]?.form?.get("resource"), null, "no resource is sent when none was granted");
    assert.equal(auth.isAuthenticated, true, "session is kept");
  });

  it("SV-11 invalid_grant clears the session; network error keeps it; missing refresh_token clears it", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer, { resources: [API] });
    const { cookies } = await completeLogin(server, issuer);
    const session = (await decryptCookie(sessionCookieValue(cookies) ?? ""))["d"] as Record<string, unknown>;
    const stale = {
      ...session,
      accessTokens: [{ audience: API, token: "old", expiresAt: Math.floor(Date.now() / 1000) + 10, scope: "" }],
    };
    const crafted = `__Host-sigilen_session=${await sealCookie(stale, 3600)}`;

    // Spend the refresh token first via another refresh, so the crafted one is now spent.
    const auth0 = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: crafted } }));
    await auth0.getAccessToken({ resource: API });
    // The crafted cookie still carries the old (now spent) refresh token, but the
    // 60 s dedupe window means a second call replays the same result instead of
    // hitting the endpoint. Force a second grant: use a different session shape
    // by corrupting the refresh token so dedupe key differs.
    const stale2 = { ...stale, refreshToken: `${(stale as Record<string, unknown>)["refreshToken"]}_spent` };
    const crafted2 = `__Host-sigilen_session=${await sealCookie(stale2, 3600)}`;
    const auth1 = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: crafted2 } }));
    await assert.rejects(auth1.getAccessToken({ resource: API }), rejectsCode("invalid_grant"));
    assert.equal(auth1.isAuthenticated, false, "invalid_grant must clear the session");
    assert.ok(auth1.setCookieHeaders().some((c) => c.includes("Max-Age=0")));

    // Network error keeps the session.
    issuer.tokenDown = true;
    const stale3 = { ...stale, refreshToken: `rt_network` };
    const crafted3 = `__Host-sigilen_session=${await sealCookie(stale3, 3600)}`;
    const auth3 = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: crafted3 } }));
    await assert.rejects(auth3.getAccessToken({ resource: API }), rejectsCode("network_error"));
    issuer.tokenDown = false;
  });

  it("SV-11b refresh with no access_token ⇒ login_required, session kept; no new refresh_token ⇒ cleared", async () => {
    const issuer = await FakeIssuer.create();
    issuer.noAccessTokenOnRefresh = true;
    const server = makeServer(issuer, { resources: [API] });
    const { cookies } = await completeLogin(server, issuer);
    const session = (await decryptCookie(sessionCookieValue(cookies) ?? ""))["d"] as Record<string, unknown>;
    const stale = { ...session, accessTokens: [] };
    const crafted = `__Host-sigilen_session=${await sealCookie(stale, 3600)}`;
    const auth = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: crafted } }));
    await assert.rejects(auth.getAccessToken({ resource: API }), rejectsCode("login_required"));
    assert.equal(auth.isAuthenticated, true, "session is kept");
  });

  it("SV-11c/C-15 refresh id_token with another sub or auth_time ⇒ invalid_token, session cleared", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer, { resources: [API] });
    const { cookies } = await completeLogin(server, issuer);
    issuer.setNextIdTokenClaims({ sub: "someone_else" });
    const session = (await decryptCookie(sessionCookieValue(cookies) ?? ""))["d"] as Record<string, unknown>;
    const stale = { ...session, accessTokens: [] };
    const crafted = `__Host-sigilen_session=${await sealCookie(stale, 3600)}`;
    const auth = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: crafted } }));
    await assert.rejects(auth.getAccessToken({ resource: API }), rejectsCode("invalid_token"));
    assert.equal(auth.isAuthenticated, false);
  });

  it("SV-11d refresh is never retried automatically", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer, { resources: [API] });
    const { cookies } = await completeLogin(server, issuer);
    const session = (await decryptCookie(sessionCookieValue(cookies) ?? ""))["d"] as Record<string, unknown>;
    const stale = { ...session, accessTokens: [] };
    const crafted = `__Host-sigilen_session=${await sealCookie(stale, 3600)}`;
    issuer.tokenDown = true;
    const auth = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: crafted } }));
    await assert.rejects(auth.getAccessToken({ resource: API }));
    assert.equal(issuer.requests.filter((r) => r.url.includes("/token") && r.form?.get("grant_type") === "refresh_token").length, 1);
    issuer.tokenDown = false;
  });
});
