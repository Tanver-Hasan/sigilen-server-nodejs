import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { MemorySessionStore } from "../src/index.js";
import { BASE_URL, FakeIssuer, SESSION_SECRET, cookieJar, setCookieNames } from "./issuer.js";
import { completeLogin, decryptCookie, makeServer, sealCookie, sessionCookieValue } from "./helpers.js";

describe("session cookie", () => {
  it("SV-07 cookie is a JWE dir/A256GCM with HKDF key; secret rotation decrypts", async () => {
    const issuer = await FakeIssuer.create();
    const oldSecret = "old-secret-0123456789abcdef0123456789ab";
    const s1 = makeServer(issuer, { session: { secret: oldSecret } });
    const { cookies } = await completeLogin(s1, issuer);
    const value = sessionCookieValue(cookies);
    assert.ok(value);
    // Decrypts under the old secret via the new server listing both secrets.
    const s2 = makeServer(issuer, { session: { secret: [SESSION_SECRET, oldSecret] } });
    const auth = await s2.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: cookies } }));
    assert.equal(auth.isAuthenticated, true);
    const parsed = await decryptCookie(value ?? "", oldSecret);
    assert.equal(parsed["v"], 1);
    assert.ok(typeof parsed["iat"] === "number" && typeof parsed["exp"] === "number");
    const header = JSON.parse(Buffer.from((value ?? "").split(".")[0] ?? "", "base64url").toString()) as Record<string, unknown>;
    assert.equal(header["alg"], "dir");
    assert.equal(header["enc"], "A256GCM");
  });

  it("SV-07b tampered or wrong-purpose cookie ⇒ no session and cookie cleared", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    const tampered = `__Host-sigilen_session=${Buffer.from("a".repeat(80)).toString("base64url")}.x.y.z.w`;
    const auth = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: tampered } }));
    assert.equal(auth.isAuthenticated, false);
    assert.ok(auth.setCookieHeaders().some((c) => c.includes("__Host-sigilen_session=;") && c.includes("Max-Age=0")));
    // A transaction cookie is not a session.
    const loginRes = await server.login(new Request(`${BASE_URL}/auth/login`));
    const txn = loginRes.headers.getSetCookie().find((c) => c.startsWith("__Host-sigilen_txn_")) ?? "";
    const txnPair = txn.split(";")[0] ?? "";
    const txnName = txnPair.split("=")[0] ?? "";
    const txnValue = txnPair.slice(txnName.length + 1);
    const auth2 = await server.forRequest(
      new Request(`${BASE_URL}/`, { headers: { cookie: `__Host-sigilen_session=${txnValue}` } }),
    );
    assert.equal(auth2.isAuthenticated, false);
  });

  it("SV-07c http loopback drops the __Host- prefix and Secure", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer, { baseUrl: "http://localhost:3000" });
    const res = await server.login(new Request("http://localhost:3000/auth/login"));
    const txn = res.headers.getSetCookie().find((c) => c.includes("sigilen_txn_")) ?? "";
    assert.ok(txn.startsWith("sigilen_txn_"));
    assert.ok(!txn.includes("Secure"));
  });

  it("SV-07d oversized session splits into ordered chunks and reassembles; stale chunks deleted", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    const bigUser = { big: "x".repeat(9000) };
    const { callback, cookies } = await completeLogin(server, issuer, { claims: { user: bigUser } });
    const names = setCookieNames(callback).filter((n) => n.startsWith("__Host-sigilen_session"));
    assert.ok(names.some((n) => n === "__Host-sigilen_session.0"), `expected chunks, got ${names.join(",")}`);
    // Reassembles and authenticates.
    const auth = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: cookies } }));
    assert.equal(auth.isAuthenticated, true);
    assert.equal((auth.user?.["big"] as string).length, 9000);
  });

  it("SV-07e rolling renewal rewrites the cookie after 60s idle; absolute expiry ends the session", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer, { session: { secret: SESSION_SECRET, rollingSeconds: 300, absoluteSeconds: 1000 } });
    const { cookies } = await completeLogin(server, issuer);
    const value = sessionCookieValue(cookies) ?? "";
    const parsed = (await decryptCookie(value))["d"] as Record<string, unknown>;
    // Craft a session stale past the renew threshold but still valid.
    const stale = { ...parsed, lastActiveAt: Math.floor(Date.now() / 1000) - 120 };
    const staleCookie = `__Host-sigilen_session=${await sealCookie(stale, 200)}`;
    const auth = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: staleCookie } }));
    assert.equal(auth.isAuthenticated, true);
    assert.ok(auth.setCookieHeaders().some((c) => c.startsWith("__Host-sigilen_session=")), "rolling renewal should set a cookie");
    // Expired by rolling window.
    const dead = { ...parsed, lastActiveAt: Math.floor(Date.now() / 1000) - 400 };
    const deadCookie = `__Host-sigilen_session=${await sealCookie(dead, 200)}`;
    const auth2 = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: deadCookie } }));
    assert.equal(auth2.isAuthenticated, false);
    // Expired by absolute lifetime.
    const ancient = { ...parsed, createdAt: Math.floor(Date.now() / 1000) - 2000, lastActiveAt: Math.floor(Date.now() / 1000) };
    const ancientCookie = `__Host-sigilen_session=${await sealCookie(ancient, 200)}`;
    const auth3 = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: ancientCookie } }));
    assert.equal(auth3.isAuthenticated, false);
  });

  it("SV-16 store mode: cookie carries only an encrypted id; sign-out deletes the entry", async () => {
    const issuer = await FakeIssuer.create();
    const store = new MemorySessionStore();
    const server = makeServer(issuer, {
      session: { secret: SESSION_SECRET, store },
      routes: { backchannelLogout: "/auth/backchannel" },
    });
    const { cookies } = await completeLogin(server, issuer);
    const value = sessionCookieValue(cookies) ?? "";
    const parsed = (await decryptCookie(value))["d"] as Record<string, unknown>;
    assert.deepEqual(Object.keys(parsed), ["id"], "store-mode cookie must carry only the id");
    const auth = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: cookies } }));
    assert.equal(auth.isAuthenticated, true);
    // sign-out deletes the stored session
    const logout = await server.logout(new Request(`${BASE_URL}/auth/logout`, { headers: { cookie: cookies } }));
    assert.equal(logout.status, 302);
    const gone = await server.forRequest(
      new Request(`${BASE_URL}/`, { headers: { cookie: `__Host-sigilen_session=${value}` } }),
    );
    assert.equal(gone.isAuthenticated, false);
  });

  it("SV-16c a new sign-in deletes the previous store entry (SV-08)", async () => {
    const issuer = await FakeIssuer.create();
    const store = new MemorySessionStore();
    const server = makeServer(issuer, { session: { secret: SESSION_SECRET, store } });
    const { cookies } = await completeLogin(server, issuer);
    const oldId = ((await decryptCookie(sessionCookieValue(cookies) ?? ""))["d"] as Record<string, unknown>)["id"] as string;
    assert.notEqual(await store.get(oldId), null);
    // Second sign-in while the old session cookie is still presented.
    const loginRes = await server.login(new Request(`${BASE_URL}/auth/login`));
    const txnCookies = cookieJar(loginRes);
    const callbackUrl = await issuer.completeSignIn(loginRes.headers.get("location") ?? "");
    const cb = await server.callback(new Request(callbackUrl, { headers: { cookie: `${txnCookies}; ${cookies}` } }));
    assert.equal(cb.status, 302);
    assert.equal(await store.get(oldId), null, "old store entry deleted on new sign-in");
    const newCookies = cookieJar(cb, cookies);
    const auth = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: newCookies } }));
    assert.equal(auth.isAuthenticated, true);
  });

  it("SV-16b backchannelLogout requires a store with deleteBy", async () => {
    const issuer = await FakeIssuer.create();
    assert.throws(
      () => makeServer(issuer, { routes: { backchannelLogout: "/auth/bcl" } }),
      TypeError,
    );
  });

  it("SV-09/C-60 no token, secret, key or cookie value leaks into user, session, errors or responses", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    const { callback, cookies } = await completeLogin(server, issuer);
    const cookieValue = sessionCookieValue(cookies) ?? "";
    const sessionData = (await decryptCookie(cookieValue))["d"] as Record<string, unknown>;
    const idToken = sessionData["idToken"] as string;
    const refreshToken = sessionData["refreshToken"] as string;
    const auth = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: cookies } }));
    const exposed = JSON.stringify({ user: auth.user, session: auth.session });
    for (const secret of [idToken, refreshToken, cookieValue, SESSION_SECRET]) {
      assert.ok(!exposed.includes(secret), `exposed payload leaked a secret`);
    }
    // callback response body and headers must not contain tokens
    const cbText = (await callback.text()) + JSON.stringify([...callback.headers]);
    assert.ok(!cbText.includes(idToken));
    // callback error page leaks nothing
    const bad = await server.callback(new Request(`${BASE_URL}/auth/callback?error=access_denied&iss=${issuer.issuer}&state=x`));
    assert.ok(!(await bad.text()).includes(refreshToken));
  });
});
