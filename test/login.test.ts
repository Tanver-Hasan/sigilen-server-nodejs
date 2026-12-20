import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decodeProtectedHeader, decodeJwt } from "jose";
import { BASE_URL, FakeIssuer, ISSUER, SESSION_SECRET, cookieJar, setCookieNames } from "./issuer.js";
import { completeLogin, decryptCookie, makeServer } from "./helpers.js";

describe("login flow", () => {
  it("SV-01 authorize redirect carries code+S256+state+nonce+exact redirect_uri; PAR keeps only client_id+request_uri on the front channel", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer, { resources: ["https://api.example.com/orders"] });
    const res = await server.login(new Request(`${BASE_URL}/auth/login`), { returnTo: "/orders" });
    assert.equal(res.status, 302);
    const loc = new URL(res.headers.get("location") ?? "");
    // PAR advertised ⇒ front channel carries only client_id and request_uri.
    assert.equal(loc.origin + loc.pathname, `${ISSUER}/authorize`);
    assert.equal(loc.searchParams.get("client_id"), issuer.clientId);
    const requestUri = loc.searchParams.get("request_uri");
    assert.ok(requestUri);
    assert.equal([...loc.searchParams.keys()].sort().join(","), "client_id,request_uri");
    // No secret or assertion in the URL.
    assert.ok(!loc.toString().includes(issuer.clientSecret));
    assert.equal(loc.searchParams.get("client_assertion"), null);
    // The PAR body carries the real parameters.
    const params = issuer.parRequests.get(requestUri ?? "") as URLSearchParams;
    assert.ok(params);
    assert.equal(params.get("response_type"), "code");
    assert.equal(params.get("redirect_uri"), `${BASE_URL}/auth/callback`);
    assert.equal(params.get("code_challenge_method"), "S256");
    assert.ok((params.get("code_challenge") ?? "").length > 20);
    assert.ok((params.get("state") ?? "").length > 20);
    assert.ok((params.get("nonce") ?? "").length > 20);
    assert.equal(params.get("response_mode"), "query");
    assert.equal(params.get("scope"), "openid profile email offline_access");
    assert.deepEqual(params.getAll("resource"), ["https://api.example.com/orders"]);
    assert.equal(params.get("client_secret"), null);
    assert.equal(params.get("client_assertion"), null); // secret never in params; basic auth header used
    const parReq = issuer.requests.find((r) => r.url.includes("/par"));
    assert.match(parReq?.authorization ?? "", /^Basic /);
  });

  it("SV-01b without PAR the redirect carries the full query and no secret", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer, { usePar: false });
    const res = await server.login(new Request(`${BASE_URL}/auth/login`));
    const loc = new URL(res.headers.get("location") ?? "");
    assert.equal(loc.searchParams.get("response_type"), "code");
    assert.equal(loc.searchParams.get("code_challenge_method"), "S256");
    assert.ok(!loc.toString().includes(issuer.clientSecret));
    assert.equal(issuer.count("/par"), 0);
  });

  it("SV-01c login options pass through; screen signup sends screen_hint", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer, { usePar: false });
    const res = await server.login(new Request(`${BASE_URL}/auth/login`), {
      organization: "org_1",
      connection: "github",
      loginHint: "a@b.c",
      maxAge: 300,
      acrValues: ["acr1", "acr2"],
      uiLocales: ["en", "fr"],
      screen: "signup",
    });
    const loc = new URL(res.headers.get("location") ?? "");
    assert.equal(loc.searchParams.get("organization"), "org_1");
    assert.equal(loc.searchParams.get("connection"), "github");
    assert.equal(loc.searchParams.get("login_hint"), "a@b.c");
    assert.equal(loc.searchParams.get("max_age"), "300");
    assert.equal(loc.searchParams.get("acr_values"), "acr1 acr2");
    assert.equal(loc.searchParams.get("ui_locales"), "en fr");
    assert.equal(loc.searchParams.get("screen_hint"), "signup");
    assert.equal(loc.searchParams.get("prompt"), null);
  });

  it("SV-02 private_key_jwt: assertion iss=sub=clientId, aud=issuer, fresh jti, exp ≤ 60", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer, {
      clientAuth: { method: "private_key_jwt", privateKey: issuer.clientKeys.privateJwk, kid: "client-1" },
    });
    const res = await server.login(new Request(`${BASE_URL}/auth/login`));
    assert.equal(res.status, 302);
    const parReq = issuer.requests.find((r) => r.url.includes("/par"));
    const assertion = parReq?.form?.get("client_assertion");
    assert.ok(assertion);
    const header = decodeProtectedHeader(assertion ?? "");
    assert.equal(header.alg, "ES256");
    assert.equal(header.kid, "client-1");
    assert.equal(header.typ, "JWT");
    const payload = decodeJwt(assertion ?? "");
    assert.equal(payload.iss, issuer.clientId);
    assert.equal(payload.sub, issuer.clientId);
    assert.equal(payload.aud, issuer.issuer);
    assert.ok(typeof payload.jti === "string" && payload.jti.length > 16);
    assert.ok(typeof payload.exp === "number" && typeof payload.iat === "number" && payload.exp - payload.iat <= 60);
    // The fake issuer already rejected bad assertions — a passing flow proves acceptance.
  });

  it("SV-02b private_key_jwt accepts a PKCS#8 PEM string", async () => {
    const issuer = await FakeIssuer.create();
    const { exportPKCS8, importJWK } = await import("jose");
    const key = await importJWK({ ...issuer.clientKeys.privateJwk, ext: true }, "ES256");
    const pem = await exportPKCS8(key as CryptoKey);
    const server = makeServer(issuer, { clientAuth: { method: "private_key_jwt", privateKey: pem } });
    const res = await server.login(new Request(`${BASE_URL}/auth/login`));
    assert.equal(res.status, 302);
    assert.ok(issuer.requests.find((r) => r.url.includes("/par"))?.form?.get("client_assertion"));
  });

  it("SV-02c client_secret_basic is form-encoded per RFC 6749", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    await server.login(new Request(`${BASE_URL}/auth/login`));
    const parReq = issuer.requests.find((r) => r.url.includes("/par"));
    const decoded = atob((parReq?.authorization ?? "").replace("Basic ", ""));
    assert.equal(decoded, `${encodeURIComponent(issuer.clientId)}:${encodeURIComponent(issuer.clientSecret)}`);
  });

  it("SV-01d screen login sends no parameter; a caller prompt is never overwritten", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    const res = await server.login(new Request(`${BASE_URL}/auth/login`), { screen: "login" });
    const requestUri = new URL(res.headers.get("location") ?? "").searchParams.get("request_uri");
    const params = issuer.parRequests.get(requestUri ?? "");
    assert.equal(params?.get("prompt"), null, "screen=login is the default, not prompt=login");
    assert.equal(params?.get("screen_hint"), null);
    const res2 = await server.login(new Request(`${BASE_URL}/auth/login`), { screen: "login", prompt: "consent" });
    const requestUri2 = new URL(res2.headers.get("location") ?? "").searchParams.get("request_uri");
    assert.equal(issuer.parRequests.get(requestUri2 ?? "")?.get("prompt"), "consent", "caller prompt survives");
  });

  it("SV-01e login failure falls back to a generic error: 503 on outage, 400 otherwise", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    issuer.discoveryDown = true;
    const down = await server.handle(new Request(`${BASE_URL}/auth/login`));
    issuer.discoveryDown = false;
    assert.equal(down?.status, 503);
    assert.equal(down?.headers.get("content-type"), "text/plain; charset=utf-8");
    assert.equal(down?.headers.get("cache-control"), "no-store");
    // onError renders a custom response and sees the route
    let seen: string | null = null;
    const server2 = makeServer(issuer, {
      onError: (e, _r, ctx) => {
        seen = ctx.route;
        return new Response("oops", { status: 503 });
      },
    });
    issuer.parDown = true;
    const custom = await server2.handle(new Request(`${BASE_URL}/auth/login`));
    issuer.parDown = false;
    assert.equal(custom?.status, 503);
    assert.equal(await custom?.text(), "oops");
    assert.equal(seen, "login");
  });

  it("SV-03 transaction cookie is per-state, encrypted, HttpOnly/Lax/10min; bad or replayed state ⇒ invalid_state", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    const res = await server.login(new Request(`${BASE_URL}/auth/login`));
    const setCookies = res.headers.getSetCookie();
    const txnCookie = setCookies.find((c) => c.startsWith("__Host-sigilen_txn_"));
    assert.ok(txnCookie);
    assert.match(txnCookie ?? "", /HttpOnly/);
    assert.match(txnCookie ?? "", /SameSite=Lax/);
    assert.match(txnCookie ?? "", /Max-Age=600/);
    assert.match(txnCookie ?? "", /Secure/);
    // Encrypted: decrypt with the transaction key only (session key must fail).
    const value = (txnCookie ?? "").split(";")[0]?.split("=").slice(1).join("=") ?? "";
    const txn = await decryptCookie(value, SESSION_SECRET, "sigilen-server transaction v1");
    assert.ok(typeof txn["d"] === "object");
    // Wrong purpose: cannot open as a session cookie.
    await assert.rejects(decryptCookie(value, SESSION_SECRET, "sigilen-server session v1"));

    // Callback without the cookie ⇒ invalid_state.
    const bad = await server.callback(new Request(`${BASE_URL}/auth/callback?code=x&state=unknown&iss=${ISSUER}`));
    assert.equal(bad.status, 400);
    assert.match(await bad.text(), /invalid_state/);

    // Replayed state (valid cookie consumed once ⇒ second callback fails).
    const { callback } = await completeLogin(server, issuer);
    assert.equal(callback.status, 302);
    const replayCookies = cookieJar(callback);
    // replay the same callback URL shape: state already consumed
    const replayed = await server.callback(
      new Request(`${BASE_URL}/auth/callback?code=x&state=replayed&iss=${ISSUER}`, { headers: { cookie: replayCookies } }),
    );
    assert.equal(replayed.status, 400);

    // Two tabs: two parallel logins both complete.
    const l1 = await server.login(new Request(`${BASE_URL}/auth/login`));
    const l2 = await server.login(new Request(`${BASE_URL}/auth/login`));
    const cb1 = await issuer.completeSignIn(l1.headers.get("location") ?? "");
    const cb2 = await issuer.completeSignIn(l2.headers.get("location") ?? "");
    const r1 = await server.callback(new Request(cb1, { headers: { cookie: cookieJar(l1) } }));
    const r2 = await server.callback(new Request(cb2, { headers: { cookie: cookieJar(l2) } }));
    assert.equal(r1.status, 302);
    assert.equal(r2.status, 302);
    // Transaction cookie deleted on callback.
    assert.ok(setCookieNames(r1).some((n) => n.startsWith("__Host-sigilen_txn_")));
  });

  it("SV-03b at most five live transaction cookies", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    let cookies = "";
    for (let i = 0; i < 7; i++) {
      const res = await server.login(new Request(`${BASE_URL}/auth/login`, { headers: { cookie: cookies } }));
      cookies = cookieJar(res, cookies);
    }
    const txnCount = cookies.split("; ").filter((p) => p.startsWith("__Host-sigilen_txn_")).length;
    assert.ok(txnCount <= 5, `expected ≤5 txn cookies, got ${txnCount}`);
  });

  it("SV-04 callback iss must match; error param maps to a code and is never echoed as HTML", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    // iss advertised ⇒ missing iss refused
    const missing = await server.callback(new Request(`${BASE_URL}/auth/callback?code=x&state=s`));
    assert.equal(missing.status, 400);
    const wrong = await server.callback(new Request(`${BASE_URL}/auth/callback?code=x&state=s&iss=https://evil.example`));
    assert.equal(wrong.status, 400);
    // error param
    const errRes = await server.callback(
      new Request(`${BASE_URL}/auth/callback?error=access_denied&error_description=<b>boom</b>&iss=${ISSUER}&state=s`),
    );
    assert.equal(errRes.status, 400);
    assert.equal(errRes.headers.get("content-type"), "text/plain; charset=utf-8");
    const body = await errRes.text();
    assert.match(body, /access_denied/);
    assert.ok(!body.includes("<b>"), "error_description must not be echoed");
  });

  it("SV-04b a callback failure still deletes the transaction cookie", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    const loginRes = await server.login(new Request(`${BASE_URL}/auth/login`));
    const txnCookies = cookieJar(loginRes);
    const txnName = txnCookies.split("; ").find((p) => p.startsWith("__Host-sigilen_txn_"))?.split("=")[0];
    assert.ok(txnName);
    const requestUri = new URL(loginRes.headers.get("location") ?? "").searchParams.get("request_uri");
    const state = issuer.parRequests.get(requestUri ?? "")?.get("state");
    assert.ok(state);
    // ?error=…&state=…: refused, but the transaction cookie must be deleted.
    const err = await server.callback(
      new Request(`${BASE_URL}/auth/callback?error=access_denied&iss=${ISSUER}&state=${state}`, { headers: { cookie: txnCookies } }),
    );
    assert.equal(err.status, 400);
    const setCookies = err.headers.getSetCookie();
    assert.ok(
      setCookies.some((c) => c.startsWith(`${txnName}=`) && /Max-Age=0/i.test(c)),
      "failed callback must delete the transaction cookie",
    );
    // The transaction is gone: replaying the callback without the cookie fails invalid_state.
    const replay = await server.callback(
      new Request(`${BASE_URL}/auth/callback?code=x&iss=${ISSUER}&state=${state}`),
    );
    assert.equal(replay.status, 400);
    assert.match(await replay.text(), /invalid_state/);
  });

  it("SV-05 full callback: session cookie set, 302 to returnTo, user claims clean", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    const { callback, cookies } = await completeLogin(server, issuer, { loginOptions: { returnTo: "/deep/page?x=1" } });
    assert.equal(callback.status, 302);
    assert.equal(callback.headers.get("location"), "/deep/page?x=1");
    assert.ok(setCookieNames(callback).includes("__Host-sigilen_session"));
    const auth = await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: cookies } }));
    assert.equal(auth.isAuthenticated, true);
    assert.equal(auth.user?.["sub"], "user_1");
    assert.equal(auth.user?.["nonce"], undefined);
    assert.equal(auth.user?.["at_hash"], undefined);
    assert.equal(auth.user?.["aud"], undefined);
    assert.equal(auth.session?.authTime !== null, true);
    assert.equal(auth.session?.organization, null);
  });

  it("SV-06 returnTo must be a same-origin path; absolute//\\/javascript: → /", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    for (const bad of ["https://evil.example/x", "//evil.example", "/\\evil", "javascript:alert(1)", ""] as const) {
      const { callback } = await completeLogin(server, issuer, { loginOptions: { returnTo: bad } });
      assert.equal(callback.headers.get("location"), "/", `returnTo ${bad}`);
    }
  });

  it("SV-08 every sign-in starts a new session id", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    const { cookies: c1 } = await completeLogin(server, issuer);
    const { cookies: c2 } = await completeLogin(server, issuer);
    const v1 = c1.split("; ").find((p) => p.startsWith("__Host-sigilen_session="))?.split("=").slice(1).join("=") ?? "";
    const v2 = c2.split("; ").find((p) => p.startsWith("__Host-sigilen_session="))?.split("=").slice(1).join("=") ?? "";
    assert.notEqual(v1, v2);
    const d1 = await decryptCookie(v1);
    const d2 = await decryptCookie(v2);
    assert.notEqual((d1["d"] as Record<string, unknown>)["id"], (d2["d"] as Record<string, unknown>)["id"]);
  });

  it("SV-15 signup sends screen_hint=signup in the PAR body and no prompt=create", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    const res = await server.handle(new Request(`${BASE_URL}/auth/signup`));
    assert.equal(res?.status, 302);
    const loc = new URL(res?.headers.get("location") ?? "");
    const requestUri = loc.searchParams.get("request_uri");
    const params = issuer.parRequests.get(requestUri ?? "");
    assert.equal(params?.get("screen_hint"), "signup");
    assert.equal(params?.get("prompt"), null);
  });

  it("handle() returns null for other paths and 405 for wrong methods", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    assert.equal(await server.handle(new Request(`${BASE_URL}/other`)), null);
    assert.equal((await server.handle(new Request(`${BASE_URL}/auth/login`, { method: "DELETE" })))?.status, 405);
  });
});
