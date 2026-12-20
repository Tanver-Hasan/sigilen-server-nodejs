import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import express from "express";
import { sigilen, requiresAuth, getSigilen } from "../src/hono.js";
import { sigilen as exSigilen, requiresAuth as exRequiresAuth, getSigilen as exGetSigilen } from "../src/express.js";
import { BASE_URL, FakeIssuer, cookieJar } from "./issuer.js";
import { completeLogin, makeOptions, makeServer } from "./helpers.js";
import type { SigilenServerOptions } from "../src/index.js";

describe("adapters", () => {
  it("SV-14 requiresAuth: browser GET without session redirects to login; API request gets 401", async () => {
    const issuer = await FakeIssuer.create();
    const app = new Hono();
    app.use(sigilen(makeOptions(issuer)));
    app.get("/profile", requiresAuth(), (c) => c.text("secret page"));
    const browser = await app.request(`${BASE_URL}/profile`, { headers: { accept: "text/html" } });
    assert.equal(browser.status, 302);
    const loc = new URL(browser.headers.get("location") ?? "", BASE_URL);
    assert.equal(loc.pathname, "/auth/login");
    assert.equal(loc.searchParams.get("returnTo"), "/profile");
    const api = await app.request(`${BASE_URL}/profile`, { headers: { accept: "application/json" } });
    assert.equal(api.status, 401);
    assert.deepEqual(await api.json(), { error: "login_required" });
  });

  it("SV-17 Hono: auth routes served, RequestAuth on context, cookies committed after next()", async () => {
    const issuer = await FakeIssuer.create();
    const options = makeOptions(issuer);
    const app = new Hono();
    app.use(sigilen(options));
    app.get("/", (c) => {
      const auth = getSigilen(c);
      return c.json({ authed: auth?.isAuthenticated ?? null, sub: auth?.user?.["sub"] ?? null });
    });
    // auth routes are served by the middleware
    const loginRes = await app.request(`${BASE_URL}/auth/login`);
    assert.equal(loginRes.status, 302);
    const cb = await issuer.completeSignIn(loginRes.headers.get("location") ?? "");
    const cbRes = await app.request(cb, { headers: { cookie: cookieJar(loginRes) } });
    assert.equal(cbRes.status, 302);
    const cookies = cookieJar(cbRes);
    // RequestAuth on context
    const home = await app.request(`${BASE_URL}/`, { headers: { cookie: cookies } });
    const body = (await home.json()) as { authed: boolean; sub: string };
    assert.deepEqual(body, { authed: true, sub: "user_1" });
    // same options object across two sigilen() calls ⇒ one instance (one discovery fetch total)
    const app2 = new Hono();
    app2.use(sigilen(options));
    app2.use(sigilen(options));
    app2.get("/", (c) => c.text("ok"));
    issuer.requests.length = 0;
    await app2.request(`${BASE_URL}/auth/login`);
    assert.equal(issuer.count("/.well-known/openid-configuration"), 0, "shared object config must reuse the memoized SigilenServer");
  });

  it("SV-17b Hono function config is memoized by identity", async () => {
    const issuer = await FakeIssuer.create();
    const options = makeOptions(issuer);
    const app = new Hono();
    app.use(sigilen(() => options));
    app.get("/", (c) => c.text("ok"));
    issuer.requests.length = 0;
    await app.request(`${BASE_URL}/auth/login`);
    await app.request(`${BASE_URL}/auth/login`);
    assert.equal(issuer.count("/.well-known/openid-configuration"), 1);
  });

  it("SV-17c Express: routes served, req.sigilen, cookies set before headers", async () => {
    const issuer = await FakeIssuer.create();
    const app = express();
    app.use(exSigilen(makeOptions(issuer)));
    app.get("/", (req, res) => {
      const auth = exGetSigilen(req);
      res.json({ authed: auth?.isAuthenticated ?? null });
    });
    app.get("/profile", exRequiresAuth(), (req, res) => res.json({ ok: true }));
    const listener = app.listen(0);
    await new Promise((r) => listener.once("listening", r));
    const address = listener.address();
    const port = typeof address === "object" && address !== null ? address.port : 0;
    // The express adapter builds request URLs from baseUrl, so the app's own port is irrelevant to the SDK.
    const base = `http://127.0.0.1:${port}`;
    try {
      const loginRes = await fetch(`${base}/auth/login`, { redirect: "manual" });
      assert.equal(loginRes.status, 302);
      const cb = await issuer.completeSignIn(loginRes.headers.get("location") ?? "");
      const cbUrl = new URL(cb);
      const cbRes = await fetch(`${base}${cbUrl.pathname}${cbUrl.search}`, {
        redirect: "manual",
        headers: { cookie: cookieJar(loginRes) },
      });
      assert.equal(cbRes.status, 302);
      const cookies = cookieJar(cbRes);
      const home = await fetch(`${base}/`, { headers: { cookie: cookies } });
      assert.deepEqual(await home.json(), { authed: true });
      // requiresAuth redirect
      const prof = await fetch(`${base}/profile`, { redirect: "manual", headers: { accept: "text/html" } });
      assert.equal(prof.status, 302);
      assert.match(prof.headers.get("location") ?? "", /\/auth\/login\?returnTo=%2Fprofile/);
    } finally {
      await new Promise((r) => listener.close(r));
    }
  });
});
