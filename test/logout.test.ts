import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { MemorySessionStore, type SessionStore, type StoredSession } from "../src/index.js";
import { BASE_URL, FakeIssuer, ISSUER, SESSION_SECRET, cookieJar } from "./issuer.js";
import { completeLogin, decryptCookie, makeServer, sessionCookieValue } from "./helpers.js";

const BACKCHANNEL = "/auth/backchannel";

function storeServer(issuer: FakeIssuer, store: SessionStore) {
  return makeServer(issuer, {
    session: { secret: SESSION_SECRET, store },
    routes: { backchannelLogout: BACKCHANNEL },
  });
}

function postLogoutToken(token: string | null): Request {
  const form = new URLSearchParams();
  if (token !== null) form.set("logout_token", token);
  return new Request(`${BASE_URL}${BACKCHANNEL}`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: form,
  });
}

describe("logout", () => {
  it("SV-12 sign-out clears cookies, deletes the store entry, revokes the refresh token, redirects to end_session", async () => {
    const issuer = await FakeIssuer.create();
    const store = new MemorySessionStore();
    const server = storeServer(issuer, store);
    const { cookies } = await completeLogin(server, issuer);
    const session = (await decryptCookie(sessionCookieValue(cookies) ?? ""))["d"] as Record<string, unknown>;
    const id = session["id"] as string;
    assert.notEqual(await store.get(id), null);

    const res = await server.logout(new Request(`${BASE_URL}/auth/logout`, { headers: { cookie: cookies } }));
    assert.equal(res.status, 302);
    const names = res.headers.getSetCookie().map((c) => ({ name: c.split("=")[0], expired: /Max-Age=0|Expires=Thu, 01 Jan 1970/i.test(c) }));
    assert.ok(names.some((c) => c.name === "__Host-sigilen_session" && c.expired), "session cookie cleared");
    assert.equal(await store.get(id), null, "store entry deleted");
    assert.equal(issuer.revokedTokens.length, 1, "refresh token revoked");
    const revokeReq = issuer.requests.find((r) => r.url.includes("/revoke"));
    assert.equal(revokeReq?.form?.get("token_type_hint"), "refresh_token");
    assert.match(revokeReq?.authorization ?? "", /^Basic /);
    const loc = new URL(res.headers.get("location") ?? "");
    assert.equal(loc.origin + loc.pathname, `${ISSUER}/logout`);
    assert.ok((loc.searchParams.get("id_token_hint") ?? "").split(".").length === 3, "id_token_hint is the ID token");
    assert.equal(loc.searchParams.get("client_id"), issuer.clientId);
    assert.equal(loc.searchParams.get("post_logout_redirect_uri"), `${BASE_URL}/`);
  });

  it("SV-12b sign-out clears every session chunk", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    const { cookies } = await completeLogin(server, issuer, { claims: { user: { big: "x".repeat(5000) } } });
    assert.ok(cookies.includes("__Host-sigilen_session.0="), "session was chunked");
    const res = await server.logout(new Request(`${BASE_URL}/auth/logout`, { headers: { cookie: cookies } }));
    const cleared = res.headers.getSetCookie().filter((c) => /Max-Age=0|Expires=Thu, 01 Jan 1970/i.test(c)).map((c) => c.split("=")[0]);
    for (const part of cookies.split("; ").map((p) => p.split("=")[0])) {
      assert.ok(cleared.includes(part), `${part} must be expired by logout`);
    }
  });

  it("SV-12c a failed revocation does not block logout; no session redirects straight to post-logout", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    const { cookies } = await completeLogin(server, issuer);
    issuer.revokeDown = true;
    const res = await server.logout(new Request(`${BASE_URL}/auth/logout`, { headers: { cookie: cookies } }));
    assert.equal(res.status, 302);
    issuer.revokeDown = false;
    const res2 = await server.logout(new Request(`${BASE_URL}/auth/logout`));
    assert.equal(res2.status, 302);
    const loc = res2.headers.get("location") ?? "";
    assert.ok(!loc.startsWith(`${ISSUER}/`), `no end_session redirect without a session: ${loc}`);
    assert.equal(loc, `${BASE_URL}/`);
  });

  it("SV-12d an off-origin returnTo is refused", async () => {
    const issuer = await FakeIssuer.create();
    const server = makeServer(issuer);
    const { cookies } = await completeLogin(server, issuer);
    const res = await server.logout(
      new Request(`${BASE_URL}/auth/logout?returnTo=https://evil.example/`, { headers: { cookie: cookies } }),
    );
    const loc = new URL(res.headers.get("location") ?? "");
    assert.equal(loc.searchParams.get("post_logout_redirect_uri"), `${BASE_URL}/`);
  });
});

describe("back-channel logout", () => {
  it("SV-13 a valid logout token deletes sessions by sub and by sid", async () => {
    const issuer = await FakeIssuer.create();
    const store = new MemorySessionStore();
    const server = storeServer(issuer, store);
    const c1 = await completeLogin(server, issuer, { claims: { sub: "user_1", sid: "sid_1" } });
    const c2 = await completeLogin(server, issuer, { claims: { sub: "user_2", sid: "sid_2" } });
    const c3 = await completeLogin(server, issuer, { claims: { sub: "user_3", sid: "sid_1" } });
    const keep = async (cookies: string): Promise<boolean> =>
      (await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: cookies } }))).isAuthenticated;

    const bySub = await server.backchannelLogout(postLogoutToken(await issuer.mintLogoutToken({ sub: "user_1", sid: undefined })));
    assert.equal(bySub.status, 200);
    assert.equal(await keep(c1.cookies), false, "sub match deleted");
    assert.equal(await keep(c2.cookies), true, "other session kept");

    const bySid = await server.backchannelLogout(postLogoutToken(await issuer.mintLogoutToken({ sub: undefined, sid: "sid_1" })));
    assert.equal(bySid.status, 200);
    assert.equal(await keep(c3.cookies), false, "sid match deleted");
    assert.equal(await keep(c2.cookies), true);
  });

  it("SV-13b each malformed logout token gets 400 and deletes nothing", async () => {
    const issuer = await FakeIssuer.create();
    const store = new MemorySessionStore();
    const server = storeServer(issuer, store);
    const { cookies } = await completeLogin(server, issuer, { claims: { sub: "user_1", sid: "sid_1" } });
    const keep = async (): Promise<boolean> =>
      (await server.forRequest(new Request(`${BASE_URL}/`, { headers: { cookie: cookies } }))).isAuthenticated;
    const now = Math.floor(Date.now() / 1000);
    const cases: Array<[string, Promise<string | null>]> = [
      ["missing logout_token field", Promise.resolve(null)],
      ["bad signature", issuer.mintLogoutToken({}, { key: "client" })],
      ["wrong typ", issuer.mintLogoutToken({}, { typ: "JWT" })],
      ["wrong iss", issuer.mintLogoutToken({ iss: "https://evil.example" })],
      ["aud without client_id", issuer.mintLogoutToken({ aud: "someone-else" })],
      ["lifetime over 120s", issuer.mintLogoutToken({ iat: now - 400 })],
      ["events wrong", issuer.mintLogoutToken({ events: { "http://other.example/event": {} } })],
      ["events not an object", issuer.mintLogoutToken({ events: "yes" })],
      ["neither sub nor sid", issuer.mintLogoutToken({ sub: null, sid: null })],
      ["nonce present", issuer.mintLogoutToken({ nonce: "abc" })],
    ];
    for (const [name, tokenP] of cases) {
      const res = await server.backchannelLogout(postLogoutToken(await tokenP));
      assert.equal(res.status, 400, name);
      assert.equal(await keep(), true, `${name}: session must survive`);
    }
    // replayed jti
    const token = await issuer.mintLogoutToken();
    assert.equal((await server.backchannelLogout(postLogoutToken(token))).status, 200);
    const replay = await server.backchannelLogout(postLogoutToken(token));
    assert.equal(replay.status, 400);
  });

  it("SV-13c a store or JWKS outage answers 503 so Sigilen retries; the jti is not burned by a store failure", async () => {
    const issuer = await FakeIssuer.create();
    const inner = new MemorySessionStore();
    let failDelete = true;
    const flakyStore: SessionStore = {
      get: (id) => inner.get(id),
      set: (id, data: StoredSession, exp: number) => inner.set(id, data, exp),
      delete: (id) => inner.delete(id),
      deleteBy: async (c) => {
        if (failDelete) throw new Error("store down");
        return inner.deleteBy?.(c);
      },
    };
    const server = storeServer(issuer, flakyStore);
    const { cookies } = await completeLogin(server, issuer);
    const token = await issuer.mintLogoutToken();
    const first = await server.backchannelLogout(postLogoutToken(token));
    assert.equal(first.status, 503, "store failure is retryable");
    failDelete = false;
    const retry = await server.backchannelLogout(postLogoutToken(token));
    assert.equal(retry.status, 200, "same token retries after the store recovers");

    // A fresh server has no cached JWKS; a JWKS fetch failure must answer 503.
    const fresh = storeServer(issuer, new MemorySessionStore());
    issuer.jwksDown = true;
    const jwksRes = await fresh.backchannelLogout(postLogoutToken(await issuer.mintLogoutToken()));
    issuer.jwksDown = false;
    assert.equal(jwksRes.status, 503, "JWKS outage is retryable");
  });

  it("SV-13d an unreachable JWKS (fetch rejects) answers 503; an unreadable body answers 400", async () => {
    const issuer = await FakeIssuer.create();
    const server = storeServer(issuer, new MemorySessionStore());
    issuer.jwksUnreachable = true;
    const res = await server.backchannelLogout(postLogoutToken(await issuer.mintLogoutToken()));
    issuer.jwksUnreachable = false;
    assert.equal(res.status, 503, "a rejected JWKS fetch is an outage, not a bad token");

    const garbled = new Request(`${BASE_URL}${BACKCHANNEL}`, {
      method: "POST",
      headers: { "content-type": "multipart/form-data; boundary=x" },
      body: "not multipart",
    });
    const bad = await server.backchannelLogout(garbled);
    assert.equal(bad.status, 400);
  });
});
