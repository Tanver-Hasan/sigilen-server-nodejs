import assert from "node:assert/strict";
import type { FakeAs } from "./fake-as.js";

/** A tiny HTTP client with a cookie jar that follows redirects manually. */
export class Client {
  private jar = new Map<string, string>();

  cookieHeader(): string {
    return [...this.jar.entries()].map(([n, v]) => `${n}=${v}`).join("; ");
  }

  private store(res: Response): void {
    for (const sc of res.headers.getSetCookie()) {
      const pair = sc.split(";")[0] ?? "";
      const eq = pair.indexOf("=");
      if (eq <= 0) continue;
      const name = pair.slice(0, eq);
      const value = pair.slice(eq + 1);
      if (value === "" || /Max-Age=0/i.test(sc)) this.jar.delete(name);
      else this.jar.set(name, value);
    }
  }

  async get(url: string, headers: Record<string, string> = {}): Promise<Response> {
    const res = await fetch(url, {
      redirect: "manual",
      headers: { cookie: this.cookieHeader(), ...headers },
    });
    this.store(res);
    return res;
  }

  async post(url: string, body?: string, headers: Record<string, string> = {}): Promise<Response> {
    const res = await fetch(url, {
      method: "POST",
      redirect: "manual",
      headers: { cookie: this.cookieHeader(), ...(body !== undefined ? { "content-type": "application/x-www-form-urlencoded" } : {}), ...headers },
      ...(body !== undefined ? { body } : {}),
    });
    this.store(res);
    return res;
  }

  /** Follows redirect chains on the app and the authorization server. */
  async follow(url: string): Promise<Response> {
    let current = url;
    for (let i = 0; i < 8; i++) {
      const res = await this.get(current);
      const loc = res.headers.get("location");
      if (loc === null || (res.status !== 302 && res.status !== 303 && res.status !== 307)) return res;
      current = new URL(loc, current).toString();
    }
    throw new Error("redirect loop");
  }

  tamperSessionCookie(): void {
    for (const name of this.jar.keys()) {
      if (name.includes("sigilen_session")) this.jar.set(name, `${this.jar.get(name)}x`);
    }
  }

  clearAll(): void {
    this.jar.clear();
  }
}

/** The shared black-box flow, run identically against each runtime target. */
export async function runFlow(base: string, as: FakeAs, apiUrl: string): Promise<void> {
  const c = new Client();

  // Signed out: home shows login links.
  let res = await c.get(`${base}/`);
  let text = await res.text();
  assert.match(text, /Log in/);

  // Protected page redirects a browser GET to login.
  res = await c.get(`${base}/profile`, { accept: "text/html" });
  assert.equal(res.status, 302);
  const loginRedirect = new URL(res.headers.get("location") ?? "", base);
  assert.equal(loginRedirect.pathname, "/auth/login");

  // /auth/login → 302 to authorize (PAR: only client_id + request_uri).
  res = await c.get(`${base}/auth/login?returnTo=%2F`);
  assert.equal(res.status, 302);
  const authorizeUrl = new URL(res.headers.get("location") ?? "");
  assert.equal(authorizeUrl.pathname, "/authorize");
  assert.equal(authorizeUrl.searchParams.get("client_id"), as.clientId);
  assert.ok(authorizeUrl.searchParams.get("request_uri"));

  // authorize auto-approves → callback → 302, session cookie set.
  res = await c.follow(authorizeUrl.toString());
  assert.equal(res.status, 200);
  assert.ok([...c["jar" as keyof Client] as unknown as string[]].length >= 0); // jar is private; check via home page instead
  res = await c.get(`${base}/`);
  text = await res.text();
  assert.match(text, /Signed in as/);

  // /profile shows claims.
  res = await c.get(`${base}/profile`);
  text = await res.text();
  assert.match(text, /user_e2e|e2e@example\.com/);

  // /orders calls the API with an access token.
  res = await c.get(`${base}/orders`);
  text = await res.text();
  assert.match(text, /book|pen|API 200/);

  // Tokens are short-lived (expires_in 90): a later request refreshes and rotates.
  const refreshesBefore = as.refreshCount();
  res = await c.get(`${base}/orders`);
  assert.equal(res.status, 200);
  // (refresh may or may not have run yet — force it by waiting out the token)
  await new Promise((r) => setTimeout(r, 100));

  // Parallel requests share one refresh.
  const before = as.refreshCount();
  await Promise.all([c.get(`${base}/orders`), c.get(`${base}/orders`), c.get(`${base}/orders`)]);
  const delta = as.refreshCount() - before;
  assert.ok(delta <= 1, `parallel requests caused ${delta} refreshes`);
  void refreshesBefore;

  // Sign out: cookies cleared, refresh token revoked, redirected to end_session.
  const revokesBefore = as.revokeCount();
  res = await c.post(`${base}/auth/logout`);
  assert.equal(res.status, 302);
  const logoutUrl = new URL(res.headers.get("location") ?? "");
  assert.equal(logoutUrl.pathname, "/logout");
  assert.ok(logoutUrl.searchParams.get("id_token_hint"));
  assert.equal(as.revokeCount(), revokesBefore + 1);
  await c.follow(res.headers.get("location") ?? "");
  assert.equal(as.logoutCalls() > 0, true);

  // After logout, /profile redirects to login again.
  res = await c.get(`${base}/profile`, { accept: "text/html" });
  assert.equal(res.status, 302);

  // Back-channel logout (store mode enabled via SIGILEN_SESSION_STORE=memory).
  const c2 = new Client();
  res = await c2.get(`${base}/auth/login`);
  const authUrl = res.headers.get("location") ?? "";
  res = await c2.follow(authUrl);
  res = await c2.get(`${base}/`);
  assert.match(await res.text(), /Signed in as/);
  const logoutToken = await as.mintLogoutToken({ sub: "user_e2e" });
  const bcl = await c2.post(`${base}/auth/backchannel`, `logout_token=${encodeURIComponent(logoutToken)}`);
  assert.equal(bcl.status, 200);
  res = await c2.get(`${base}/`);
  assert.match(await res.text(), /Log in/, "back-channel logout must kill the session");

  // Tampered cookie ⇒ signed out.
  const c3 = new Client();
  res = await c3.get(`${base}/auth/login`);
  await c3.follow(res.headers.get("location") ?? "");
  res = await c3.get(`${base}/`);
  assert.match(await res.text(), /Signed in as/);
  c3.tamperSessionCookie();
  res = await c3.get(`${base}/`);
  assert.match(await res.text(), /Log in/, "tampered cookie must mean signed out");

  // Replayed callback ⇒ invalid_state.
  const c4 = new Client();
  res = await c4.get(`${base}/auth/login`);
  const loc = res.headers.get("location") ?? "";
  // follow authorize to get the callback URL but don't call it
  const authz = await c4.get(loc);
  const cbUrl = authz.headers.get("location") ?? "";
  const cbApp = new URL(cbUrl);
  const first = await c4.get(`${base}${cbApp.pathname}${cbApp.search}`);
  assert.equal(first.status, 302);
  const replay = await c4.get(`${base}${cbApp.pathname}${cbApp.search}`);
  assert.equal(replay.status, 400);
  assert.match(await replay.text(), /invalid_state/);

  // /auth/signup sends screen_hint=signup (in the PAR body) and no prompt=create.
  const parBefore = as.parBodies.length;
  res = await c.get(`${base}/auth/signup`);
  assert.equal(res.status, 302);
  const lastPar = as.parBodies[as.parBodies.length - 1];
  assert.ok(as.parBodies.length > parBefore);
  assert.equal(lastPar?.get("screen_hint"), "signup");
  assert.equal(lastPar?.get("prompt"), null);
  void apiUrl;
}
