# @sigilen/server — Sigilen server-side sign-in for Node.js, Bun, Deno and Cloudflare Workers

## Advanced authorization (0.1.0-alpha.1)

[Signed authorization, device, CIBA and service grants](docs/wiki/Authorization.md)

Existing bearer/query configuration remains the default. Before enabling an option, configure the matching issuer policies. This is not a FAPI conformance claim.

```ts
const server = createSigilenServer({
  ...options,
  dpopKey: deploymentKeyPair,
  jar: { key: requestSigningKey, kid: registeredKeyId },
  responseMode: "query.jwt",
  usePar: true,
  resources: ["https://api.example.com"],
});
const start = await server.login(request, {
  authorizationDetails: [{ type: "payment", actions: ["authorize"] }],
  returnTo: "/review",
});
```

Use ES256/P-256 keys. Share the proof key across replicas using your key service, not a new key per request. The private proof key must be non-exportable. Never reuse a client authentication or JAR key as the proof key. Replacing it requires sign-in again. `query.jwt` and `form_post.jwt` require ES256 signed responses. Use an HTTPS POST callback for the latter. For protected requests get a grant with `await auth.getAccessToken({ resource })`, then `await grant.fetch(url)` on that HTTPS origin. Do not forward redirects or return the raw grant. Check returned `authorizationDetails` at the resource; requested details alone are not permission.

`server.grants.clientCredentials({ scope, resource })`, `.jwtBearer({ assertion, resource })`, `.exchange({ subjectToken, resource })`, `.introspect(token)` and `.revoke(token)` use the configured client credentials. Assertions are supplied by the application. Request only resources and scopes appropriate to the caller.

```ts
const pending = await server.grants.ciba({
  loginHint: verifiedUserReference, mode: "poll", scope: "openid payments",
  bindingMessage: "Approve invoice 42", requestedExpiry: 120,
  authorizationDetails: [{ type: "payment", identifier: "42" }],
});
```

Keep `pending` in a private transactional store under an opaque ID bound to the user and operation. For device authorization call `server.grants.device({ scope })` and show only `verificationUri` and `userCode`. For device and CIBA poll call `await server.grants.poll(pending)` on later requests. For registered ping or push callbacks pass the original POST to `server.grants.notify(pending, request)` instead. Persist updated state after each attempt (including failures), lock per operation, and never return the pending object, notification secret, or approved token to the browser. Times ending in `At` use epoch milliseconds; interval is in seconds. Verify the approved subject, scope and operation before acting. Do not reuse an approval.

[Guides](docs/wiki/Home.md) | [Quickstart](docs/wiki/Quickstart.md) | [Express and Hono](docs/wiki/Express-and-Hono.md) | [API reference](docs/wiki/API-reference.md) | [Wiki](https://github.com/Tanver-Hasan/sigilen-server-nodejs/wiki)

Sign users in and out of server-rendered apps. Your app is a **confidential** OIDC client: `@sigilen/server` runs the authorization-code + PKCE flow, keeps an encrypted session in a cookie (or your own store), hands you per-API access tokens with refresh and rotation, and handles sign-out and back-channel logout. Framework-agnostic Fetch-API core plus thin adapters for **Hono** (Node, Cloudflare Workers, Deno, Bun) and **Express**.

- Authorization code + PKCE (S256), with PAR (pushed authorization requests) by default
- Sessions: encrypted JWE cookie (`dir`/`A256GCM`, HKDF-derived keys), chunked when large, rolling + absolute expiry, secret rotation, or an external `SessionStore`
- Per-resource access tokens (RFC 8707) with refresh, rotation and cross-request dedupe
- Sign-up (`screen_hint=signup`), sign-out via `end_session_endpoint`, refresh-token revocation, back-channel logout
- `requiresAuth()` page protection and a `handle()`/`forRequest()` core for any Fetch framework (Next.js route handlers, Remix, SvelteKit, …)
- No secrets in URLs or errors; `jose` is the only runtime dependency

## Install

Install the built alpha release:

```sh
npm install https://github.com/Tanver-Hasan/sigilen-server-nodejs/releases/download/v0.1.0-alpha.1/sigilen-server-0.1.0-alpha.1.tgz
```

`hono` and `express` are optional peer dependencies — install whichever your server uses.

## Quick start

### Express

```ts
import express from "express";
import { sigilen, requiresAuth, getSigilen } from "@sigilen/server/express";

const app = express();
app.use(sigilen({
  issuer: "https://<tenant>.sigilen.example",
  clientId: "<client-id>",
  clientAuth: { method: "client_secret_basic", clientSecret: process.env.SIGILEN_CLIENT_SECRET! },
  baseUrl: "https://app.example.com",
  resources: ["https://api.example.com/orders"],   // the APIs you call
  session: { secret: process.env.SIGILEN_SESSION_SECRET! },  // ≥ 32 chars
}));

app.get("/", (req, res) => {
  const auth = getSigilen(req);
  res.send(auth?.isAuthenticated ? `Hello ${auth.user?.name}` : `<a href="/auth/login">Log in</a>`);
});

app.get("/orders", requiresAuth(), async (req, res, next) => {
  try {
    const token = await getSigilen(req)?.getAccessToken({ resource: "https://api.example.com/orders" });
    if (!token) return res.sendStatus(401);
    const api = await token.fetch("https://api.example.com/api/orders");
    res.send(await api.text());
  } catch (e) { next(e); }
});

app.listen(3000);
```

The middleware serves `/auth/login`, `/auth/signup`, `/auth/callback`, `/auth/logout` for you. Register `<baseUrl>/auth/callback` (and your post-logout URL) in Sigilen.

### Hono on Node

```ts
import { Hono } from "hono";
import { serve } from "@hono/node-server";
import { sigilen, requiresAuth, getSigilen } from "@sigilen/server/hono";

const app = new Hono();
app.use(sigilen(options));           // same options object as above
app.get("/profile", requiresAuth(), (c) => c.json(getSigilen(c)?.user));
serve({ fetch: app.fetch, port: 3000 });
```

### Hono on Cloudflare Workers

Pass a function so each isolate builds options from its env bindings (memoized per config; function- or instance-valued options like `fetch`, `onEvent`, `session.store`, `clientAuth.privateKey` must be module-level constants for the memoization to see them as the same config):

```ts
import { Hono } from "hono";
import { sigilen, getSigilen } from "@sigilen/server/hono";

const app = new Hono();
app.use(sigilen((c) => ({
  issuer: c.env.SIGILEN_ISSUER,
  clientId: c.env.SIGILEN_CLIENT_ID,
  clientAuth: { method: "client_secret_basic", clientSecret: c.env.SIGILEN_CLIENT_SECRET },
  baseUrl: c.env.APP_BASE_URL,
  resources: [c.env.SIGILEN_API_AUDIENCE],
  session: { secret: c.env.SIGILEN_SESSION_SECRET },
})));

export default app;
```

### Plain Fetch (Next.js route handlers, Remix, SvelteKit, …)

```ts
import { createSigilenServer } from "@sigilen/server";
const server = createSigilenServer(options);

// Route handler for your auth paths:
export async function GET(request: Request) {
  const response = await server.handle(request);
  if (response !== null) return response;         // an auth route was served
  const auth = await server.forRequest(request);  // your page code
  if (!auth.isAuthenticated) return Response.redirect(new URL("/auth/login", request.url));
  return auth.commit(new Response(`Hello ${auth.user?.name}`)); // commit() appends pending Set-Cookie
}
```

`handle(request)` returns `Response` for the auth routes, `null` otherwise. `forRequest(request)` reads the session; apply `auth.setCookieHeaders()` or `auth.commit(response)` so refreshes and rolling renewals reach the browser.

## Options

```ts
createSigilenServer({
  issuer: string; clientId: string;
  clientAuth: ClientAuth;           // see below
  baseUrl: string;                  // public origin; redirect_uri = baseUrl + routes.callback
  routes?: { login?, signup?, callback?, logout?, backchannelLogout?: string | false };
  scope?: string;                   // default "openid profile email offline_access"
  resources?: readonly string[];    // RFC 8707 APIs requested at sign-in
  postLogoutRedirectUri?: string;   // default baseUrl + "/"
  usePar?: boolean;                 // default true when advertised; forced when required
  session: {
    secret: string | readonly string[];  // ≥ 32 chars; first encrypts, any decrypts (rotation)
    cookieName?: string; rollingSeconds?: number /*86400*/; absoluteSeconds?: number /*604800*/;
    store?: SessionStore;
  };
  clockToleranceSeconds?: number;   // default 60, max 120
  fetch?: typeof fetch; timeoutMs?: number /*5000*/;
  onEvent?: (e: { event: string; code?: string }) => void;
  onError?: (error, request, ctx: { route: "login" | "callback" | "logout" }) => Response;
});
```

**Client auth** — `private_key_jwt` is preferred: `{ method: "private_key_jwt", privateKey: JWK | CryptoKey | PKCS#8 PEM string, kid?, alg? }` (alg defaults to ES256 for P-256, RS256 for RSA). Or `{ method: "client_secret_basic", clientSecret }` / `"client_secret_post"`. Used at the token, PAR and revocation endpoints.

**Login options** — `login(request, { returnTo, prompt, loginHint, organization, connection, maxAge, acrValues, uiLocales, screen })`. `screen: "signup"` sends `screen_hint=signup` (the `/auth/signup` route does the same); `screen: "login"` is the default and sends nothing extra.

## RequestAuth

```ts
auth.user                 // ID-token claims (minus protocol claims), or null
auth.isAuthenticated
auth.session              // { expiresAt, authTime, organization }
await auth.getAccessToken({ resource?: string, scope?: string })
                          // → { accessToken, tokenType: "Bearer" | "DPoP", expiresAt, scope, fetch, authorizationDetails? }
auth.setCookieHeaders()   // pending Set-Cookie values to append to your response
auth.commit(response)     // a copy of the response with them appended
```

`getAccessToken` returns a cached token while it's valid and refreshes it otherwise. With several `resources`, each audience is narrowed lazily via the refresh grant. Refresh failures that invalidate the grant (`invalid_grant`, `invalid_client`, `unauthorized_client`) clear the session; transient failures (`network_error`, 5xx, `invalid_target`, `invalid_scope`) keep it and throw — catch them and show a retry-friendly page.

## Sessions

- **Cookie mode (default):** the whole session — user claims, ID token, refresh token, access-token cache — lives in a compact JWE (`dir`/`A256GCM`) whose key is HKDF-SHA256 over your secret. A cookie over ~3800 bytes splits into `<name>.0`, `.1`, …; beyond 10 chunks you need a store. Rotate secrets by passing an array (`secret: [newSecret, oldSecret]`).
- **Store mode (`session.store`):** the cookie carries only an encrypted `{id}`; data lives in your `SessionStore` (`get`/`set`/`delete`, plus `deleteBy({sub?, sid?})` for back-channel logout). `MemorySessionStore` ships for dev and tests — it is per-process, so not for production or multi-instance deploys.
- Rolling expiry renews the cookie after 60 s of activity; `Max-Age` follows the shorter of rolling and absolute lifetime. Expired, tampered or wrong-purpose cookies are cleared, never trusted.
- **Multi-instance note:** refresh dedupe is in-process only. With more than one instance and cookie mode, two instances can race a refresh — the loser sees `invalid_grant` and that request's session ends (the user signs in again). Use `session.store` shared by all instances, sticky sessions, or accept the race.

**API calls need `resources`.** With `resources` configured, `getAccessToken({resource})` gets you an audience-scoped token and refreshes it. Without `resources`, Sigilen issues an issuer-audience token at sign-in but returns no access token on refresh (CONTRACT §14.5) — `getAccessToken()` then throws `login_required` once it expires. Configure `resources` for any API you call; the API side verifies tokens with [`@sigilen/api`](https://github.com/Tanver-Hasan/sigilen-api-nodejs).

## Sign-up and sign-out

- `GET /auth/signup` (or `login(req, { screen: "signup" })`) sends `screen_hint=signup`; Sigilen routes it to the sign-up screen when open sign-up is enabled.
- `GET|POST /auth/logout` clears the session (cookie chunks and store entry), revokes the refresh token, and redirects to `end_session_endpoint` with `id_token_hint` + `post_logout_redirect_uri`.
- `routes.backchannelLogout` (POST, `logout_token` form field) verifies the logout token and deletes matching store sessions by `sub`/`sid`. Requires `session.store` with `deleteBy`. Sigilen retries on 5xx — internal outages answer 503, only a bad token answers 400.

## Security notes

- `state`, `nonce` and the PKCE verifier are fresh 32-byte values per attempt, kept in a single-use, encrypted transaction cookie (`__Host-sigilen_txn_*`, 10-minute cap, at most 5 live).
- `returnTo` and `post_logout_redirect_uri` are same-origin only; `error_description` is never echoed as HTML.
- Client secrets and assertions never appear in a URL.
- No token, secret, key or cookie value reaches errors, `onEvent`, `user`, `session` or any response body. Tokens leave the SDK only through `getAccessToken`.
