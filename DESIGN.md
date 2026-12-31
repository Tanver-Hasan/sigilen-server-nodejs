# DESIGN.md — @sigilen/server

Why this SDK looks the way it does. Read this before changing behavior; update it when a decision changes.

## Shape

A sign-in SDK is, at heart, "serve four routes and read a cookie". So the core is a single Fetch-API object — `createSigilenServer(options)` — that `handle(request)`s the auth routes (`login`, `signup`, `callback`, `logout`, `backchannelLogout`) and answers `forRequest(request)` with a `RequestAuth`. Framework adapters (Hono, Express) are thin shims: they adapt the framework's middleware/context shapes, serve `handle()`'s responses and flush the pending `Set-Cookie` headers. No protocol logic in adapters. This is the same shape Auth0's `@auth0/auth0-server-js` and Clerk's `authenticateRequest` converged on, and it lets one package run on Node, Cloudflare Workers, Deno, Bun and any Fetch framework.

All session state a request needs is either inside the encrypted cookie or behind the `SessionStore` — `forRequest` is pure read; every mutation (rotation, renewal, clearing) travels back to the browser through `RequestAuth`'s pending `Set-Cookie` list and `commit()`. The store is written eagerly; the browser is updated at response time.

## Sessions

- Compact JWE `dir`/`A256GCM` via jose `CompactEncrypt`/`compactDecrypt`, restricted to exactly those algorithms. Keys are 32 bytes from WebCrypto HKDF-SHA256 over the UTF-8 secret with an empty salt; `info` labels "… session v1" and "… transaction v1" make the two cookie types mutually undecryptable. `iat`/`exp` live inside the payload and are checked after decryption. Secrets ≥ 32 chars; an array rotates (first encrypts, all decrypt).
- Cookies are `HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` on https, `__Host-`-prefixed where legal (dropped on http loopback for local dev). Transactions are per-`state` cookies (name derived from SHA-256 of the state), `Max-Age=600`, capped at 5 — parallel sign-in attempts can't evict each other's, and they are deleted on *any* callback outcome.
- Session cookies chunk at ~3800 bytes (`<name>.0`, `.1`, …, max 10 — beyond that, use a store) and reassemble in order; writes expire stale chunks. Rolling renewal after 60 s of activity, absolute lifetime cap; `Max-Age` tracks the smaller remaining time.
- A fresh session id per sign-in, and in store mode the previous store entry is deleted — fixation hygiene.
- **Refresh dedupe is per grant lineage.** `refreshInFlight` is keyed by `SHA-256(refreshToken)`: concurrent callers for the same audience share the in-flight promise; a settled result replays for 60 s (a request still holding the pre-rotation grant gets the same new tokens rather than re-spending the grant). The settled result is *also* indexed under the rotated grant, so a request that already read the rotated session replays instead of re-rotating. A caller for a *different* audience on the same grant waits for the in-flight refresh, then refreshes its own audience on the rotated grant — one grant is never spent twice. Replays only apply when audience and scope match.
- Refresh sends `resource` only when sign-in granted resources (RFC 8707 grants may only narrow). With no `resources`, Sigilen returns no access token on refresh (CONTRACT §14.5) and `getAccessToken` answers `login_required`.
- Multi-instance caveat: dedupe is in-process. Cookie mode across instances can race a rotation (loser sees `invalid_grant`); a shared store, sticky sessions, or accepting the race are the options — documented in README.

## Protocol

The default remains bearer/query. Optional client-wide DPoP uses an application-managed, non-exportable private key; its public thumbprint binds transactions and sessions across replicas. A key change requires a fresh sign-in. Nonces are origin-specific. A `use_dpop_nonce` refusal allows one fresh proof, never a transport retry. Resource streams cannot be replayed. JAR uses a separate registered signing key. RAR requires PAR. JARM enforces one configured signed response transport; only the transaction cookie for form callbacks gets `SameSite=None; Secure`. A deployment with same-site-only browser policy should prefer query JWT.

Additional grants never replace a web session. The caller owns durable pending state, subject binding and access decisions. Store pending objects as secrets, one per operation. Serialize each change across replicas; persist a consumed tombstone even on a lost reply. CIBA push is bearer only and verifies both transaction and token binding. The SDK deliberately returns no refresh token for standalone grants.

- Authorization code + PKCE S256, `response_mode=query`; PAR by default (front channel then carries only `client_id` + `request_uri`); no secret or assertion ever in a URL.
- Sign-up is `screen_hint=signup` — Sigilen routes it to /signup when open sign-up is enabled. `screen: "login"` deliberately sends nothing (a caller's `prompt` is never overridden).
- ID-token verification mirrors the reference verifier: alg allow-list ∩ discovery, ML-DSA-65 only when the runtime's WebCrypto supports it, `at_hash`, `azp`, `nonce`, `auth_time`/`max_age`, one cooldown-bounded JWKS refetch on unknown `kid`.
- `iss` in the callback must match when present and is required when discovery advertises `authorization_response_iss_parameter_supported`.
- Client auth: `private_key_jwt` preferred (fresh assertion per request: `iss`=`sub`=clientId, `aud`=issuer, `jti` ≥ 16 random bytes, `exp` = now+60); `client_secret_basic`/`post` with urlencode-then-base64. Used at token, PAR and revocation endpoints.
- Logout clears every cookie chunk and the store entry, best-effort revokes the refresh token (`token_type_hint=refresh_token`), then redirects to `end_session_endpoint` — or straight to the post-logout URL with no session.
- Back-channel logout verifies the logout token (`typ logout+jwt`, claims, `events`, `sub`/`sid`, no `nonce`, lifetime ≤ 120 s + tolerance) and deletes store sessions via `deleteBy`. Infra failures (discovery, JWKS fetch, store) answer **503** so Sigilen's delivery queue retries; only a malformed token answers 400. The `jti` replay check runs *after* `deleteBy` so an outage can't burn a `jti`.

## Errors

Every failure is a `SigilenServerError` with a CONTRACT §10 code; route failures fall back to a generic `text/plain` (503 for network/discovery, else 400) with `cache-control: no-store`, or the app's `onError`. Client-facing descriptions are generic — detail goes to `onEvent` (`{event, code}`). Nothing — no code path, event payload or log — ever contains token, secret, key or cookie material.

## How other vendors do it

| Vendor / package | Shape | Sessions | Refresh | Notes |
|---|---|---|---|---|
| Auth0 `express-openid-connect` | Express middleware (`auth()` serves the routes, `requiresAuth()`) | Encrypted cookie sessions | Automatic on `req.oidc.accessToken` | opaque session cookie, rolling expiry; the pattern this SDK follows on Express |
| Auth0 `nextjs-auth0` / `@auth0/auth0-server-js` | Handler per route + middleware session reader | Encrypted cookie (`JWE A256GCM`, HKDF-derived key), chunked, rolling | Per-connection token vault on the server side | transaction cookies, `returnTo` sanitizing, back-channel logout in newer versions |
| Clerk `@clerk/nextjs` / `@clerk/express` | Fetch-API core `authenticateRequest` + adapter | Short-lived `__session` JWT cookie verified per request | Long-lived cookie + client-side rotation | different model (stateless JWT sessions) — we adopted its thin-adapter shape, not the session model |
| Okta `@okta/oidc-middleware` | Express-only | `express-session` based — a real session store is required | On `req.userContext.tokens` | store-first sessions; we made the store optional instead of required |

Adopted: encrypted cookie sessions with HKDF + JWE `A256GCM`, rolling + absolute expiry, chunking, per-state transaction cookies, custom `SessionStore` with `deleteBy` for back-channel logout (Auth0); Fetch-API core + thin adapters (Clerk); store available but optional (unlike Okta).

Deliberately different: refresh dedupe is serialized per grant and replayed across the rotation boundary (Auth0 SDKs famously raced multi-instance rotation); no session data is ever re-exposed to route code beyond claims and `getAccessToken`.

Follow-ups: distributed refresh coordination, a Redis `SessionStore` implementation and Fastify adapter.
