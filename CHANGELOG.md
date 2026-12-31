# Changelog

## Unreleased

- #4 and #10: document alpha.1 authorization and grants, include the reporting policy and verify the installed archive before release.

## 0.1.0-alpha.1

- Issue #6: optional DPoP, grant-bound fetch, JAR, JARM and typed authorization details. `AccessTokenResult.tokenType` now includes `DPoP`; never assume all grants are bearer.
- Add device, CIBA, client credentials, JWT bearer, exchange, UserInfo, introspection and revocation operations separate from browser sessions.

## 0.1.0-alpha.0

First release of `@sigilen/server`: Sigilen server-side sign-in for Node.js, Bun, Deno and Cloudflare Workers.

- Fetch-API core `createSigilenServer` (`handle`, `forRequest`, `login`, `callback`, `logout`, `backchannelLogout`)
- Authorization code + PKCE (S256) with PAR by default; `screen_hint=signup` for sign-up
- Sessions: JWE `dir`/`A256GCM` cookies with HKDF-SHA256 keys, chunking, rolling + absolute expiry, secret rotation, optional `SessionStore` (`MemorySessionStore` included)
- Per-resource access tokens with refresh, rotation, grant-lineage serialization and 60 s settled-result replay
- Sign-out via `end_session_endpoint` with refresh-token revocation; OIDC back-channel logout via `SessionStore.deleteBy` (503 on outages so Sigilen retries)
- `private_key_jwt` (JWK/CryptoKey/PKCS#8 PEM), `client_secret_basic` and `client_secret_post` client auth
- Hono adapter (`@sigilen/server/hono`) and Express adapter (`@sigilen/server/express`) with `requiresAuth`/`getSigilen`
- Samples: `examples/hono` (Node + Cloudflare Workers), `examples/express`
