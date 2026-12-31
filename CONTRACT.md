# Sigilen SDK contract

The rules every Sigilen SDK follows, on every platform: the browser core (`@sigilen/auth`), framework adapters (React and others), Android, iOS, the server SDKs (`@sigilen/api`, `@sigilen/server`), and any SDK added later. Sections 1 to 13 are for client SDKs. Section 14 is for server SDKs.

Each SDK lives in its own repository with its own samples (`sigilen-js`, `sigilen-react`, `sigilen-android`, `sigilen-ios`, `sigilen-api-nodejs`, `sigilen-server-nodejs`, ...). **This file is canonical in `Tanver-Hasan/sigilen-js`.** Every SDK repository keeps an identical copy, and CI fails when the copy differs from `sigilen-js` `main`. Change it here first, in its own PR, then copy it. A platform that cannot meet a rule says so in its own `AGENTS.md`, with the reason and a tracking issue. It never just skips the rule.

MUST, MUST NOT and SHOULD are used as in RFC 2119.

## 1. Who the client is

- Every client SDK is a **public client** (RFC 6749 §2.1): browser apps, single-page apps, native and mobile apps. It MUST NOT accept, store or send a client secret. Passing one fails with `client_secret_unsupported`. Server-side and confidential clients use a server SDK (section 14).
- An SDK MUST NOT log, print, return in errors, or expose in observable state any access token, refresh token, ID token, authorization code, PKCE verifier, DPoP private key or `state`/`nonce` value.

## 2. Sign-in

1. Authorization code grant with PKCE **S256** only (RFC 7636, RFC 9700). No implicit grant, no hybrid flow, no ROPC. A redirect that carries `access_token` or `id_token` is refused with `implicit_grant_disabled`.
2. Endpoints come from discovery (`{issuer}/.well-known/openid-configuration`). The document's `issuer` MUST equal the configured issuer. Every endpoint except `jwks_uri` MUST be on the issuer's origin. HTTPS only. Plain HTTP is allowed only for `localhost`, `127.0.0.1` and `[::1]`.
3. Each attempt creates fresh `state`, `nonce` (when `openid` is requested) and `code_verifier`. They are 32 or more random bytes from the platform CSPRNG. The transaction is stored, expires after 10 minutes, and is **consumed** when the callback is read. A second callback with the same `state` fails with `invalid_state`.
4. The callback `iss` (RFC 9207) MUST match whenever it is present. It is required when discovery sets `authorization_response_iss_parameter_supported`.
5. After the callback is read, the code and state are removed from wherever the platform keeps them: browser history (`history.replaceState`), the Android intent, or the iOS URL.
6. When discovery sets `require_pushed_authorization_requests`, the SDK uses PAR (RFC 9126). Until a platform implements PAR, it fails with `par_required` **before** navigating.
7. A return path the app passes through sign-in (`appState`, `returnTo` or similar) MUST be a same-origin path in browsers, or an app-defined route on mobile. Absolute URLs, `//host`, `/\host` and `javascript:` are refused.
8. Native apps (RFC 8252):
   - Use the **system browser**: Android Custom Tabs, iOS `ASWebAuthenticationSession`. Never an embedded WebView.
   - Use a claimed HTTPS redirect (Android App Links, iOS Universal Links) where the app can claim one. Otherwise use a private-use scheme in reverse-domain form (`com.example.app:/callback`).
9. Framework adapters add no protocol logic. They call the core.

## 3. ID token

1. Claims, all MUST be checked:
   - `iss` equals the issuer;
   - `aud` contains the client id;
   - if `aud` has more than one value, `azp` is required;
   - if `azp` is present, it equals the client id;
   - `exp` is in the future, with at most 120 s of clock skew;
   - `nonce` equals the transaction's nonce on sign-in;
   - when `max_age` was sent, `auth_time` is present and recent enough.
2. Signature:
   - **Browser/JS:** verify with the issuer's JWKS through `jose`, with an algorithm allow-list: the intersection of discovery `id_token_signing_alg_values_supported` and `ES256`, `RS256`, `PS256`, `ML-DSA-65`.
   - **Native:** the ID token comes straight from the token endpoint over TLS, so the SDK MAY rely on TLS server validation instead of the signature (OIDC Core §3.1.3.7, step 6). All claim checks in item 1 still apply.
   - An SDK that verifies signatures MUST re-fetch the JWKS **once** on an unknown `kid` (with a cooldown of about 30 s), and use the refreshed set for every token in that response.
3. `at_hash`: checked when present and when the algorithm is ES*/RS*/PS*. Sigilen omits it for ML-DSA-65. A platform that cannot verify ML-DSA-65 fails with `unsupported_alg` and a message that recommends ES256 ID tokens for that client.
4. An ID token returned by a **refresh** MUST name the same `sub` and the same `auth_time` (when both are present) as the current session (OIDC Core §12.2). Otherwise the result is `invalid_token`, and the user is not switched.

## 4. Access token

1. The access token is **opaque** to the client (RFC 6749 §1.4). Don't parse it to decide anything.
   - **Expiry** = local receipt time + `expires_in`.
   - **Scope** = the token response `scope`, or the requested scope if it is omitted.
   - **Audience** = the requested `resource`, or the issuer when none was requested.
2. `token_type` is required. Only `Bearer` is accepted, or `DPoP` when DPoP is on. Anything else is `token_bound`.
3. Refresh happens when the app asks for a token and it is within 60 s of expiry, and when the app becomes active again (browser: visible, focused or online; mobile: foreground). There are no background timers.

## 5. Session and refresh

1. **One refresh at a time, everywhere the refresh token is shared.**
   - That means within a process, across browser tabs (Web Locks), across an app and its extensions (iOS app groups), and across processes (Android).
   - Inside the lock, re-read the stored session first. If another holder already rotated the refresh token, use their result and don't refresh again.
2. Sigilen rotates refresh tokens for public clients. The token you send is spent, and sending it again can revoke the whole grant. So:
   - never retry a refresh automatically;
   - if a successful refresh returns no new refresh token, clear the session.
3. Clear the session **only** on `invalid_grant`, `invalid_client` or `unauthorized_client`, or on tokens that fail verification. On `invalid_target`, `invalid_scope`, a network error, a timeout or a 5xx: keep the session, surface the error code, and let the next call try again.
4. Restoring at startup MUST NOT delete stored tokens because of an outage: offline, discovery down, JWKS down, or 5xx. Restoring that refreshes does so under the lock from item 1.
5. A refresh may only narrow to resources granted at sign-in (RFC 8707). To call several APIs, request every `resource` at sign-in and cache one access token per audience.
6. The SDK exposes a `destroy()` (or equivalent). It removes listeners and observers and closes channels. Calls after it fail with `client_destroyed`.

## 6. Calling APIs

1. A grant handle is tied to one audience. It only ever attaches a token whose audience includes it.
2. The handle's `fetch` (or interceptor) refuses a request to a different origin from the audience, unless the app listed that origin. It does not follow redirects while carrying the token.
3. `hasScope` style checks are synchronous, never touch the network, and return false when the token is expired or missing.
4. UserInfo: Sigilen will require an access token that was issued with `openid` and whose audience includes the issuer. Call it with the issuer-audience token, not an API token.

## 7. Storage

| Platform | Tokens | DPoP key |
| --- | --- | --- |
| Browser | Memory by default. `sessionStorage` only as an explicit opt-in. Never `localStorage` or cookies written by the SDK. | Non-extractable WebCrypto key in IndexedDB |
| Android | Encrypted with an AES-GCM key held in the Android Keystore; ciphertext in DataStore or a private file. Excluded from backup (`dataExtractionRules`, `fullBackupContent`). No `SharedPreferences` in plain text. | Android Keystore, non-exportable, StrongBox when available |
| iOS | Keychain with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`; an access group only if the app opts in to extensions | Secure Enclave P-256 (ES256), non-exportable |

The transaction (`state`, `nonce`, verifier) uses the same store, or memory for the duration of the attempt.

## 8. Sign-out

In this order:
1. Clear local tokens and notify every other holder (tabs, extensions) with a message that carries no token.
2. Revoke the refresh token (RFC 7009). Ignore failures.
3. If discovery has `end_session_endpoint`, open it with `client_id`, `id_token_hint` and an optional registered `post_logout_redirect_uri`. Native apps open it in the system browser.

Sign-out also deletes the DPoP key.

## 9. DPoP (RFC 9449)

When DPoP is on (default when discovery lists ES256 in `dpop_signing_alg_values_supported` and the platform can keep a non-exportable key):
- **Where proofs are sent:** on token, refresh, revocation and PAR requests, and on API calls (with `ath`).
- **Nonce:** on `use_dpop_nonce`, retry exactly once with the server's `DPoP-Nonce`. Cache nonces per origin.
- **Signing:**
  - The proof key never leaves the keystore.
  - JS signs with `jose`.
  - Native signs with the platform keystore. The JWS is serialized by one reviewed helper, tested against the RFC 9449 example values.

## 10. Errors

Every platform uses these code strings exactly:
`invalid_request`, `invalid_state`, `implicit_grant_disabled`, `par_required`, `discovery_failed`, `jwks_unavailable`, `network_error`, `invalid_token`, `unsupported_alg`, `token_bound`, `invalid_grant`, `invalid_target`, `invalid_scope`, `insufficient_scope`, `interaction_required`, `login_required`, `access_denied`, `userinfo_failed`, `client_secret_unsupported`, `client_destroyed`.

- A server `error` that matches `^[a-z0-9_]+$` is passed through. Anything else maps to the closest code above.
- Errors carry the original cause and the server's `error_description` (at most 256 characters, control characters removed). They never carry tokens.
- Optional logging goes through an app-supplied hook. It receives `{ event, code }` and nothing secret.

## 11. API surface

Same capabilities and the same meaning on every platform, in that platform's naming style:

| Capability | JS core | Kotlin | Swift |
| --- | --- | --- | --- |
| Start sign-in | `startLogin(options)` | `startLogin(activity, options)` | `startLogin(options) async` |
| Finish redirect | `handleRedirect(url)` → result or null | `handleRedirect(intent)` | `handleRedirect(url) async` |
| Token for one API | `getGrant({ resource, scope })` | `getGrant(resource, scope)` | `grant(resource:scope:) async` |
| Scope check | `hasScope(scope, { resource })` | `hasScope(scope, resource)` | `hasScope(_:resource:)` |
| User info | `fetchUser()` | `fetchUser()` | `fetchUser() async` |
| Sign-out | `logout({ returnTo })` | `logout(activity, returnTo)` | `logout(returnTo:) async` |
| Session state | `subscribe` / `getSnapshot` (no tokens) | `StateFlow<SessionSnapshot>` | `AsyncStream<SessionSnapshot>` / `@Observable` |
| Dispose | `destroy()` | `close()` | `invalidate()` |
| My Account | `account` on `{issuer}/me/` | same methods | same methods |

## 12. Conformance scenarios

Every SDK has at least one automated test per scenario that applies to it. **The test name starts with the scenario ID** (`C-31 two holders share one refresh`), so CI and reviewers can find it. A PR that changes behavior lists the IDs it covers. "Tracked in" names the `sigilen-js` issue that brings the browser core into line. An empty cell means it already conforms.

| ID | Scenario | Applies to | Tracked in |
| --- | --- | --- | --- |
| C-01 | Authorize URL: `response_type=code`, S256 challenge, `state`, `nonce` with `openid`, exact `redirect_uri`, no secret | all | |
| C-02 | Unknown, expired or replayed `state` → `invalid_state` | all | |
| C-03 | Callback `iss` mismatch refused; missing `iss` refused when advertised | all | |
| C-04 | Implicit fragment → `implicit_grant_disabled` | browser | |
| C-05 | Code and state removed from history, intent or URL after the callback | all | |
| C-06 | PAR required → PAR flow (or `par_required` before navigating) | all | |
| C-07 | Absolute, `//` or `javascript:` return path refused | all | |
| C-08 | Native sign-in uses the system browser, never a WebView | native | |
| C-09 | Authorize request sends `organization`, `connection`, `database`, `display`, `id_token_hint`, and `claims`, including through PAR. A caller-supplied `response_type` does not replace `code` | all | |
| C-10 | ID token `iss`, `aud`, `exp` and `nonce` checked; an algorithm outside the allow-list refused | all | |
| C-11 | Multi-`aud` ID token without `azp`, or with a wrong `azp`, refused | all | |
| C-12 | `max_age` sent → `auth_time` required and recent enough | all | |
| C-13 | `at_hash` checked; ML-DSA-65 unsupported → `unsupported_alg` | all | |
| C-14 | Unknown `kid` → one JWKS re-fetch, used for both tokens, with a cooldown | signature-verifying | |
| C-15 | Refresh ID token for another `sub` or `auth_time` → `invalid_token`, user unchanged | all | |
| C-16 | `organization` is not sent on refresh. `org_id`, `org_name`, and `org_roles` are on the token claim maps and the typed organization read, and absent from `fetchUser()` | all | |
| C-17 | An authorize error description of `organization_required` is surfaced on the error | all | |
| C-20 | Missing `token_type` refused; non-Bearer refused unless DPoP is on | all | |
| C-21 | Opaque access token works; expiry from `expires_in`; client clock 10 min off causes no loop or failure | all | |
| C-30 | Parallel token requests in one process → one refresh | all | |
| C-31 | Two holders sharing storage (tabs, app and extension, processes) → one refresh, both end on the new refresh token | all | |
| C-32 | Public client, refresh without a new refresh token → session cleared | all | |
| C-33 | `invalid_grant` → session and storage cleared | all | |
| C-34 | `invalid_target`, `invalid_scope`, network, timeout, 5xx → session kept, error surfaced | all | |
| C-35 | Startup restore while offline or with discovery down → stored session kept, later recovers | all | |
| C-36 | Startup restore with an expired access token → refresh under the shared lock | all | |
| C-37 | Several resources at sign-in → one cached token per audience, reused while fresh | all | |
| C-40 | A grant handle never sends a token for another audience | all | |
| C-41 | Cross-origin request refused, and the network is not called | all | |
| C-42 | Redirects are not followed with the token attached | all | |
| C-43 | `hasScope` false when expired or missing; never touches the network | all | |
| C-50 | Sign-out: local clear, other holders notified with no token, refresh token revoked, end-session opened | all | |
| C-51 | `destroy()` removes listeners; calls after it fail with `client_destroyed` | all | |
| C-60 | No token, code or verifier in snapshots, state streams, errors or logs | all | |
| C-61 | A client secret is refused | all | |
| C-62 | Tokens and keys stored per section 7 (native: excluded from backup) | all | |
| C-70 | DPoP proof `htm`, `htu`, `ath`; one nonce retry; key not exportable; same key on refresh | all | |
| C-71 | Adapter: server render shows `loading`, no tokens in context or state | framework adapters | |
| C-80 | My Account calls use audience `{issuer}/me/` and that method's `account:*` scope | all | |
| C-81 | `insufficient_user_authentication` steps up once and retries once. A second challenge is not retried | all | |
| C-82 | A hosted account URL sends `client_id` and `redirect_uri` together. `result` is a hint, not proof | browser | |
| C-83 | A consent or identity id is one encoded path segment, including a URL client id | all | |
| C-84 | A successful password change or account deletion drops the local session | all | |
| C-85 | `GET /.well-known/passkey-endpoints` returns `enroll` and `manage` on the issuer. Any other origin is refused | all | |
| C-86 | A passkey method keeps its device, transport, attestation, and usage fields. An export keeps `updated_at`. Verify sends `attestationResponse` and an optional name | all | |
| C-87 | `hosted_url` is kept only when it is an account page on this issuer. Profile `errors` stay on the refusal | all | |

## 13. Sigilen behavior to code against

- With no `resource`, the access token audience is the issuer. With a `resource`, the audience is that value. A refresh can only narrow to resources granted at sign-in, and asking for anything else is `invalid_target` (the refresh token is not spent).
- Public clients always get a rotated refresh token. Reusing a spent one revokes the grant. The reuse grace is off by default.
- The token response includes `scope`.
- Tenants may sign ID tokens with ES256, RS256 or ML-DSA-65 per client. `at_hash` is omitted for ML-DSA-65.
- Successful redirects include `iss`. Discovery may require PAR. DPoP-bound clients get a `use_dpop_nonce` challenge on the first token request.
- Public clients that send a DPoP proof get a refresh token bound to that key, and later refreshes need the same key.

## 14. Server SDKs

A server SDK runs on a server the app owner controls, in Node.js, Bun, Deno or Cloudflare Workers. There are two kinds:

- A **resource-server SDK** (`@sigilen/api`) checks the access tokens an API receives.
- A **server login SDK** (`@sigilen/server`) signs people in to a server-rendered app as a **confidential client** (RFC 6749 §2.1) and keeps their tokens on the server.

Section 1's second bullet, section 2 items 2 to 4, 6 and 7, sections 3 and 10, and section 5 items 2, 3 and 5 also apply to the server login SDK. A server SDK repository copies this file unchanged, like every other SDK.

### 14.1 Every server SDK

1. Never log, print, return in errors, render into a page, or expose in observable state any access token, refresh token, ID token, logout token, authorization code, PKCE verifier, `state` or `nonce` value, client secret, private key, session cookie value or session key.
2. Endpoints come from discovery under the rules of section 2 item 2.
3. Every outbound request uses the app's injected `fetch` (or the platform default), has a timeout, and uses `redirect: "manual"`.
4. The core uses Web APIs only (`fetch`, `Request`, `Response`, `Headers`, WebCrypto), so it runs on every server runtime. Framework adapters (Hono, Express and others) add no protocol logic. They translate requests, responses and cookies.
5. Signing, verification and encryption go through `jose` and WebCrypto. No hand-written JWS or JWE.
6. When keys, discovery or Sigilen are unreachable, the request is refused (503, or an error page). It is never treated as signed in or authorized.

### 14.2 Resource-server SDKs

1. Access tokens are checked locally as RFC 9068 JWTs:
   - the signature against the issuer JWKS, with the algorithm allow-list `ES256`, `RS256`, `PS256`;
   - `typ` `at+jwt`, compared case-insensitively;
   - `iss`, and `exp` and `nbf` with at most 120 s of clock skew;
   - the required claims `iss`, `aud`, `exp`, `iat`, `jti`, `sub`, `client_id`.

   An unknown `kid` re-fetches the JWKS once, with a cooldown of about 30 s.
2. `aud` contains the configured audience. By default the only other value allowed is `{issuer}/userinfo` (section 13).
3. `cnf`:
   - absent: a bearer token;
   - exactly `{ jkt }`: the request needs a DPoP proof (RFC 9449). The proof's `htm`, `htu`, `iat` window, `ath` and key thumbprint must all match. A replayed `jti` is refused, and a server nonce is optional;
   - a DPoP-bound token sent as `Bearer` is refused;
   - any other `cnf` is refused until the SDK supports it.
4. Responses (RFC 6750, RFC 9449, RFC 9470):

   | Case | Status | Error |
   | --- | --- | --- |
   | No credentials | 401 | none; the challenge has no `error` |
   | Malformed or duplicated header | 400 | `invalid_request` |
   | Any token check fails | 401 | `invalid_token` |
   | Bad DPoP proof | 401 | `invalid_dpop_proof` |
   | Server nonce required | 401 | `use_dpop_nonce` |
   | Missing scope | 403 | `insufficient_scope`, with `scope` |
   | Step-up needed | 401 | `insufficient_user_authentication`, with `acr_values` and/or `max_age` |

   Error descriptions are generic. The detail goes only to the app's logging hook.
5. Introspection (RFC 7662) runs only for a route that asks for it, with client authentication. `active` must be exactly `true`, and any `sub`, `client_id` or `jti` it returns must match the token.
6. The verified context the app receives never contains the raw token.
7. The SDK can build an RFC 9728 protected resource metadata document. Challenges carry `resource_metadata` when the app configures it.

### 14.3 Server login SDKs

1. **Client authentication** at the token, PAR and revocation endpoints. The key or secret comes from server configuration and never reaches the browser.
   - **`private_key_jwt`** (RFC 7523), the preferred method: `iss` = `sub` = client id, `aud` = the issuer, a fresh `jti`, `exp` at most 60 s ahead, signed with `jose` (ES256 by default, RS256 or PS256 for an RSA key).
   - **`client_secret_basic`**: the client id and secret, each form-encoded (RFC 6749 §2.3.1).
2. **Sign-in:**
   - Authorization code with PKCE S256, a fresh `state` and `nonce`, and the exact registered `redirect_uri`, under the rules of section 2 items 1 to 4.
   - The SDK uses PAR whenever discovery advertises `pushed_authorization_request_endpoint`. The browser then sees only `client_id` and `request_uri`.
   - `response_mode` defaults to `query`. Opt-in JARM accepts only the configured signed mode (`query.jwt` or `form_post.jwt`). Verify the issuer signature, response type, issuer, client audience, expiry and transaction state before exchanging a code. Never accept unsigned fallback.
   - Opt-in JAR signs the authorization parameters as a short-lived client request object. RAR sends a nonempty list of typed authorization details through PAR. Requested details are not evidence of granted authority.
3. **Transaction:**
   - `state`, `nonce`, the verifier and the return path go in a cookie of their own, named per `state` so that sign-ins in several tabs can run in parallel. It is encrypted (item 6), `HttpOnly`, `SameSite=Lax`, and lives 10 minutes.
   - The callback consumes and deletes it.
   - A missing, expired or replayed `state` fails with `invalid_state`.
   - Only the transaction cookie for an explicitly configured HTTPS `form_post.jwt` callback uses `SameSite=None; Secure`. The login session remains `SameSite=Lax`.
4. **Return path:** a same-origin path only (section 2 item 7). Anything else falls back to `/`.
5. **Callback:**
   - The ID token is checked per section 3, including the signature.
   - `token_type` must be `Bearer` by default. An explicitly DPoP-enabled server uses section 9 with a deployment-managed, non-exportable P-256 signing key shared by its replicas. It requires `DPoP` access tokens, binds the transaction and session to the public key thumbprint and never silently falls back to Bearer. A specific nonce challenge permits one new proof; a transport failure does not permit replay.
   - An authorization `error` maps to a section 10 code. Server text is never reflected into HTML.
6. **Session cookie:**
   - Tokens are kept on the server side of the cookie boundary. The cookie is compact JWE, `alg` `dir`, `enc` `A256GCM`. Its key is derived with HKDF-SHA256 from an app secret of at least 32 bytes, with a different `info` for sessions and for transactions.
   - The app may list several secrets: the first encrypts, and any of them decrypts.
   - The cookie is `HttpOnly`, `SameSite=Lax` and `Path=/`. It is `Secure` with the `__Host-` prefix on HTTPS; plain HTTP is allowed only on loopback.
   - A cookie over about 4 KB is split into chunks.
   - The session has a rolling lifetime and an absolute lifetime (defaults: 1 day and 7 days).
   - Instead of the tokens, the cookie may carry only an encrypted session id, with the session in an app-provided store.
7. **Session fixation:** every sign-in starts a new session with a new id. Tokens and the encrypted cookie never appear in rendered HTML, in responses to the browser, or in what `getSession`-style reads return.
8. **Access tokens:**
   - The app reads one access token per audience (section 5 item 5).
   - When sign-in requested several resources, each audience gets its own token from a refresh narrowed with `resource`.
   - A token within 60 s of expiry is refreshed.
   - One refresh per refresh token at a time within a process. Concurrent requests carrying the same session share the result, including requests that arrive just after the rotation.
   - A refresh is never retried automatically.
   - Section 5 items 2 and 3 decide when the session is cleared.
   - A refresh ID token must keep `sub` and `auth_time` (section 3 item 4).
9. **Sign-out:**
   - Clear the session cookies and delete the stored session.
   - Revoke the refresh token (RFC 7009) and ignore failures.
   - Redirect to `end_session_endpoint` with `id_token_hint`, `client_id` and an optional registered `post_logout_redirect_uri`.
10. **Back-channel logout** (OIDC Back-Channel Logout 1.0), when the app enables it:
    - Check the `logout_token`: signature, `typ` `logout+jwt`, `iss`, `aud` containing the client id, `iat` and `exp` (lifetime at most 120 s), the `events` member `http://schemas.openid.net/event/backchannel-logout`, `sub` and/or `sid`, no `nonce`, and a `jti` that has not been seen.
    - Then delete the matching sessions and answer 200. Anything else gets 400.
    - It needs a session store.
11. **Protected pages:** a browser `GET` without a session is redirected to sign-in with its path as the return path. Any other request gets 401.
12. **Sign-up** sends `screen_hint=signup`. Sigilen then opens its sign-up page when open sign-up is enabled and `prompt` is not `login`.

### 14.3.1 Additional server grants (opt-in)

Client credentials, JWT bearer, token exchange, device and CIBA grants are separate from the browser login session. Use discovered endpoints and configured client authentication. An application must store pending transactions privately, serialize completion across replicas, expire them and consume each result once. Respect the polling interval and `slow_down`. Authenticate ping/push notifications and correlate the request. Verify push ID token signatures, the request identifier and token hashes before returning tokens. Introspection and revocation are explicit server operations.

### 14.4 Server SDK scenarios

Same rules as section 12: the test name starts with the ID.

| ID | Scenario | Applies to |
| --- | --- | --- |
| RS-01 | No token → 401, challenge without `error`, no network call | resource server |
| RS-02 | Wrong scheme, extra spaces, bad characters, a token over 8192 characters, or more than one `Authorization` header → 400 `invalid_request` | resource server |
| RS-03 | Valid ES256 and RS256 tokens → full context (subject, client, scopes, organization, roles, permissions, actor chain), no raw token | resource server |
| RS-04 | Wrong `iss`, expired, future `nbf`, or any missing RFC 9068 claim → `invalid_token` | resource server |
| RS-05 | `typ` `JWT`, missing, or an ID token refused; `at+JWT` and `application/at+jwt` accepted | resource server |
| RS-06 | `none`, `HS256` or an algorithm outside the allow-list refused; configuration rejects them | resource server |
| RS-07 | Wrong audience refused; an extra audience refused unless it is `{issuer}/userinfo` or the app allows extras | resource server |
| RS-08 | Unknown `kid` → one JWKS re-fetch, cooldown honored | resource server |
| RS-09 | Discovery or JWKS down or slow → 503, recovers on the next request; a discovery `issuer` mismatch or an HTTP `jwks_uri` refused | resource server |
| RS-10 | Scope check (all or any) → 403 with `scope` | resource server |
| RS-11 | `acr` or `max_age` not met → 401 `insufficient_user_authentication` | resource server |
| RS-20 | Valid DPoP proof accepted | resource server |
| RS-21 | DPoP-bound token sent as `Bearer` refused | resource server |
| RS-22 | `DPoP` scheme with an unbound token refused | resource server |
| RS-23 | Wrong `htm`, `htu`, `ath`, thumbprint, `typ` or `alg`, a private JWK, stale or future `iat`, a missing proof, or two proofs → `invalid_dpop_proof` | resource server |
| RS-24 | Replayed proof refused; an app replay cache is used | resource server |
| RS-25 | DPoP required and disabled modes, and their challenges | resource server |
| RS-26 | Server nonce: `use_dpop_nonce` with `DPoP-Nonce`, then the nonce claim in the proof accepted | resource server |
| RS-27 | Any `cnf` other than `{ jkt }` refused | resource server |
| RS-30 | Introspection: active, inactive, 5xx, timeout, redirect, Basic encoding, endpoint off the issuer origin | resource server |
| RS-31 | Protected resource metadata document and `resource_metadata` in challenges | resource server |
| RS-40 | Hono adapter: context variable, optional auth, scope middleware, configuration from the Worker `env` | resource server |
| RS-41 | Express adapter: `req` context, error headers, public base URL for `htu`, unexpected errors to `next` | resource server |
| RS-42 | The core accepts a Fetch `Request` | resource server |
| SV-01 | Authorize redirect: `response_type=code`, S256, `state`, `nonce`, exact `redirect_uri`, PAR whenever advertised (front channel carries only `client_id` and `request_uri`), no secret in any URL | server login |
| SV-02 | `private_key_jwt` assertion (`iss`, `sub`, `aud` = issuer, unique `jti`, `exp` ≤ 60 s) and `client_secret_basic` encoding | server login |
| SV-03 | Transaction cookie encrypted, `HttpOnly`, `SameSite=Lax`, 10 minutes, single use; unknown, expired or replayed `state` → `invalid_state`; two tabs both complete | server login |
| SV-04 | Callback `iss` missing or wrong refused; an authorization `error` mapped, never reflected as HTML | server login |
| SV-05 | ID token checked per section 3 (C-10 to C-14 apply) | server login |
| SV-06 | Absolute, `//`, `/\` or `javascript:` return path → `/` | server login |
| SV-07 | Session cookie: JWE `dir`/`A256GCM`, HKDF key, secret rotation, a tampered cookie or one encrypted for transactions refused, chunking, `__Host-` on HTTPS, rolling and absolute expiry | server login |
| SV-08 | New session id on every sign-in | server login |
| SV-09 | No token, secret, key or cookie value in pages, session reads, errors or logs (C-60) | server login |
| SV-10 | One token per audience; several resources → narrowed refresh per resource; refresh within 60 s of expiry; parallel requests → one refresh; never retried | server login |
| SV-11 | Refresh errors per section 5 item 3; no new refresh token → session cleared; refresh ID token with another `sub` or `auth_time` → `invalid_token` | server login |
| SV-12 | Sign-out: cookies cleared, store entry deleted, refresh token revoked (failure ignored), end-session redirect with `id_token_hint`, `client_id`, `post_logout_redirect_uri` | server login |
| SV-13 | Back-channel logout token checked (signature, `typ`, `iss`, `aud`, lifetime, `events`, `sub`/`sid`, no `nonce`, replayed `jti`) → sessions deleted; anything else 400 | server login |
| SV-14 | Protected page: browser `GET` → sign-in redirect with return path; other requests → 401 | server login |
| SV-15 | Sign-up sends `screen_hint=signup`, in the PAR body when PAR is used | server login |
| SV-16 | Store mode: the cookie carries only an encrypted session id; sign-out and back-channel logout delete the stored session | server login |
| SV-18 | JAR and RAR via PAR; signed response accepted only in the configured JARM mode | server login |
| SV-19 | DPoP-bound login, authenticated fetch, nonce handling, key continuity and token type | server login |
| SV-20 | Service and delegated grants, introspection and revocation use discovered authenticated endpoints | server grants |
| SV-21 | CIBA poll, ping and push, device authorization, expiry, pacing and one-time completion | server grants |
| SV-17 | Hono adapter (routes, context, cookies committed on the response, configuration from the Worker `env`) and Express adapter (routes, `req` context, cookies set before headers are sent) | server login |

### 14.5 Sigilen behavior for server SDKs

- Confidential clients can authenticate with `client_secret_basic`, `client_secret_post`, `private_key_jwt` and `tls_client_auth`. A strict security profile (`fapi2`, `haip`) allows only `private_key_jwt` and mTLS, and requires PAR.
- A client assertion's `aud` is the issuer.
- Discovery advertises `pushed_authorization_request_endpoint`, `end_session_endpoint`, `revocation_endpoint`, `introspection_endpoint`, and `backchannel_logout_supported`.
- Refresh tokens rotate unless the client turns rotation off. The token sent is always spent.
- A refresh returns an access token only when the grant named a resource or audience.
- `screen_hint=signup`, sent in the query, PAR or a request object, opens the sign-up page when open sign-up is enabled and `prompt` is not `login`.
- `/logout` ends the browser session without a confirmation page when it gets a valid `id_token_hint` for that session. `post_logout_redirect_uri` must be registered.
- Logout tokens are `typ` `logout+jwt`, live 120 seconds, carry `sub` and/or `sid`, and never carry `nonce`.
- Access tokens are RFC 9068 JWTs (`typ` `at+JWT`, ES256 or RS256). Revocation is visible only through introspection, so an API that checks locally keeps accepting a revoked token until it expires.
