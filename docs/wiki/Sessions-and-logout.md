## Cookie or external store?

By default, session state travels in encrypted HttpOnly cookies. Cookies are `SameSite=Lax`, scoped to `/` and secure on HTTPS. Large sessions can span multiple cookie chunks. Check proxy header limits and preserve every `Set-Cookie` header.

Default rolling expiry is 86,400 seconds and absolute expiry is 604,800 seconds. Override `session.rollingSeconds` and `session.absoluteSeconds` to match policy. For key rotation, provide `session.secret` as an ordered array: the first value encrypts new cookies and the others can open existing ones. Keep keys server-only, at least 32 characters each, and consistent across replicas.

For central revocation use a shared store. `MemorySessionStore` is for development, not production.

| `SessionStore` method | Responsibility |
| --- | --- |
| `get(id)` | Return an unexpired session or `null` |
| `set(id, data, expiresAtSec)` | Persist sensitive session state with absolute Unix expiry in seconds |
| `delete(id)` | Remove one session |
| `deleteBy({ sid?, sub? })` | Remove matching sessions in the issuer/client namespace. Required for back-channel logout |

Scope storage to a single issuer and client. A store can hold tokens; apply appropriate access and retention controls. The SDK coordinates concurrent refresh within a server instance. Test rotation across replicas; a shared store alone does not guarantee serialized refresh.

## Browser logout

Prefer a same-origin POST form. The SDK clears the local session, attempts refresh-token revocation and uses issuer logout when available. Register the post-logout return URL separately. The core also accepts GET logout. To enforce a stricter policy, reject GET and foreign-origin logout before dispatch as shown in [Quickstart](Quickstart.md).

## Back-channel logout

1. Supply `session.store` including `deleteBy`. Configure `routes.backchannelLogout` with a path such as `/auth/backchannel`.
2. Register the exact HTTPS endpoint with the issuer. Let the signed form POST reach the SDK before middleware consumes the request body.
3. Verify with a disposable account: sign in, initiate issuer logout and confirm an existing browser session loses access on every replica.

The SDK validates the signed logout event. This server-to-server endpoint is not the destination for the browser logout button. Cookie-only sessions cannot be centrally removed through it.
