## Configuration

`createSigilenServer(options)` takes `SigilenServerOptions`. Use one instance per application configuration. Never cache a user's `RequestAuth` between requests.

| Option | Meaning |
| --- | --- |
| `issuer`, `clientId`, `baseUrl` | Tenant issuer, confidential client ID and external app URL |
| `clientAuth` | `{ method: "client_secret_basic", clientSecret }` or `{ method: "private_key_jwt", privateKey, kid?, alg? }` |
| `scope` | Defaults to `openid profile email offline_access`; [Quickstart](Quickstart.md) omits refresh access explicitly |
| `resources` | Array of resource identifiers authorized at sign-in |
| `session` | Required secret, optional cookie name, lifetimes and [session store](Sessions-and-logout.md) |
| `usePar` | Uses pushed requests when advertised; issuer requirements cannot be disabled |
| `dpopKey`, `jar`, `responseMode` | Optional proof key, signed request configuration and callback policy; see [Advanced authorization](Authorization.md) |
| `postLogoutRedirectUri` | Registered absolute URL. Defaults to the application root |
| `timeoutMs`, `clockToleranceSeconds` | Network timeout `5000` ms and clock tolerance `60` seconds by default |
| `fetch`, `onEvent`, `onError` | Custom transport, event metadata and generic route error responses |

## Route dispatch

`server.handle(request)` returns a `Response` for configured routes or `null` when your app should continue routing. Paths are overridable in `routes`. Update tenant registrations if a callback changes.

| Default path | Methods | Action |
| --- | --- | --- |
| `/auth/login` | GET | Starts the hosted authorization flow |
| `/auth/signup` | GET | Requests the signup screen when tenant policy permits |
| `/auth/callback` | GET or POST for `form_post.jwt` | Validates the transaction and establishes the application session |
| `/auth/logout` | GET, POST | Ends the application session and starts issuer logout |
| `routes.backchannelLogout` | POST | Disabled unless configured with a suitable store |

For a custom start route, call `server.login(request, { returnTo: "/orders" })` with a local path. Options include `organization`, `connection`, `prompt`, `maxAge` and `acrValues`. Do not treat login preferences as authorization.

## Call a downstream API

Configure `resources: ["https://api.example.com/orders"]` and grant the requested scopes at sign-in. This helper takes the request auth object from `server.forRequest(request)` or `getSigilen` after a guard.

```ts
import type { RequestAuth } from "@sigilen/server";

export async function ordersAvailable(auth: RequestAuth): Promise<boolean> {
  if (!auth.isAuthenticated) return false;
  const grant = await auth.getAccessToken({ resource: "https://api.example.com/orders" });
  if (!grant.scope.split(/\s+/).includes("orders.read")) return false;
  const result = await grant.fetch("https://api.example.com/orders", {
    signal: AbortSignal.timeout(5000),
    redirect: "manual",
    cache: "no-store",
  });
  return result.ok;
}
```

Use `grant.fetch` for both bearer and DPoP grants. The HTTPS destination must match the resource origin. Never serialize the grant into HTML, logs or a client response. For plain Fetch, return `auth.commit(response)` even when handling an authorization failure, so pending cookie changes reach the browser. If your framework manages headers directly, append each value from `auth.setCookieHeaders()` separately instead.
