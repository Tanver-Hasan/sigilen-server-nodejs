## Signed authorization and bound API requests

Start with the [quickstart](Quickstart.md). Bearer grants and query callbacks remain the defaults. Register the corresponding keys, response mode, audience and allowed authorization details with the issuer before enabling these options.

```ts
import { createSigilenServer } from "@sigilen/server";
import { options } from "./config.js";

export function paymentServer(proof: CryptoKeyPair, signingKey: CryptoKey, kid: string) {
  return createSigilenServer({
    ...options,
    resources: ["https://api.example.com"],
    usePar: true,
    jar: { key: signingKey, kid },
    responseMode: "query.jwt",
    dpopKey: proof,
  });
}
```

- **PAR and JAR:** push the signed request object to the issuer. Use a registered ES256 request-signing key separate from client authentication and the DPoP key.
- **JARM:** `query.jwt` receives a signed response by GET. For `form_post.jwt`, register HTTPS and deliver the original form POST to the SDK before body parsers run. Do not change modes based on the incoming request.
- **RAR:** pass `authorizationDetails: [{ type: "payment", actions: ["authorize"] }]` to `server.login(request, options)`. The resource must check what was granted, not what the client requested.
- **DPoP:** keep a non-exportable P-256 private proof key available across replicas and restarts. Changing the key requires another sign-in. Use [grant.fetch](API-reference.md) rather than manually attaching a bearer header.

## Service and delegated access

`server.grants` does not establish a browser session. Restrict the caller, resource and scope in server policy.

| Operation | When to use it |
| --- | --- |
| `clientCredentials({ resource, scope })` | The application acts as itself |
| `jwtBearer({ assertion, resource })` | The application supplies an authorized assertion |
| `exchange({ subjectToken, resource })` | Exchange a delegated token for a specific downstream audience |
| `userInfo(grant, expectedSubject)` | Fetch issuer profile data with subject binding |
| `introspect(token)` / `revoke(token)` | Check activity or request revocation with configured client credentials |

## Device authorization and CIBA

For `server.grants.device({ scope: "openid" })`, display only the returned `verificationUri` and `userCode`. For `server.grants.ciba({ loginHint, mode: "poll", scope: "openid" })`, use a verified user reference and a binding message meaningful to the approver.

Keep the pending object in private storage under an opaque operation ID. Bind the operation to its initiating user, lock it across replicas and persist mutations after every attempt, even on errors.

- For device and CIBA poll, wait until `nextPollAt` before `server.grants.poll(pending)`. Timestamps are epoch milliseconds; the interval is in seconds.
- For registered ping or push endpoints, pass the original POST to `server.grants.notify(pending, request)`. Push cannot be combined with DPoP.
- On `pending`, respect the updated schedule. Stop on `expired` or `denied`. On `approved`, verify the subject, operation and granted scope before acting once. Never send the pending state, notification secret or token to the browser.
