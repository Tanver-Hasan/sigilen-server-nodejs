## Run one example

From the [SDK repository](https://github.com/Tanver-Hasan/sigilen-server-nodejs) root using Node.js 22, 24 or 26, build the SDK first. Choose `examples/express` or `examples/hono` in the `cd` step. Both default to port `3000`, so run one at a time.

```sh
npm ci
npm run build
cd examples/express
npm ci
cp -n .env.example .env
```

Use the [registered client](Quickstart.md). Set `SIGILEN_ISSUER`, `SIGILEN_CLIENT_ID`, `SIGILEN_CLIENT_SECRET`, `SIGILEN_SESSION_SECRET` and `APP_BASE_URL`. For `/orders`, register an API and supply `SIGILEN_API_AUDIENCE` (resource identifier) and `SIGILEN_API_URL` (transport base URL). Use only test credentials and keep `.env` out of Git.

After editing `.env`, run the command for your sample from its directory. The samples read `process.env`; `npm run dev` alone does not load the file.

| Sample | Start with the local `.env` |
| --- | --- |
| Express | `node --env-file=.env --import tsx src/server.ts` |
| Hono on Node.js | `node --env-file=.env --import tsx src/node.ts` |

1. Open `http://localhost:3000/profile` in a browser. Expect a redirect while signed out.
2. Complete sign-in and confirm the profile belongs to the test user.
3. Request `/orders` with the configured API running and verify access to the expected resource.
4. Sign out. Request `/profile` with `Accept: application/json` and no cookie. Expect `401`.

## Diagnose failed requests

| Symptom | What to check |
| --- | --- |
| Invalid callback or `invalid_state` | Match host, port and callback path exactly. Verify transaction cookies survive the redirect. Start a fresh login |
| Browser redirects but API client gets `401` | `requiresAuth()` redirects only GET requests that accept HTML |
| Login succeeds but the session disappears | Check secrets on every instance, cookie limits and whether plain Fetch responses call `auth.commit` |
| `invalid_target` | Check the requested audience against the original registered grant. Refresh cannot add new resources |
| Repeated refresh failures | Check `offline_access`, client policy and cross-instance coordination. Never retry the spent refresh token |
| Back-channel event refused | Confirm the configured store supports `deleteBy`, the endpoint is registered and the SDK receives the original signed form body |

Record the route, status and sanitized event code. Do not include callback query strings, cookies, client secrets, private keys or bearer credentials in logs or bug reports.
