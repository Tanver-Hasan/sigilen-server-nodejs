# Example: Express app signed in with Sigilen

A server-rendered Express app (plain HTML) that signs users in through Sigilen.

Routes:

- `/` — "Log in"/"Sign up" when signed out; name + email + a "Log out" form when signed in
- `/profile` — `requiresAuth`; shows the user's claims
- `/orders` — `requiresAuth`; calls an API (`SIGILEN_API_URL/api/orders`, e.g. the `@sigilen/api` example) with `getAccessToken({ resource: SIGILEN_API_AUDIENCE })`
- `/auth/login`, `/auth/signup`, `/auth/callback`, `/auth/logout` — served by the middleware

## Register the app in Sigilen

1. In your Sigilen tenant, register a **confidential web application** (`<client-id>`).
2. Redirect URI: `<APP_BASE_URL>/auth/callback` (e.g. `http://localhost:3000/auth/callback`).
3. Post-logout redirect URI: `<APP_BASE_URL>/`.
4. Client auth: either a **client secret** (`SIGILEN_CLIENT_SECRET`) or **private_key_jwt** — register the public JWK and put the PKCS#8 PEM private key in `SIGILEN_PRIVATE_KEY`.
5. Register the **API resource** you'll call (audience = `SIGILEN_API_AUDIENCE`) and grant the app access to it, so sign-in requests `resource=` for it.
6. If you use back-channel logout: configure `routes.backchannelLogout` + `session.store` and register that URI; see the Hono example for a store setup.

## Run

Run `npm ci && npm run build` at the repository root first. Then, from `examples/express`:

```sh
npm ci
cp -n .env.example .env   # fill in the values before starting
node --env-file=.env --import tsx src/server.ts
```

## Try it

Open `/` → **Log in** → consent → back at `/` signed in → `/profile` shows your claims → `/orders` calls the API → **Log out** clears the session and ends the Sigilen session.
