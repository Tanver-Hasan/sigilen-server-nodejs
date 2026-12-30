# Example: Hono app signed in with Sigilen

A server-rendered app (plain HTML) that signs users in through Sigilen. Runs the same routes on Node (`@hono/node-server`) and on Cloudflare Workers (`wrangler dev`).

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
5. Register the **API resource** you'll call (audience = `SIGILEN_API_AUDIENCE`, e.g. `https://api.example.com/orders`) and grant the app access to it, so sign-in requests `resource=` for it.
6. If you use back-channel logout: set `SIGILEN_SESSION_STORE=memory`, register `<APP_BASE_URL>/auth/backchannel` as the back-channel logout URI, and use a real `SessionStore` in production.

## Run on Node

Run `npm ci && npm run build` at the repository root first. Then, from `examples/hono`:

```sh
npm ci
cp -n .env.example .env   # fill in the values before starting
node --env-file=.env --import tsx src/node.ts
```

## Run on Cloudflare Workers

```sh
cp .dev.vars.example .dev.vars   # fill in the values (APP_BASE_URL=http://localhost:8787)
npm install
npm run dev:worker
```

`wrangler.jsonc` keeps `workers_dev` and `preview_urls` off; secrets come from `.dev.vars` (git-ignored) locally and `wrangler secret put` in production.

## Try it

Open `/` → **Log in** → consent → back at `/` signed in → `/profile` shows your claims → `/orders` calls the API → **Log out** clears the session and ends the Sigilen session.
