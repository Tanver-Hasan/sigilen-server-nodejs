## Register a confidential web application

For a local Node.js app on `http://localhost:3000`, register:

| Setting | Value |
| --- | --- |
| Redirect URI | `http://localhost:3000/auth/callback` |
| Post-logout redirect URI | `http://localhost:3000/` |
| Client authentication | `client_secret_basic` for this example |
| Scopes | `openid profile email` |

Use your registered public HTTPS origin in production. Generate a session secret with `openssl rand -hex 32`. Store it separately from the client secret. Never use a client secret in browser JavaScript.

```sh
npm install https://github.com/Tanver-Hasan/sigilen-server-nodejs/releases/download/v0.1.0-alpha.1/sigilen-server-0.1.0-alpha.1.tgz
```

## Configure the server

This module uses Node.js environment variables. Set the five values in your deployment configuration; the SDK does not load an `.env` file by itself. `APP_BASE_URL` is the application origin, not the issuer or callback URL.

```ts
// config.ts
import type { SigilenServerOptions } from "@sigilen/server";

function required(key: string) {
  const value = process.env[key];
  if (!value) throw new Error(`Missing ${key}`);
  return value;
}

export const options: SigilenServerOptions = {
  issuer: required("SIGILEN_ISSUER"),
  clientId: required("SIGILEN_CLIENT_ID"),
  clientAuth: {
    method: "client_secret_basic",
    clientSecret: required("SIGILEN_CLIENT_SECRET"),
  },
  baseUrl: required("APP_BASE_URL"),
  session: { secret: required("SIGILEN_SESSION_SECRET") },
  scope: "openid profile email",
};
```

## Mount the handler

Choose the [Express or Hono middleware](Express-and-Hono.md) **or** use this plain Fetch entry point. Route both GET and POST requests to it, including the callback and logout paths.

```ts
// handler.ts
import { createSigilenServer } from "@sigilen/server";
import { options } from "./config.js";

const server = createSigilenServer(options);

export async function handle(request: Request): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname === "/auth/logout") {
    if (request.method !== "POST") return new Response(null, { status: 405 });
    if (request.headers.get("origin") !== new URL(options.baseUrl).origin) {
      return new Response(null, { status: 403 });
    }
  }
  const response = await server.handle(request);
  if (response) return response;
  if (url.pathname !== "/me") return new Response(null, { status: 404 });
  const auth = await server.forRequest(request);
  return auth.commit(Response.json(
    auth.isAuthenticated ? { sub: auth.user?.sub } : { error: "login_required" },
    { status: auth.isAuthenticated ? 200 : 401, headers: { "Cache-Control": "private, no-store" } },
  ));
}
```

Register a public home page at `/` in the host app before dispatching to this handler. Link to `/auth/login` and `/auth/signup` there, and use a same-origin form with `method="post"` and `action="/auth/logout"`. Verify `/me` returns `401` while signed out and a subject after sign-in. For a complete running application see [the samples](Testing-and-troubleshooting.md).
