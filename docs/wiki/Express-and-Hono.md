Install the optional peer for your framework and reuse `config.ts` from [Quickstart](Quickstart.md). Mount the authentication middleware before protected routes. Register the public callback on `/auth/callback`, not `/api/auth/callback`.

## Express

Install `express` and, for TypeScript, `@types/express`. Use Express 4.21+ in the 4.x line or Express 5.

```ts
// express-app.ts
import express from "express";
import { sigilen, requiresAuth, getSigilen } from "@sigilen/server/express";
import { options } from "./config.js";

const app = express();
app.use(sigilen(options));
app.get("/", (_req, res) => {
  res.send('<a href="/auth/login">Sign in</a> <a href="/profile">Profile</a>');
});
app.get("/profile", requiresAuth(), (req, res) => {
  const auth = getSigilen(req);
  res.set("Cache-Control", "private, no-store").json({ subject: auth?.user?.sub });
});
app.listen(3000);
```

## Hono on Node.js

Install `hono` and `@hono/node-server`. Use Hono 4.6+ in the 4.x line or Hono 5.

```ts
// hono-app.ts
import { Hono } from "hono";
import { serve } from "@hono/node-server";
import { sigilen, requiresAuth, getSigilen } from "@sigilen/server/hono";
import { options } from "./config.js";

const app = new Hono();
app.use(sigilen(options));
app.get("/", (c) => c.html('<a href="/auth/login">Sign in</a> <a href="/profile">Profile</a>'));
app.get("/profile", requiresAuth(), (c) => {
  c.header("Cache-Control", "private, no-store");
  return c.json({ subject: getSigilen(c)?.user?.sub });
});
serve({ fetch: app.fetch, port: 3000 });
```

For runtimes with request-specific bindings, the Hono adapter accepts a configuration factory. See the [Hono sample](https://github.com/Tanver-Hasan/sigilen-server-nodejs/tree/main/examples/hono). Reuse stable object and function options to allow server instance reuse.

## What the guard checks

`requiresAuth()` lets an authenticated request continue. An anonymous GET accepting `text/html` redirects to sign-in. Other anonymous requests receive `401` JSON. This is a session check, not an organization, role or resource ownership check.

The middleware commits cookie updates. Do not also call `server.handle()` or exchange the callback manually. For logout, the base SDK accepts GET and POST; add a method and origin policy **before** the middleware if you require same-origin POST only. See [Sessions and logout](Sessions-and-logout.md).
