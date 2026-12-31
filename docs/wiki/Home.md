# Sigilen for server-rendered applications

`@sigilen/server` is a confidential OIDC client. It handles browser sign-in, the OAuth callback, encrypted application sessions and server-side API access. These guides target `0.1.0-alpha.1`.

| Task | Guide |
| --- | --- |
| Register a web app and wire the Fetch handler | [Quickstart](Quickstart.md) |
| Use framework middleware and protect a route | [Express and Hono](Express-and-Hono.md) |
| Configure routes, request scopes and call an API | [API reference](API-reference.md) |
| Sign requests, bind grants or request delegated access | [Advanced authorization](Authorization.md) |
| Rotate secrets or revoke sessions across instances | [Sessions and logout](Sessions-and-logout.md) |
| Run a sample and diagnose integration errors | [Testing and troubleshooting](Testing-and-troubleshooting.md) |

The core uses Web APIs. The Express and Hono adapters are separate entry points in the same package. If your app uses Next.js App Router, see [the Next.js adapter](https://github.com/Tanver-Hasan/sigilen-nextjs/wiki) for its different routes and helpers. For a public SPA, use [the browser SDK](https://github.com/Tanver-Hasan/sigilen-js).

This is **not** resource-server middleware. Your API must still validate incoming access tokens and authorize access to the requested data.
