import { serve } from "@hono/node-server";
import { createApp, optionsFromEnv, type AppEnv } from "./app.js";

const env = process.env as unknown as AppEnv;
const app = createApp(optionsFromEnv(env));

const port = Number(env.PORT ?? 3000);
serve({ fetch: app.fetch, port }, (info) => {
  console.log(`Listening on http://localhost:${info.port} (public base URL ${env.APP_BASE_URL})`);
});
