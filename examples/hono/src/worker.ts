import { createApp, optionsFromEnv, type AppEnv } from "./app.js";

// Function config: options come from the Worker's bindings. Function-valued
// options must be module-level constants for the memoized cache to reuse the
// same SigilenServer across requests.
const app = createApp((c) => optionsFromEnv(c.env as AppEnv));

export default { fetch: app.fetch };
