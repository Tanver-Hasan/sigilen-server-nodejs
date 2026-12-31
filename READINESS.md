# Server SDK release checks

Status: alpha. Run `npm ci`, `npm run typecheck`, `npm test`, `npm run build` and `npm run test:package`. Install the Express and Hono samples with `npm ci --prefix examples/express` and `npm ci --prefix examples/hono`, then run `npm run examples:build` and `npm run test:e2e`.

CI covers Node 22/24/26, Express, Hono and local workerd. Test your issuer policies, HTTPS callback, cookie forwarding, shared session store and key continuity on the target deployment. The fixtures are not formal protocol certification.

Before tagging, synchronize the manifest, lockfile, changelog, README and wiki. The workflow checks reproducibility, package contents and isolated imports, publishes the verified Node 22 archive with `SHA256SUMS` after the matrix passes and compares the public download. Do not replace an existing release.
