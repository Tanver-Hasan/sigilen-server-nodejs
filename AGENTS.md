# AGENTS.md — Sigilen server SDKs

Instructions for any coding agent (Cursor, Claude Code, Codex, Copilot) working on a Sigilen SDK. Read this file and [CONTRACT.md](./CONTRACT.md) before editing anything. CONTRACT.md is the protocol and security rulebook every SDK shares. This file is how to work in this repository.

## This repository

| | |
| --- | --- |
| SDK | `@sigilen/server`: server-side sign-in for server-rendered apps — a framework-agnostic core (TypeScript, ESM). The app is a confidential OIDC client. |
| Built on it | Hono and Express adapters, shipped in this package as `@sigilen/server/hono` and `@sigilen/server/express`. They add no protocol logic. |
| Source | `src/`. Tests: `test/*.test.ts` (`node:test`, fake issuer in `test/issuer.ts`); black-box E2E in `test/e2e/` against the samples. |
| Samples | `examples/hono` (Node + Cloudflare Workers), `examples/express` |
| Design | [DESIGN.md](./DESIGN.md): the decisions behind this SDK and what other SDKs do. Read it before changing behavior, and update it when a decision changes. |
| Verify | `npm test` · `npm run typecheck` · `npm run build` · `npm run examples:build` · `npm run test:e2e` |
| Runtime dependencies | `jose` only (`hono` and `express` are optional peer dependencies; adapters use `import type` only) |
| Open work | None. Open an issue before the next change. |

## CONTRACT.md for a server-side sign-in SDK

CONTRACT.md is written primarily for the client SDKs; §14 is the server-SDK section and this repository implements it. For this repository:

- **§14 is the spec.** 14.1 (scope), 14.3 (behavior items) and 14.5 (Sigilen specifics) describe what the SDK does; **§14.4 is the scenario table** — test names start with those `SV-xx` IDs, plus `C-10`..`C-15` and `C-60` where §3 and §1 apply.
- Also apply: §1 (no tokens in logs, errors or events — `C-60`/`SV-09`), §2.2 (discovery rules), §3 (ID-token verification), §10 error codes and the fail-closed posture throughout, §13 (refresh may only narrow to granted resources).

## Samples

Every SDK ships runnable samples. A sample:

- Shows sign-in, sign-up, sign-out, a protected page, a user-claims page and one API call through `getAccessToken`. Same routes in `examples/hono` and `examples/express`.
- Uses placeholders only (`https://<tenant>.sigilen.example`), read from env or a git-ignored local config. Never a real tenant, client id, token or secret.
- Never renders, logs or stores a token itself; API calls go through `RequestAuth.getAccessToken`.
- Builds in CI on every PR (`npm run examples:build`). A change to the SDK's public API updates the samples in the same PR.
- Has a README: how to register a confidential web application in Sigilen (redirect URI, post-logout URI, client auth, the API resource) and how to run it.

## Before you edit

1. **Work from an issue.** No issue means ask for one. If the issue says **Blocked by #N**, stop unless #N is merged.
2. Branch from an up-to-date `main`: `fix/<slug>`, `feat/<slug>` or `docs/<slug>`. Use a separate worktree or clone per task, so parallel agents don't overwrite each other.
3. Read the function you will change and find every caller. Update all callers in the same PR.
4. Find the CONTRACT §14.4 scenario IDs (`SV-xx`) the change touches. Those are your tests.

## How to work

- **Test first.** Write the failing test, named with its scenario ID (`it("SV-11 invalid_grant clears the session", ...)`), run it, and see it fail. Then fix. A bug fix ships with a test that fails without it.
- **One concern per PR.** No drive-by refactors, renames or formatting. Note anything else under **Follow-ups** in the PR.
- **Keep the public API stable** (`src/index.ts`, `src/hono.ts`, `src/express.ts`) unless the issue says otherwise. Document any change in README and CHANGELOG.
- **Fail closed.** An unexpected response, a missing claim or an unknown `state` is an error with a CONTRACT §10 code. It is never treated as success and never silently ignored. No empty `catch`.
- **Never weaken a test to make it pass:** no deleting it, no `.skip`/`.only`, no looser assertion, no swallowed error. If a test is wrong, say so in the PR and fix it as its own change.
- **TypeScript:** `strict` + `noUncheckedIndexedAccess` stay on. No `any`, `as any`, non-null `!`, `as unknown as`, `@ts-ignore`/`@ts-expect-error`. Narrow `unknown` with type guards at every boundary: fetch JSON, cookies, JWT claims, form data.
- Network calls: always a timeout (`AbortSignal.timeout`), `redirect: "manual"` for anything that carries a token or secret, and the injected `fetch`.
- Docs: when behavior changes, update README.md, and DESIGN.md if a decision changed, in the same PR.

## Hard stops: ask the owner first

- Any new runtime dependency, or a change to `jose`'s major version.
- Choosing or changing a signing or hashing algorithm, a key type, or a crypto library, or writing JWS/JWE crypto by hand. Use `jose` plus WebCrypto digests only.
- Changing a rule in CONTRACT.md. Open a separate PR that only changes CONTRACT.md.
- Publishing to npm, tagging a release, or changing repository settings or secrets.
- Committing to `main` directly, force-pushing a shared branch, or merging your own PR.

## Write as if this repository were public

- Don't paste private Sigilen server code, internal file paths, tenant names, real client ids, tokens, or customer data into code, tests, issues or PRs.
- Use the fake issuer in tests (`https://acme.sigilen.example`).
- Track security issues as ordinary issues with the `security` label while the repository is private; report them privately per SECURITY.md once public.

## Platform: server-side sign-in (this repository)

- `src/` uses Web APIs only (`fetch`, WebCrypto, `URL`, `Request`, `Response`, `Headers`). **No Node built-ins in `src/`** — the same code runs on Cloudflare Workers, Deno and Bun. The one exception is `import type` from `node:http` for Express header typing.
- Adapters must use `import type` from `hono`/`express` — zero runtime framework imports, so the adapters load where the framework isn't installed.
- Sessions and transactions are compact JWEs (`dir`/`A256GCM`) under keys derived by HKDF-SHA256 from the secret; session and transaction cookies use different `info` labels so a cookie of one purpose never opens as the other.
- Refresh deduplication (`refreshInFlight`) is per `SigilenServer` instance, keyed by the grant, serialized across audiences on the same grant, and replayed for 60 s after settling — parallel requests and requests still holding a spent or already-rotated grant share one token-endpoint call.
- E2E (`npm run test:e2e`) is black-box over HTTP against `examples/express` on Node, `examples/hono` on Node, and `examples/hono` under `wrangler dev --local` (workerd). `SIGILEN_E2E_SKIP_WORKERD=1` skips the workerd target — never fake a pass.

## Definition of done

- [ ] Linked issue; its blockers are merged.
- [ ] Failing test first; test names carry the `SV-xx`/`C-xx` IDs; the PR lists the IDs covered.
- [ ] `npm test`, `npm run typecheck`, `npm run build`, `npm run examples:build` and `npm run test:e2e` pass, with the output pasted in the PR.
- [ ] No token, code, verifier, key or cookie value in logs, errors, event payloads or test snapshots (C-60).
- [ ] Samples still build, and are updated if the public API changed.
- [ ] README, DESIGN.md and CHANGELOG updated if behavior or the API changed.
- [ ] No new runtime dependency; no CONTRACT.md change in this PR (unless that is the whole PR).
- [ ] PR body sections: **Changed** (each file, why) · **Verified** (commands and results) · **Not verified** (and why) · **Follow-ups**.
