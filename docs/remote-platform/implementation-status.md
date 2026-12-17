# Remote Platform Implementation Status

Branch: `feature/remote-mcp-platform`

## Implemented in this branch

- Versioned SQLite schema for owner, sessions, OAuth persistence, approval-key state, jobs, artifacts, audit events, execution nodes, and job leases.
- SQLite store with WAL, foreign-key enforcement, full synchronous durability, bounded busy timeout, migration tracking, and restrictive database-file permissions.
- One-time single-owner bootstrap service with a pluggable Argon2id port; no weak fallback is provided.
- Opaque owner sessions with SHA-256 token digests, expiry, revocation, and pruning.
- Nine-digit Approval Access Key service with an Argon2id adapter contract, failed-attempt lockout, audit events, and key rotation invalidating outstanding grants.
- Cryptographically generated nine-digit setup key helper.
- Persistent job repository with bounded inputs, operation identifier validation, transactional claiming, idempotency keys, cancellation, and terminal states.
- Bounded job worker with configurable concurrency, execution deadline, shutdown cancellation, and cooperative cancellation polling.
- Private artifact storage using generated storage identifiers, restrictive file permissions, media-type and size allowlists, expiry checks, and SHA-256 integrity verification.
- Initial architecture and security model documents.
- Focused Vitest coverage for migrations, owner bootstrap, approval-key lockout, sessions, job lifecycle, worker shutdown, and artifact integrity/limits.

## Not implemented yet

- Production Argon2id package adapter and dependency lockfile update (the application requires an injected Argon2id port and deliberately has no weak fallback).
- Full operational dashboard pages, job/artifact management views, and production visual design system (a minimal Arabic owner landing page exists).
- A real ChatGPT connector compatibility test.
- Main application CLI/service entrypoint and lifecycle wiring (the reusable HTTP starter exists); REA runtime process supervision and job-executor adapter.
- Hybrid remote worker enrollment, signed task leases, and node revocation.
- Artifact cleanup/retention worker and upload ingress.
- Container image, health checks, deployment manifests, and Coolify configuration.

## Verification

The test cases have been authored but have **not yet been executed**. No GitHub Actions run exists for this branch. Typecheck, lint, formatting, knip, integration, security, and container-build results are therefore pending.

## Safety

No Coolify server, deployment, production environment, or upstream `morluto/rea` repository has been changed. No API tokens or approval keys have been read or stored as part of this work.

## OAuth and remote MCP increment (current branch)

- Authorization Server Metadata at `/.well-known/oauth-authorization-server`.
- Protected Resource Metadata at `/.well-known/oauth-protected-resource` and the path-specific `/.well-known/oauth-protected-resource/mcp`.
- Dynamic Client Registration for public clients using `token_endpoint_auth_method=none`; registration is bounded and accepts exact HTTPS callback URIs (localhost HTTP only for local development).
- Authorization Code + PKCE S256 with exact redirect URI matching, short-lived one-time codes, and owner approval screen.
- Token and refresh exchanges require the same `resource` indicator used during authorization; access tokens are bound to that resource.
- Ten-minute access tokens, rotating refresh tokens, family revocation on refresh-token reuse, and token revocation.
- Optional bearer-token admission hook on the existing Streamable HTTP `/mcp` endpoint. Local REA transport behavior remains unchanged unless the hook is configured.
- Per-tool OAuth securitySchemes and required-scope checks are wired through the REA MCP server; missing credentials return \`_meta[\"mcp/www_authenticate\"]\` tool errors.
- Arabic first-run setup, owner login/logout, and a minimal dashboard landing page use one-time setup, CSRF double-submit cookies, secure session cookies, and login lockout.
- OAuth-focused source tests cover PKCE, replay, refresh rotation/reuse, audience binding, metadata, and bearer admission; first-run tests cover atomic owner/key setup and session issuance.

## ChatGPT compatibility notes

- The current implementation advertises DCR and public-client token exchange; it does not advertise CIMD or issuer-bound authorization responses.
- ChatGPT should therefore register a client and provide its exact callback URI in DCR metadata. The server does not hard-code a callback URI; use the exact redirect URI shown in the ChatGPT MCP connection setup UI.
- A successful MCP connection still requires composition to wire the bearer guard into `serveStreamableHttp`, issue owner session cookies, and add MCP tool-level `securitySchemes` / OAuth challenge metadata. Those integration items are not yet complete.
- Do not expose this branch publicly until those remaining items and end-to-end connector tests pass.


Native password hashing implementation and runtime constraints are documented in `docs/remote-platform/runtime.md`. The native Argon2id tests are authored but have not yet been executed in this environment.
