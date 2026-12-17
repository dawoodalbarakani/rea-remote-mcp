# Remote Platform Implementation Status

Branch: `feature/remote-mcp-platform`

## Implemented in this branch

- Versioned SQLite schema for owner, sessions, OAuth persistence, approval-key state, jobs, artifacts, audit events, execution nodes, and job leases.
- SQLite store with WAL, foreign-key enforcement, full synchronous durability, bounded busy timeout, migration tracking, and restrictive database-file permissions.
- One-time single-owner bootstrap service with native Node.js Argon2id support and an injectable Argon2id port; no weak fallback is provided.
- Opaque owner sessions with SHA-256 token digests, expiry, revocation, and pruning.
- Nine-digit Approval Access Key service with Argon2id hashing, failed-attempt lockout, audit events, and key rotation invalidating outstanding grants.
- Cryptographically generated nine-digit setup key helper.
- Persistent job repository with bounded inputs, operation identifier validation, transactional claiming, idempotency keys, cancellation, and terminal states.
- Bounded job worker with configurable concurrency, execution deadline, shutdown cancellation, and cooperative cancellation polling.
- Private artifact storage using generated storage identifiers, restrictive file permissions, media-type and size allowlists, expiry checks, and SHA-256 integrity verification.
- OAuth Authorization Server and Protected Resource metadata, Dynamic Client Registration for public clients, Authorization Code + PKCE S256, resource-bound access tokens, refresh rotation/reuse revocation, and token revocation.
- Owner setup/login/logout routes with CSRF protection, secure session cookies, and login lockout; a minimal Arabic first-run/dashboard UI exists.
- Bearer-token admission and per-tool OAuth scope metadata are composable into the existing Streamable HTTP server.
- Reusable `createRemotePlatformRuntime` and `startRemotePlatformHttp` composition functions exist. The HTTP starter passes owner/OAuth routes and the bearer authenticator to the existing HTTP transport, and configures the REA MCP server with required OAuth scopes/resource metadata.
- Focused source tests have been authored for SQLite migrations, owner bootstrap, approval-key lockout, sessions, job lifecycle, worker shutdown, artifact integrity/limits, OAuth flows, first-run setup, and native Argon2id behavior.

- Added focused lifecycle tests for the reusable remote HTTP starter: auth-route wiring, idempotent shutdown, runtime cleanup after listener startup failure, and runtime cleanup when HTTP shutdown rejects. These tests are authored but not yet executed.

## CLI configuration groundwork

- Added a fail-closed, opt-in configuration parser in `src/main/remotePlatformConfig.ts`.
- Remote platform remains disabled unless `REA_REMOTE_PLATFORM_ENABLED=true` (or `1`) is explicitly set.
- When enabled, the parser requires a valid listener port, issuer/resource URLs on the same origin, and absolute, distinct SQLite/artifact paths. Invalid configuration returns an error instead of silently falling back.
- Added focused tests for disabled-by-default behavior, valid configuration, missing values, origin mismatch, relative storage paths, and invalid ports. These tests are authored but not executed.
- This parser is preparatory only: it is not yet wired into `runEager` or the CLI. No environment variable currently activates the remote runtime.

## REA lifecycle integration

- The eager REA runtime now parses the opt-in remote-platform settings and starts the protected Remote MCP HTTP listener against the same `BinarySession` used by the local REA transport.
- Remote listener startup occurs after the initial target has opened. Both listeners share the existing session; the local MCP transport remains enabled and unchanged.
- Remote listener shutdown is joined to the existing REA shutdown lifecycle, including prepare-shutdown and cleanup error aggregation. If local transport startup fails after the remote listener starts, shutdown closes both.
- Enabling the remote platform bypasses the deferred startup fast path so configuration and lifecycle integration cannot be skipped.
- `REA_REMOTE_PLATFORM_ALLOWED_HOSTS` supports comma-separated host/IP allowlists for non-loopback binds. The listener still applies its existing Host/Origin protections.
- Configuration is disabled by default. When enabled, the listener requires HTTPS issuer/resource URLs on the same origin, port, and absolute SQLite/artifact paths. `REA_REMOTE_PLATFORM_ALLOWED_HOSTS` is available for non-loopback binding; cookies are always marked Secure.
- Integration is committed but not typechecked or test-executed. End-to-end OAuth/ChatGPT connector validation and public reverse-proxy deployment remain outstanding.

## Important integration boundary

The reusable HTTP starter is **not yet connected to the normal REA CLI/service lifecycle**. The existing `rea mcp --http` path currently uses the ordinary REA HTTP transport and does not create the remote-platform SQLite runtime, owner setup routes, OAuth authorization server, or bearer-protected remote MCP composition. Do not describe that CLI path as a ready-to-deploy authenticated remote platform.

The existing runtime helper requires a fully constructed REA analysis source/session. The CLI integration must therefore reuse the established startup sequence (configuration loading, initial target/session creation, optional-provider ownership, signal handling, transport shutdown) rather than bypassing it or creating a second unmanaged REA runtime. The integration also needs explicit remote-platform configuration for issuer/resource URLs and private database/artifact paths, with safe defaults and startup validation.

## Not implemented yet

- Main application CLI/service entrypoint and lifecycle wiring for the remote platform.
- A production-grade job executor adapter connected to REA analysis operations, including process-tree cancellation and bounded resource controls.
- Full operational dashboard pages, job/artifact management views, and production visual design system.
- A real ChatGPT connector compatibility test, including DCR callback handling, consent redirect, token exchange, refresh, and authenticated MCP requests.
- Hybrid remote worker enrollment, authenticated node credentials, signed task leases, heartbeats, and node revocation.
- Artifact upload ingress and retention/cleanup worker.
- Container image, health/readiness checks, deployment manifests, and Coolify configuration.
- Review and hardening of SQLite database-file path race/symlink behavior and artifact-directory edge cases.

## Runtime requirements

- Native password hashing uses Node.js built-in Argon2id and requires Node.js 24.7 or newer. The platform fails closed when the native provider is unavailable unless an explicit Argon2id adapter is injected.
- The upstream REA package may support older Node.js versions; enabling the remote platform therefore has a stricter runtime requirement.

## Verification

The tests have been authored but have **not yet been executed** in this environment. No successful GitHub Actions run is recorded for the branch. Typecheck, lint, formatting, knip, integration, security, and container-build results remain pending. The earlier local clone attempt failed because the environment could not resolve GitHub DNS; this is an environment limitation, not a passing test result.

## Safety

No Coolify server, deployment, production environment, or upstream `morluto/rea` repository has been changed. No Coolify API token, approval key, or other credential has been read or stored as part of this work.

## ChatGPT compatibility notes

The implementation currently advertises DCR and public-client token exchange; it does not advertise CIMD or issuer-bound authorization responses. The expected ChatGPT flow is to register a client and submit the exact callback URI supplied by the ChatGPT MCP connection UI. This remains a hypothesis until verified with an actual connector session.

Do not expose this branch publicly or call it production-ready until CLI lifecycle integration, the real connector test, test execution, and deployment hardening are complete.
