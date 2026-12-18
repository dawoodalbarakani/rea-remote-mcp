# Remote Platform Implementation Status

Branch: `feature/remote-mcp-platform`

## Implemented

- Versioned SQLite schema for owner, sessions, OAuth persistence, approval-key state, jobs, artifacts, audit events, execution nodes, and job leases.
- SQLite store with WAL, foreign-key enforcement, full synchronous durability, bounded busy timeout, migration tracking, and restrictive database-file permissions.
- One-time single-owner bootstrap with Argon2id hashing, opaque owner sessions, session expiry/revocation, and a separate nine-digit Approval Access Key.
- Approval-key lockout, audit events, key rotation, and revocation of outstanding action-bound approval grants.
- Persistent job repository with bounded inputs, operation validation, idempotency, transactional claiming, cancellation, and terminal states.
- Bounded job worker with configurable concurrency, execution deadlines, shutdown cancellation, and cooperative cancellation polling. A production REA executor adapter and process-tree management remain outstanding.
- Private artifact storage with generated storage identifiers, restrictive permissions, size/media allowlists, expiry checks, and SHA-256 integrity verification.
- OAuth Authorization Server and Protected Resource metadata, public-client Dynamic Client Registration, Authorization Code + PKCE S256, resource-bound tokens, refresh rotation/reuse revocation, and token revocation.
- Owner setup/login/logout routes with CSRF protection, secure cookies, and login lockout. The first-run UI is Arabic-capable and intentionally minimal.
- Bearer-token admission, OAuth scopes, and MCP authorization challenges integrated with the existing Streamable HTTP server.
- Reusable runtime composition through `createRemotePlatformRuntime` and `startRemotePlatformHttp`.
- Opt-in CLI lifecycle integration: `runEager` starts the protected remote listener after the initial target opens, reuses the same `BinarySession` as local REA, and joins remote listener cleanup to REA shutdown.
- Remote mode is disabled by default. `REA_REMOTE_PLATFORM_ENABLED=true` or `1` opts in; incomplete or unsafe configuration fails closed.
- HTTPS issuer/resource validation, same-origin validation, absolute storage paths, explicit listener port, and optional `REA_REMOTE_PLATFORM_ALLOWED_HOSTS` for non-loopback binds.
- Registered the remote-platform source unit in the repository's module-boundary architecture map.
- Added injectable remote-runtime and remote-HTTP starter dependencies to `RuntimeDependencies`, allowing deterministic lifecycle tests without opening real listeners or creating persistent databases.

## Verification completed on Development

The fork was cloned into a temporary verification directory on the Development host. No production server or Coolify configuration was used.

- Focused Vitest run under the system Node.js 22.24.0: **4 files passed; 32 tests passed; 2 skipped**.
  - `src/main/eagerRuntime.test.ts`: 4 passed, including shared-session identity, coordinated shutdown, and cleanup after local transport startup failure.
  - `src/main/remotePlatformConfig.test.ts`: 8 passed.
  - `src/server/remotePlatform.test.ts`: 19 passed, 2 skipped.
  - `src/server/remotePlatformHttpLifecycle.test.ts`: 3 passed.
- Main TypeScript project check: `node scripts/run-typescript.mjs --noEmit` passed, including after the new `runEager` injection seam and lifecycle tests.
- Downloaded Node.js 24.7.0 into `/tmp/rea-node24` only (system Node.js remains 22.24.0). Under Node.js 24.7.0, `src/server/remotePlatform.test.ts` passed **18 tests; 1 skipped**, including both native Argon2id tests. The full four-file Node.js 24.7.0 run exceeded the remote job runner's 60-second limit; the focused Node.js 22.24.0 run above completed successfully.
- Scripts TypeScript project check: `node scripts/run-typescript.mjs --noEmit -p tsconfig.scripts.json` passed.
- Full-repository Oxlint diagnostic: 9,510 files, **0 errors**, 5,654 warnings (existing warning inventory remains).
- Module-boundary verification: 5,773 source files checked successfully after registering the new source unit.
- Formatting check: all 14 selected changed files passed `oxfmt --check`.
- REA numeric-limit and fixed-ceiling verification scripts completed successfully.
- A test-fixture defect was corrected: job-related tests now create the owner required by the SQLite foreign key.
- HTTP lifecycle tests were moved into a Vitest-discovered test directory; they now execute instead of being silently excluded.
- Added `src/server/remotePlatformLiveHttp.test.ts`: a real ephemeral loopback listener with temporary SQLite completes Authorization Server and Protected Resource discovery, public-client DCR, owner-authenticated consent with CSRF, Authorization Code + PKCE S256 exchange, authorization-code replay rejection, refresh-token rotation, MCP bearer authentication, and refresh-token reuse detection that revokes the token family. The test uses a simulated ChatGPT callback URI and test-only password hashing; it is not a public HTTPS or actual ChatGPT connector session.
- Extended the live HTTP test to run a real MCP SDK client through `initialize` (including the SDK's initialized notification), `tools/list`, and `tools/call`. It verifies the advertised per-tool OAuth scopes, an unauthenticated tool-call `mcp/www_authenticate` challenge, successful tool execution with a valid Bearer token, and HTTP 401 plus `WWW-Authenticate` for an invalid Bearer token. This remains a local loopback test, not a real ChatGPT connector session.
- Extended the live HTTP test with a valid read-only OAuth token (`rea:read offline_access`) and verified that `tools/call` reaches the tool authorization wrapper but is rejected with `insufficient_scope` because `rea:execute` is missing. The MCP tool result includes the expected `mcp/www_authenticate` challenge and required-scope list. The same live test continues to cover a fully scoped token and successful execution.
- Added RFC 9207 authorization response issuer identification for ChatGPT: Authorization Server metadata advertises `authorization_response_iss_parameter_supported: true`; successful authorization, user denial, and redirectable authorization errors include the exact issuer in the `iss` response parameter. The live HTTP test now registers the stable ChatGPT callback `https://chatgpt.com/connector_platform_oauth_redirect` and validates `iss` on successful authorization, user denial, invalid PKCE requests, and invalid-scope errors.

The aggregate `check:fast` and `npm run lint` commands exceeded the remote job runner's 60-second foreground limit. Their relevant constituent checks were run separately as listed above; do not treat the aggregate commands as a single successful run. No successful GitHub Actions run has yet been recorded.

## Verification limitations

- Development's system Node.js remains 22.24.0, so native Argon2id tests are skipped under the system runtime. A temporary Node.js 24.7.0 binary was used to verify both native Argon2id tests successfully; no global Node.js upgrade was performed. The runtime fails closed on unsupported Node.js versions unless an explicitly supplied Argon2id adapter is provided.
- No live public HTTPS listener or actual ChatGPT connector authorization session has been completed. OAuth consent, PKCE exchange, refresh rotation/reuse, and MCP bearer verification are exercised end-to-end against a local HTTP socket with a simulated ChatGPT callback URI.
- The current tests validate the configuration parser, storage/security/OAuth primitives, runtime composition, HTTP-starter lifecycle, `runEager` lifecycle integration, and the full local HTTP OAuth/PKCE/refresh/MCP bearer flow over a real loopback socket. The `runEager` tests use injected runtime/listener factories; the live smoke test binds only an ephemeral loopback socket.

## Not implemented or not production-ready

- Production REA job executor adapter, including robust child-process/process-tree cancellation and resource controls.
- Complete dashboard: job/artifact management, audit views, approval management, and polished Arabic/English RTL/LTR experience.
- Artifact upload ingress and retention/cleanup worker.
- Hybrid execution-node enrollment, authenticated node credentials, signed leases, heartbeats, and node revocation.
- Full end-to-end ChatGPT connector compatibility validation.
- Container image, health/readiness endpoints, deployment manifests, and Coolify configuration.
- Final security review of SQLite database-file path race/symlink handling, artifact-directory edge cases, and public reverse-proxy deployment.
- Full CI qualification, broader regression suite, security scanning, and container build.

## Runtime requirements

- The native password hasher uses Node.js built-in Argon2id and requires Node.js 24.7 or newer. On older runtimes, the remote platform fails closed unless an explicit Argon2id adapter is injected.
- The upstream REA package supports a broader Node.js range; enabling the remote platform has a stricter runtime requirement.

## Safety and release status

- No deployment was performed.
- No production server was accessed or changed.
- No Coolify API token, owner password, Approval Access Key, or other credential was read or stored.
- The pull request remains a draft and must not be merged or described as production-ready yet.

## ChatGPT compatibility notes

The implementation advertises public-client DCR and Authorization Code + PKCE S256. It now advertises RFC 9207 issuer identification and returns the exact metadata issuer in successful and redirectable error authorization responses, allowing ChatGPT to use its stable `https://chatgpt.com/connector_platform_oauth_redirect` callback. CIMD is not implemented or advertised; the current registration path is DCR. The loopback integration test simulates the stable ChatGPT callback, but compatibility remains unverified until a real ChatGPT connector session completes registration, consent, code exchange, refresh, and authenticated MCP requests against a publicly reachable HTTPS deployment.
