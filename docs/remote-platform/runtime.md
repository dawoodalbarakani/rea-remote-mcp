# Remote platform runtime

The remote platform is an additive authenticated HTTP runtime around the existing REA MCP server. It does not require an OpenAI or Anthropic API key; ChatGPT connects as an MCP client.

## Password hashing

The default password and Approval Access Key provider uses Node's native `crypto.argon2` implementation with Argon2id and PHC-formatted hashes:

- Argon2id, version 19
- 64 MiB memory cost
- 3 passes
- parallelism 1
- 16-byte random salt
- 32-byte output

The built-in provider requires Node.js 24.7 or later. This is stricter than the base REA package engine range, which still permits Node.js 22 for non-remote/local use. On an older Node runtime, remote platform startup fails closed unless the caller explicitly injects a separately reviewed Argon2id implementation through `argon2id`. There is no PBKDF2 or scrypt fallback.

Node's native API does not expose PHC formatting or verification, so this adapter writes and parses the PHC string itself and verifies the derived key with a constant-time comparison. The accepted PHC parameters are intentionally fixed to the policy above; unknown or legacy encodings fail verification rather than being silently interpreted.

## Runtime composition

`createRemotePlatformRuntime` composes SQLite, owner setup, owner sessions, OAuth, approval-key controls, jobs, and artifact storage. `startRemotePlatformHttp` attaches its routes and bearer authenticator to the existing Streamable HTTP transport and creates REA MCP servers with the required OAuth scopes and protected-resource metadata URL.

The caller remains responsible for supplying the REA source/session and for supervising the process lifecycle. The helper closes the HTTP server and SQLite store during shutdown. It is not yet wired into the published CLI/service lifecycle.

## Configuration constraints

- Use HTTPS for public issuer/resource URLs.
- Keep the SQLite database and artifact directory on private persistent storage.
- Keep the REA MCP listener behind the authenticated gateway; do not expose a second unauthenticated MCP listener.
- Configure the proxy to preserve `Authorization`, `WWW-Authenticate`, `MCP-Protocol-Version`, and MCP session headers.
- Do not store the Approval Access Key or owner password in environment variables, logs, or audit events.
- OAuth client registration and ChatGPT end-to-end handshake still require deployment-level verification.