# REA Remote Platform Architecture

Status: implementation plan for the `feature/remote-mcp-platform` branch.

## Product boundary

Keep the upstream REA analysis engine intact. The remote platform is an additive control plane around the existing REA runtime; it must not fork or rewrite analysis providers, evidence contracts, or the local CLI.

The platform is a single-owner installation for the first release. There is no public registration, tenant model, or multi-user authorization surface. ChatGPT is the MCP client. The platform does not call OpenAI, Anthropic, or any other model API and does not require an LLM API key.

## Deployment topology

- **Control plane:** one Node.js service exposes the owner dashboard, setup/login, OAuth authorization endpoints, job API, artifact metadata, and the public Streamable HTTP MCP endpoint.
- **REA runtime:** launched as a supervised local child process bound to loopback only. It is never exposed directly to the Internet.
- **Job execution:** a bounded worker queue accepts explicit jobs, persists state, applies time/resource limits, and invokes REA capabilities through a controlled runtime adapter.
- **Storage:** SQLite for owner/configuration, OAuth grants, approval-key hash, jobs, audit records, and artifact metadata. Large artifact bytes live in a private data directory with generated identifiers, not user-controlled paths.
- **Hybrid execution:** optional remote execution nodes register using one-time enrollment credentials. A node is an execution worker, not an AI agent; it receives bounded tasks and returns artifacts/evidence. The control plane remains the authority for ownership, approvals, and audit.

## MCP and OAuth

- Public MCP route: `/mcp`, Streamable HTTP.
- OAuth issuer and protected-resource metadata are published under the same HTTPS origin.
- Authorization Code with PKCE (S256) is the interactive flow; refresh tokens rotate and are stored hashed.
- Client registration is constrained to the supported ChatGPT MCP connection workflow; no open dynamic registration endpoint.
- Access tokens are short-lived, audience-bound, scoped, and revocable.
- Every MCP request is authenticated before it reaches the private REA runtime.
- The gateway must preserve MCP session identifiers and protocol headers while enforcing request and response size limits.
- Do not claim ChatGPT compatibility until the OAuth discovery and end-to-end MCP handshake are tested against the actual ChatGPT connector.

## Single-owner setup and approval

- First-run setup creates exactly one owner. Registration is disabled after setup.
- Owner authentication uses a password hash and secure, HttpOnly, SameSite cookies.
- A separate 9-digit Approval Access Key confirms high-impact actions. It is not an MCP bearer token and cannot authenticate a session.
- Store only an Argon2id hash of the approval key. If Argon2id cannot be supplied safely in the deployment image, fail setup rather than silently downgrade to a fast hash.
- Apply attempt throttling, temporary lockout, constant-time comparison of derived values, and audit logging.
- Approval is short-lived, one-use, action-bound, and expires quickly. Never log or return the raw key.
- The initial key shown during setup is not considered configured until the owner confirms it and the hash is committed to the database.

## Jobs and artifacts

Job states: `queued`, `running`, `succeeded`, `failed`, `cancelled`.

Each job records owner, creation time, selected execution node, requested operation, bounded parameters, status timestamps, cancellation state, and structured error summary. Job execution is idempotency-aware and concurrency-limited.

Artifacts are stored outside the web root. Use generated IDs, content hashes, MIME allowlists, file-size limits, retention policies, and authorization checks on every read. Reject path traversal, symlinks escaping the artifact root, archive bombs, and executable uploads unless a specific analysis capability requires them.

## Security invariants

- HTTPS is mandatory at the public edge; bind the internal runtime to loopback.
- Validate Host and Origin; reject DNS rebinding and private-network SSRF targets where URL analysis accepts a URL.
- Enforce CSRF protection on dashboard mutations.
- Apply secure headers, request limits, rate limits, and structured redacted logs.
- Never put credentials, tokens, raw approval keys, or database files in Git, container layers, logs, or public artifacts.
- Use process isolation, timeouts, output limits, and explicit capability allowlists for native tools.
- Remote worker enrollment is one-time, revocable, and bound to a node identity. Worker commands are signed, expiring, and scoped.

## Delivery sequence

1. Establish the additive platform package and its test harness.
2. Implement SQLite migrations, first-run owner setup, password sessions, and approval-key lifecycle.
3. Implement job and artifact persistence plus bounded worker lifecycle.
4. Implement OAuth metadata, authorization-code + PKCE, token rotation, and protected-resource behavior.
5. Integrate the existing REA MCP runtime behind the authenticated gateway; preserve protocol streaming and session lifecycle.
6. Add optional hybrid worker enrollment and task leasing.
7. Add Arabic-first RTL / English LTR dashboard and operational health views.
8. Run static checks, unit tests, integration tests, security checks, and container build. Report every skipped check.
9. Present the complete diff and test report for approval before any Coolify changes or deployment.

## Non-goals for v1

- Multi-user or multi-tenant accounts.
- Public self-registration.
- AI model hosting or API-key management.
- Replacing REA's existing analysis tools or evidence schema.
- Direct public access to the raw REA HTTP listener.
- Automatic deployment or changes to the existing Coolify environment without separate explicit approval.
