# Remote Platform Security Model

## Trust zones

1. **Internet / MCP client:** untrusted network boundary. Requests require HTTPS, OAuth access tokens, origin/host validation, and strict body limits.
2. **Control plane:** trusted only after owner authentication and request validation. Owns OAuth state, approvals, jobs, audit records, and artifact authorization.
3. **REA runtime:** private loopback-only process. It must not accept unauthenticated external traffic.
4. **Execution workers:** least-trust nodes. They receive only leased tasks, never owner passwords, approval-key material, OAuth refresh tokens, or unrestricted control-plane credentials.
5. **Artifact store:** private filesystem namespace. No direct static serving; all downloads pass through authorization and content-disposition handling.

## Owner authentication

The first-run bootstrap is a one-time state transition. Once an owner exists, the setup route is permanently disabled unless a deliberate local recovery procedure is invoked. Passwords use a memory-hard password hashing function. Sessions use opaque random identifiers, server-side revocation, secure cookies, rotation after login, and inactivity/absolute expiry.

## Approval Access Key

The 9-digit key is a second confirmation factor for selected sensitive actions, not a login method. Store an Argon2id hash only. Enforce a small retry budget with exponential backoff and temporary lockout. A successful approval creates a one-use, action-bound approval grant with a short expiry. The grant is consumed atomically with the protected action and cannot be replayed for a different action.

## OAuth

Use Authorization Code with PKCE S256, strict redirect URI matching, one-time authorization codes, short-lived access tokens, rotating refresh tokens, audience checks, and revocation. Persist only hashes of bearer credentials. Do not support implicit flow, password grant, wildcard redirects, or unauthenticated dynamic client registration.

## Input and execution controls

- Parse and validate every tool argument against the REA tool contract before dispatch.
- Reject arbitrary shell commands and arbitrary filesystem paths.
- Enforce operation allowlists, process timeouts, memory/output ceilings, and concurrency caps.
- URL fetch operations must defend against loopback, link-local, private, metadata-service, and DNS-rebinding targets.
- Archive extraction must defend against traversal, symlink escapes, excessive expansion, and excessive file counts.
- Treat uploaded binaries, source trees, captured traffic, and worker output as untrusted data.

## Audit and privacy

Audit owner logins, failed logins, approval failures/successes, OAuth grants/revocations, job lifecycle changes, worker enrollment, artifact access, and administrative configuration changes. Redact secrets and sensitive payloads. Audit records are append-only to the application role.

## Recovery

Document a local-only owner recovery procedure that requires host access and produces a new password/session secret. Approval-key reset must invalidate all outstanding approval grants. Recovery must not silently recreate public registration.
