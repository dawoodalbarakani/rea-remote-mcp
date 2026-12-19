# Autonomous Development Coding Agent

Status: implementation plan for `feature/autonomous-dev-coding-agent`.

## Goal

Turn the existing single-owner REA Remote Platform into a ChatGPT-operated coding and DevOps agent for explicitly registered Momken Development projects. ChatGPT remains the reasoning model and MCP client. The server provides authenticated tools, project workspaces, execution isolation, audit records, and Development-only deployment adapters. No model API key is required. REA reverse-engineering tools remain intact.

## Verified baseline

- Development Coolify application: `rea-remote-mcp`, `https://rea.dev.momken.com`.
- Running image commit: `957c7173d789d9dc48e29a5af7ec34c9be918b4a`, branch `feature/remote-mcp-platform`.
- Persistent volume: `/var/lib/rea`; app runtime is Node.js 24.22.1.
- Git and a general-purpose shell toolchain are not on the current app image PATH.
- OAuth discovery and public MCP endpoint respond over HTTPS; a real ChatGPT connector authorization session is not verified.
- Existing jobs/storage/OAuth primitives exist, but a coding executor, project registry, GitHub workflow, and Development deployment adapter are incomplete.
- The VPS is shared by multiple Development applications; it is not an unrestricted workspace.

## Trust model

1. ChatGPT is the reasoning model and MCP client; no OpenAI API key is needed by the server.
2. The control plane authenticates the owner, enforces scopes, stores jobs, and audits operations.
3. Project commands run as an unprivileged identity with a minimal environment, inside registered workspaces.
4. GitHub remains the source of truth. Use feature branches; never force-push the default branch.
5. Coolify deployment is restricted to registered Development resource IDs/domains. Production is never discoverable or targetable.

Keep the single-owner model. Project registration is an owner operation; MCP callers cannot expand the allowlist by guessing paths or hostnames.

## OAuth scopes

- `dev:read`: list projects, inspect files and Git status.
- `dev:write`: edit files within registered workspaces.
- `dev:execute`: run bounded project commands and tests.
- `dev:deploy`: deploy only a registered Development Coolify resource.

Authorization and advertised security metadata are per-tool. Read-only tokens cannot write, execute, or deploy.

## Initial MCP tools

- `dev_project_list`, `dev_project_register`, `dev_project_sync`
- `dev_workspace_tree`, `dev_file_read`, `dev_file_write`
- `dev_git_status`, `dev_git_diff`, `dev_command_run`

Avoid generic host shell, arbitrary Docker commands, arbitrary Coolify API paths, and arbitrary filesystem paths.

## Isolation requirements

- Commands run as non-root UID/GID with a minimal environment; no inherited application environment.
- The executor receives no OAuth secrets, owner credentials, GitHub credentials, or Coolify tokens.
- Use argv arrays, bounded runtime/output, and an executable allowlist.
- Never mount Docker socket, host root, `/root`, `/etc`, or Coolify internal data into project execution.
- Treat repository scripts and dependencies as untrusted code.

## Autonomous workflow

Inspect project -> create/select feature branch -> edit files -> run tests/lint/type checks/build -> inspect diff -> commit/push feature branch -> deploy only the registered Development resource -> verify health -> record result.

Routine work inside a registered Development project should not require repeated confirmation. New project registration, credential changes, Production access, destructive data operations, host-wide changes, and security-policy changes remain protected.

## Delivery phases

- P0: project registry, workspace path validation, per-tool OAuth scopes, read-only tools.
- P1: atomic file writes, unprivileged command executor, bounded resources, cancellation and security tests.
- P2: GitHub App or narrowly scoped repository credential; private repo clone/push/PR.
- P3: verified Development Coolify resource mapping, deployment, health verification and rollback.
- P4: real ChatGPT OAuth/DCR/PKCE/MCP connector test, regression tests, container build and Development deployment.

## Implementation snapshot

Implemented on the feature branch:
- Per-tool OAuth scopes while preserving existing REA scopes.
- SQLite Development project registry.
- MCP tools for project registration/listing, public GitHub sync, workspace tree/read/write, bounded command execution, Git status and diff.
- Server-generated workspace IDs, traversal/symlink checks, backups, unprivileged command identity, minimal child environment, executable allowlist, 15-minute timeout and output cap.
- Railpack runtime package configuration for Git and Python tooling.

Known limitations before release:
- Workspace defaults to container-local `/tmp/rea-dev-workspaces`; a dedicated persistent workspace volume is still needed.
- GitHub sync supports public repositories only; private repository authentication is not implemented.
- Executor is an unprivileged process inside the control-plane container, not a separate sandbox container. It has no Docker socket and receives no control-plane secrets, but network egress and process isolation need further hardening.
- Coolify deployment tooling, Development resource allowlisting, durable background jobs, and real ChatGPT OAuth connection test are not complete.
