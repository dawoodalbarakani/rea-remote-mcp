import { z } from "zod";
import type { EvidenceMcpServer } from "../../server/EvidenceMcpServer.js";
import type { DevProjectRepository } from "./projectRepository.js";
import type { DevWorkspaceService } from "./workspaceService.js";

const textResult = (value: unknown) => ({
  content: [{ type: "text" as const, text: JSON.stringify(value, null, 2) }],
});

export const registerProjectTools = (
  server: EvidenceMcpServer,
  projects: DevProjectRepository,
  workspace: DevWorkspaceService,
): void => {
  server.registerTool("dev_project_list", {
    title: "List Development Projects",
    description: "List owner-registered GitHub projects available to the Development coding agent. Does not reveal host filesystem paths or credentials.",
    inputSchema: z.object({ limit: z.number().int().min(1).max(100).optional() }),
    requiredOAuthScopes: ["dev:read"],
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  }, ({ limit }) => textResult({ projects: projects.list(limit ?? 50) }));

  server.registerTool("dev_project_register", {
    title: "Register Development Project",
    description: "Register a GitHub repository in the owner's Development workspace allowlist. Only github.com owner/repository identities are accepted; no arbitrary host path or URL is accepted.",
    inputSchema: z.object({
      displayName: z.string().trim().min(1).max(80),
      githubOwner: z.string().trim().min(1).max(39),
      githubRepo: z.string().trim().min(1).max(100),
      defaultBranch: z.string().trim().min(1).max(160),
    }),
    requiredOAuthScopes: ["dev:write"],
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  }, (input) => textResult({ project: projects.register(input) }));

  server.registerTool("dev_project_sync", {
    title: "Sync Development Project",
    description: "Clone or fast-forward the registered public GitHub repository into its isolated Development workspace. Private repository authentication is not configured yet.",
    inputSchema: z.object({ projectId: z.string().uuid() }),
    requiredOAuthScopes: ["dev:execute"],
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  }, async ({ projectId }) => {
    const project = projects.get(projectId);
    return textResult({ projectId, result: await workspace.sync(project) });
  });

  server.registerTool("dev_workspace_tree", {
    title: "Inspect Development Workspace",
    description: "List bounded file and directory entries for a registered project workspace. Symbolic links and generated dependency/cache directories are omitted.",
    inputSchema: z.object({ projectId: z.string().uuid(), limit: z.number().int().min(1).max(1000).optional() }),
    requiredOAuthScopes: ["dev:read"],
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  }, async ({ projectId, limit }) => textResult({ projectId, entries: await workspace.tree(projects.get(projectId), limit ?? 500) }));

  server.registerTool("dev_file_read", {
    title: "Read Development File",
    description: "Read a UTF-8 file up to 1 MiB from a registered project workspace. Absolute paths, traversal, and symbolic links are rejected.",
    inputSchema: z.object({ projectId: z.string().uuid(), path: z.string().min(1).max(512) }),
    requiredOAuthScopes: ["dev:read"],
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  }, async ({ projectId, path }) => textResult({ projectId, path, ...(await workspace.readFile(projects.get(projectId), path)) }));

  server.registerTool("dev_file_write", {
    title: "Write Development File",
    description: "Create or replace a UTF-8 file up to 1 MiB inside a registered Development workspace. Existing files are backed up; absolute paths, traversal, and symbolic links are rejected.",
    inputSchema: z.object({ projectId: z.string().uuid(), path: z.string().min(1).max(512), content: z.string().max(1024 * 1024) }),
    requiredOAuthScopes: ["dev:write"],
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  }, async ({ projectId, path, content }) => textResult({ projectId, path, ...(await workspace.writeFile(projects.get(projectId), path, content)) }));

  server.registerTool("dev_command_run", {
    title: "Run Development Command",
    description: "Run an allowlisted development command as an unprivileged workspace user. Commands use argv (never a shell string), have bounded timeout/output, and receive a minimal environment without control-plane credentials. Docker, shell interpreters, sudo, and arbitrary host commands are not allowed.",
    inputSchema: z.object({
      projectId: z.string().uuid(),
      argv: z.array(z.string().min(1).max(4096)).min(1).max(64),
      cwd: z.string().default("."),
      timeoutMs: z.number().int().min(1000).max(15 * 60 * 1000).optional(),
    }),
    requiredOAuthScopes: ["dev:execute"],
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  }, async ({ projectId, argv, cwd, timeoutMs }) => textResult(await workspace.run(projects.get(projectId), argv, cwd, timeoutMs ?? 120_000)));

  server.registerTool("dev_git_status", {
    title: "Development Git Status",
    description: "Return Git status for a registered project workspace.",
    inputSchema: z.object({ projectId: z.string().uuid() }),
    requiredOAuthScopes: ["dev:read"],
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  }, async ({ projectId }) => textResult(await workspace.run(projects.get(projectId), ["git", "status", "--short", "--branch"])));

  server.registerTool("dev_git_diff", {
    title: "Development Git Diff",
    description: "Return a bounded diff summary and working-tree diff for a registered project workspace.",
    inputSchema: z.object({ projectId: z.string().uuid(), statOnly: z.boolean().optional() }),
    requiredOAuthScopes: ["dev:read"],
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  }, async ({ projectId, statOnly }) => textResult(await workspace.run(projects.get(projectId), statOnly ? ["git", "diff", "--stat"] : ["git", "diff", "--no-ext-diff"])));
};
