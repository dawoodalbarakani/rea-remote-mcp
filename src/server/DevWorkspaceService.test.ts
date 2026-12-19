import { mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { DevWorkspaceService } from "../remote-platform/projects/workspaceService.js";
import type { DevProject } from "../remote-platform/projects/projectRepository.js";

const directories: string[] = [];
afterEach(async () => {
  await Promise.all(directories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

const currentIdentity = () => ({
  uid: process.getuid?.() ?? 0,
  gid: process.getgid?.() ?? 0,
});

const project: DevProject = {
  id: "5c25f2f5-9aef-4c95-bf9d-8d7d4d1d27b1",
  displayName: "Test Project",
  githubOwner: "momkencom",
  githubRepo: "test-project",
  defaultBranch: "main",
  createdAt: "2026-01-01T00:00:00.000Z",
};

it("reads and atomically writes only regular files inside a project workspace", async () => {
  const directory = await mkdtemp(join(tmpdir(), "rea-dev-workspace-"));
  directories.push(directory);
  const service = new DevWorkspaceService(join(directory, "workspaces"), currentIdentity());
  await service.ensureWorkspace(project);
  const write = await service.writeFile(project, "src/index.ts", "export const ready = true;\n");
  expect(write.byteLength).toBeGreaterThan(0);
  expect(write.backupId).toBeUndefined();
  expect(await service.readFile(project, "src/index.ts")).toMatchObject({
    content: "export const ready = true;\n",
  });
  const update = await service.writeFile(project, "src/index.ts", "export const ready = false;\n");
  expect(update.backupId).toEqual(expect.any(String));
  expect((await service.readFile(project, "src/index.ts")).content).toContain("false");
  await expect(service.readFile(project, "../outside.txt")).rejects.toThrow("unsafe segment");
});

it("does not follow symbolic links when reading or writing project files", async () => {
  const directory = await mkdtemp(join(tmpdir(), "rea-dev-workspace-"));
  directories.push(directory);
  const service = new DevWorkspaceService(join(directory, "workspaces"), currentIdentity());
  const workspace = await service.ensureWorkspace(project);
  const outside = join(directory, "outside");
  await writeFile(outside, "private");
  await symlink(directory, join(workspace, "escape"));
  await expect(service.readFile(project, "escape/outside")).rejects.toThrow("symbolic links");
  await expect(service.writeFile(project, "escape/changed", "no")).rejects.toThrow("real directories");
});

it("runs allowlisted commands as the configured unprivileged workspace identity", async () => {
  const directory = await mkdtemp(join(tmpdir(), "rea-dev-workspace-"));
  directories.push(directory);
  const service = new DevWorkspaceService(join(directory, "workspaces"), currentIdentity());
  await service.ensureWorkspace(project);
  const result = await service.run(project, ["node", "--version"]);
  expect(result.exitCode).toBe(0);
  expect(result.stdout).toMatch(/^v\d+/u);
  await expect(service.run(project, ["sh", "-c", "id"])).rejects.toThrow("Command is not allowed");
});
