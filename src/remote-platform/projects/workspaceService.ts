import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { copyFile, chmod, chown, lstat, mkdir, readFile, readdir, rename, writeFile } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import type { DevProject } from "./projectRepository.js";

const WORKSPACE_UID = 65534;
const WORKSPACE_GID = 65534;
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_COMMAND_OUTPUT_BYTES = 64 * 1024;
const MAX_COMMAND_TIMEOUT_MS = 15 * 60 * 1000;
const ALLOWED_COMMANDS = new Set(["npm", "npx", "node", "git", "python3", "make", "pnpm", "yarn"]);
const OMIT_TREE_NAMES = new Set([".git", "node_modules", ".cache", ".home", ".tmp"]);

const safeRelativePath = (value: string): string => {
  if (!value || value.includes("\\") || value.includes("\0") || isAbsolute(value))
    throw new Error("Workspace path must be a non-empty relative POSIX path");
  const parts = value.split("/");
  if (parts.some((part) => part === ".." || part === "." || part === ""))
    throw new Error("Workspace path contains an unsafe segment");
  return parts.join(sep);
};

const isWithin = (root: string, target: string): boolean => {
  const rel = relative(root, target);
  return rel === "" || (!rel.startsWith(".." + sep) && rel !== ".." && !isAbsolute(rel));
};

export interface WorkspaceCommandResult {
  readonly command: readonly string[];
  readonly cwd: string;
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly truncated: boolean;
  readonly durationMs: number;
}

export class DevWorkspaceService {
  readonly #root: string;
  readonly #backupRoot: string;
  readonly #uid: number;
  readonly #gid: number;

  constructor(
    rootDirectory = "/tmp/rea-dev-workspaces",
    identity: { readonly uid?: number; readonly gid?: number } = {},
  ) {
    this.#root = resolve(rootDirectory);
    this.#backupRoot = join(dirname(this.#root), "rea-dev-workspace-backups");
    this.#uid = identity.uid ?? WORKSPACE_UID;
    this.#gid = identity.gid ?? WORKSPACE_GID;
  }

  async initialize(): Promise<void> {
    await mkdir(this.#root, { recursive: true, mode: 0o711 });
    const root = await lstat(this.#root);
    if (!root.isDirectory() || root.isSymbolicLink())
      throw new Error("Workspace root must be a real directory");
    await chmod(this.#root, 0o711);
    await mkdir(this.#backupRoot, { recursive: true, mode: 0o700 });
    await chmod(this.#backupRoot, 0o700);
  }

  workspacePath(project: DevProject): string {
    const path = resolve(this.#root, project.id);
    if (!isWithin(this.#root, path) || path === this.#root)
      throw new Error("Invalid project workspace identity");
    return path;
  }

  async ensureWorkspace(project: DevProject): Promise<string> {
    await this.initialize();
    const path = this.workspacePath(project);
    try {
      const existing = await lstat(path);
      if (!existing.isDirectory() || existing.isSymbolicLink())
        throw new Error("Project workspace is not a real directory");
    } catch (error) {
      if (!(error instanceof Error && "code" in error && error.code === "ENOENT")) throw error;
      await mkdir(path, { recursive: false, mode: 0o700 });
      await chown(path, this.#uid, this.#gid);
    }
    return path;
  }

  async tree(project: DevProject, maxEntries = 500): Promise<readonly { path: string; type: "file" | "directory" }[]> {
    const root = await this.ensureWorkspace(project);
    const results: { path: string; type: "file" | "directory" }[] = [];
    const visit = async (directory: string, prefix: string): Promise<void> => {
      if (results.length >= maxEntries) return;
      const entries = await readdir(directory, { withFileTypes: true });
      for (const entry of entries) {
        if (results.length >= maxEntries) break;
        if (OMIT_TREE_NAMES.has(entry.name)) continue;
        const rel = prefix ? prefix + "/" + entry.name : entry.name;
        if (entry.isSymbolicLink()) continue;
        if (entry.isDirectory()) {
          results.push({ path: rel, type: "directory" });
          await visit(join(directory, entry.name), rel);
        } else if (entry.isFile()) results.push({ path: rel, type: "file" });
      }
    };
    await visit(root, "");
    return results;
  }

  async readFile(project: DevProject, relativePath: string): Promise<{ content: string; byteLength: number }> {
    const file = await this.#resolveExistingFile(project, relativePath);
    const info = await lstat(file);
    if (!info.isFile() || info.isSymbolicLink()) throw new Error("Workspace target must be a regular file");
    if (info.size > MAX_FILE_BYTES) throw new Error("Workspace file exceeds the 1 MiB read limit");
    const content = await readFile(file, "utf8");
    return { content, byteLength: info.size };
  }

  async writeFile(project: DevProject, relativePath: string, content: string): Promise<{ backupId?: string; byteLength: number }> {
    if (Buffer.byteLength(content, "utf8") > MAX_FILE_BYTES)
      throw new Error("Workspace file exceeds the 1 MiB write limit");
    const root = await this.ensureWorkspace(project);
    const safe = safeRelativePath(relativePath);
    const target = resolve(root, safe);
    if (!isWithin(root, target) || target === root) throw new Error("Workspace path escapes project root");
    await this.#ensureSafeParents(root, dirname(target));
    let backupId: string | undefined;
    try {
      const existing = await lstat(target);
      if (existing.isSymbolicLink() || !existing.isFile())
        throw new Error("Workspace target must be a regular file");
      backupId = randomUUID();
      const projectBackup = join(this.#backupRoot, project.id);
      await mkdir(projectBackup, { recursive: true, mode: 0o700 });
      await chmod(projectBackup, 0o700);
      await copyFile(target, join(projectBackup, backupId + ".bak"));
      await chmod(join(projectBackup, backupId + ".bak"), 0o600);
    } catch (error) {
      if (!(error instanceof Error && "code" in error && error.code === "ENOENT")) throw error;
    }
    const temporary = join(dirname(target), ".rea-write-" + randomUUID() + ".tmp");
    await writeFile(temporary, content, { encoding: "utf8", mode: 0o600, flag: "wx" });
    await chown(temporary, this.#uid, this.#gid);
    await rename(temporary, target);
    return { ...(backupId ? { backupId } : {}), byteLength: Buffer.byteLength(content, "utf8") };
  }

  async sync(project: DevProject): Promise<WorkspaceCommandResult> {
    const cwd = await this.ensureWorkspace(project);
    const entries = await readdir(cwd);
    if (!entries.includes(".git")) {
      if (entries.length > 0) throw new Error("Workspace is not empty and is not a Git repository");
      const cloneUrl = "https://github.com/" + project.githubOwner + "/" + project.githubRepo + ".git";
      return this.run(project, ["git", "clone", "--depth", "1", "--branch", project.defaultBranch, cloneUrl, "."]);
    }
    await this.run(project, ["git", "fetch", "--prune", "origin", project.defaultBranch]);
    return this.run(project, ["git", "pull", "--ff-only", "origin", project.defaultBranch]);
  }

  async run(project: DevProject, command: readonly string[], cwdRelative = ".", timeoutMs = 120_000): Promise<WorkspaceCommandResult> {
    if (command.length < 1 || command.length > 64 || command.some((part) => typeof part !== "string" || part.length > 4096))
      throw new Error("Command must contain 1-64 bounded arguments");
    const executable = command[0] ?? "";
    if (!ALLOWED_COMMANDS.has(executable)) throw new Error("Command is not allowed: " + executable);
    const boundedTimeout = Math.max(1_000, Math.min(Math.trunc(timeoutMs), MAX_COMMAND_TIMEOUT_MS));
    const root = await this.ensureWorkspace(project);
    const cwd = cwdRelative === "." ? root : await this.#resolveExistingDirectory(project, cwdRelative);
    const home = join(root, ".home");
    const temp = join(root, ".tmp");
    const cache = join(root, ".cache", "npm");
    for (const directory of [home, temp, cache]) {
      await mkdir(directory, { recursive: true, mode: 0o700 });
      await chown(directory, this.#uid, this.#gid);
    }
    const path = dirname(process.execPath) + ":" + join(root, "node_modules", ".bin") + ":/usr/local/bin:/usr/bin:/bin";
    const env = {
      PATH: path,
      HOME: home,
      TMPDIR: temp,
      CI: "true",
      NODE_ENV: "test",
      GIT_TERMINAL_PROMPT: "0",
      NPM_CONFIG_CACHE: cache,
      NPM_CONFIG_AUDIT: "false",
      NPM_CONFIG_FUND: "false",
      NPM_CONFIG_UPDATE_NOTIFIER: "false",
    };
    const started = Date.now();
    return await new Promise((resolvePromise, rejectPromise) => {
      const child = spawn(executable, command.slice(1), {
        cwd, env, uid: this.#uid, gid: this.#gid, detached: true,
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      let outputBytes = 0;
      let truncated = false;
      let timedOut = false;
      let settled = false;
      let forceKillTimer: ReturnType<typeof setTimeout> | undefined;
      const append = (target: "stdout" | "stderr", chunk: Buffer): void => {
        if (outputBytes >= MAX_COMMAND_OUTPUT_BYTES) { truncated = true; return; }
        const remaining = MAX_COMMAND_OUTPUT_BYTES - outputBytes;
        const selected = chunk.subarray(0, remaining).toString("utf8");
        outputBytes += Buffer.byteLength(selected, "utf8");
        if (target === "stdout") stdout += selected;
        else stderr += selected;
        if (selected.length < chunk.length) truncated = true;
      };
      const terminate = (): void => {
        if (child.pid === undefined) return;
        try { process.kill(-child.pid, "SIGTERM"); } catch { child.kill("SIGTERM"); }
      };
      const timer = setTimeout(() => {
        timedOut = true;
        truncated = true;
        stderr += "\n[command timed out]";
        terminate();
        forceKillTimer = setTimeout(() => {
          if (child.pid === undefined) return;
          try { process.kill(-child.pid, "SIGKILL"); } catch { child.kill("SIGKILL"); }
        }, 2_000);
      }, boundedTimeout);
      child.stdout.on("data", (chunk: Buffer) => append("stdout", chunk));
      child.stderr.on("data", (chunk: Buffer) => append("stderr", chunk));
      child.once("error", (error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (forceKillTimer !== undefined) clearTimeout(forceKillTimer);
        rejectPromise(error);
      });
      child.once("close", (code) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (forceKillTimer !== undefined) clearTimeout(forceKillTimer);
        resolvePromise({
          command, cwd: relative(root, cwd) || ".",
          exitCode: timedOut ? 124 : (code ?? 1),
          stdout, stderr, truncated, durationMs: Date.now() - started,
        });
      });
    });
  }

  async #resolveExistingFile(project: DevProject, relativePath: string): Promise<string> {
    const root = await this.ensureWorkspace(project);
    const safe = safeRelativePath(relativePath);
    const target = resolve(root, safe);
    if (!isWithin(root, target) || target === root) throw new Error("Workspace path escapes project root");
    await this.#assertNoSymlink(root, target);
    return target;
  }

  async #resolveExistingDirectory(project: DevProject, relativePath: string): Promise<string> {
    const root = await this.ensureWorkspace(project);
    const safe = safeRelativePath(relativePath);
    const target = resolve(root, safe);
    if (!isWithin(root, target) || target === root) throw new Error("Workspace path escapes project root");
    await this.#assertNoSymlink(root, target);
    const info = await lstat(target);
    if (!info.isDirectory()) throw new Error("Workspace working directory must be a directory");
    return target;
  }

  async #assertNoSymlink(root: string, target: string): Promise<void> {
    const rel = relative(root, target);
    let current = root;
    for (const segment of rel.split(sep).filter(Boolean)) {
      current = join(current, segment);
      const info = await lstat(current);
      if (info.isSymbolicLink()) throw new Error("Workspace paths may not traverse symbolic links");
    }
  }

  async #ensureSafeParents(root: string, parent: string): Promise<void> {
    if (!isWithin(root, parent)) throw new Error("Workspace parent escapes project root");
    const rel = relative(root, parent);
    let current = root;
    for (const segment of rel.split(sep).filter(Boolean)) {
      current = join(current, segment);
      try {
        const info = await lstat(current);
        if (info.isSymbolicLink() || !info.isDirectory())
          throw new Error("Workspace parent path must contain only real directories");
      } catch (error) {
        if (!(error instanceof Error && "code" in error && error.code === "ENOENT")) throw error;
        await mkdir(current, { mode: 0o700 });
        await chown(current, this.#uid, this.#gid);
      }
    }
  }
}
