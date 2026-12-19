import { randomUUID } from "node:crypto";
import type { SqliteStore } from "../storage/sqliteStore.js";

export interface DevProject {
  readonly id: string;
  readonly displayName: string;
  readonly githubOwner: string;
  readonly githubRepo: string;
  readonly defaultBranch: string;
  readonly createdAt: string;
}

interface DevProjectRow {
  id: string;
  display_name: string;
  github_owner: string;
  github_repo: string;
  default_branch: string;
  created_at: string;
}

const toProject = (row: DevProjectRow): DevProject => ({
  id: row.id,
  displayName: row.display_name,
  githubOwner: row.github_owner,
  githubRepo: row.github_repo,
  defaultBranch: row.default_branch,
  createdAt: row.created_at,
});

const validName = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}$/u;
const validOwner = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/u;
const validRepo = /^[A-Za-z0-9_.-]{1,100}$/u;
const validBranch = /^(?!\/)(?!.*(?:\.\.|\\|\s|\.$|\.lock$))[A-Za-z0-9._/-]{1,160}$/u;

export class DevProjectRepository {
  constructor(private readonly store: SqliteStore) {}

  register(input: {
    readonly displayName: string;
    readonly githubOwner: string;
    readonly githubRepo: string;
    readonly defaultBranch: string;
  }): DevProject {
    const displayName = input.displayName.trim();
    const githubOwner = input.githubOwner.trim();
    const githubRepo = input.githubRepo.trim();
    const defaultBranch = input.defaultBranch.trim();
    if (!validName.test(displayName)) throw new Error("Invalid project display name");
    if (!validOwner.test(githubOwner)) throw new Error("Invalid GitHub owner");
    if (!validRepo.test(githubRepo) || githubRepo === "." || githubRepo === "..")
      throw new Error("Invalid GitHub repository name");
    if (!validBranch.test(defaultBranch)) throw new Error("Invalid default branch");

    return this.store.transaction(() => {
      const existing = this.store.database.prepare(
        "SELECT * FROM dev_projects WHERE owner_id = 'owner' AND github_owner = ? AND github_repo = ?",
      ).get(githubOwner, githubRepo) as DevProjectRow | undefined;
      if (existing) return toProject(existing);
      const project: DevProject = {
        id: randomUUID(),
        displayName,
        githubOwner,
        githubRepo,
        defaultBranch,
        createdAt: new Date().toISOString(),
      };
      this.store.database.prepare(
        "INSERT INTO dev_projects(id, owner_id, display_name, github_owner, github_repo, default_branch, created_at) VALUES (?, 'owner', ?, ?, ?, ?, ?)",
      ).run(project.id, project.displayName, project.githubOwner, project.githubRepo, project.defaultBranch, project.createdAt);
      this.store.audit({
        actor: "owner",
        eventType: "dev_project.registered",
        subjectId: project.id,
        details: { githubOwner, githubRepo, defaultBranch },
      });
      return project;
    });
  }

  get(id: string): DevProject {
    const row = this.store.database.prepare(
      "SELECT * FROM dev_projects WHERE id = ? AND owner_id = 'owner'",
    ).get(id) as DevProjectRow | undefined;
    if (!row) throw new Error("Development project not found");
    return toProject(row);
  }

  list(limit = 50): readonly DevProject[] {
    const bounded = Math.max(1, Math.min(Math.trunc(limit), 100));
    const rows = this.store.database.prepare(
      "SELECT * FROM dev_projects WHERE owner_id = 'owner' ORDER BY created_at DESC LIMIT ?",
    ).all(bounded) as unknown as DevProjectRow[];
    return rows.map(toProject);
  }
}
