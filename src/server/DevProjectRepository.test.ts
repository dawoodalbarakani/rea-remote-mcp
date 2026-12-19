import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { SqliteStore } from "../remote-platform/storage/sqliteStore.js";
import { DevProjectRepository } from "../remote-platform/projects/projectRepository.js";

const directories: string[] = [];
afterEach(async () => {
  await Promise.all(directories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

it("registers and lists Development projects without exposing workspace paths", async () => {
  const directory = await mkdtemp(join(tmpdir(), "rea-dev-projects-"));
  directories.push(directory);
  const store = await SqliteStore.open({ filename: join(directory, "runtime.sqlite") });
  try {
    store.database.prepare(
      "INSERT INTO owner(id, username, password_hash, created_at, password_changed_at) VALUES ('owner', 'owner', 'test-hash', ?, ?)",
    ).run(new Date().toISOString(), new Date().toISOString());
    const projects = new DevProjectRepository(store);
    const created = projects.register({
      displayName: "Momken Runtime",
      githubOwner: "momkencom",
      githubRepo: "momken-runtime",
      defaultBranch: "main",
    });
    expect(created).toMatchObject({
      displayName: "Momken Runtime",
      githubOwner: "momkencom",
      githubRepo: "momken-runtime",
      defaultBranch: "main",
    });
    expect(projects.get(created.id)).toEqual(created);
    expect(projects.list()).toEqual([created]);
    expect(projects.register({
      displayName: "Renamed Runtime",
      githubOwner: "momkencom",
      githubRepo: "momken-runtime",
      defaultBranch: "main",
    })).toEqual(created);
  } finally {
    store.close();
  }
});

it("rejects invalid GitHub identities and branch traversal", async () => {
  const directory = await mkdtemp(join(tmpdir(), "rea-dev-projects-"));
  directories.push(directory);
  const store = await SqliteStore.open({ filename: join(directory, "runtime.sqlite") });
  try {
    store.database.prepare(
      "INSERT INTO owner(id, username, password_hash, created_at, password_changed_at) VALUES ('owner', 'owner', 'test-hash', ?, ?)",
    ).run(new Date().toISOString(), new Date().toISOString());
    const projects = new DevProjectRepository(store);
    expect(() => projects.register({
      displayName: "Bad",
      githubOwner: "owner/../../etc",
      githubRepo: "repo",
      defaultBranch: "main",
    })).toThrow("Invalid GitHub owner");
    expect(() => projects.register({
      displayName: "Bad",
      githubOwner: "owner",
      githubRepo: "repo",
      defaultBranch: "../main",
    })).toThrow("Invalid default branch");
  } finally {
    store.close();
  }
});
