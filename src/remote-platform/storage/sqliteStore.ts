import { mkdir, chmod, lstat } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { REMOTE_PLATFORM_MIGRATIONS } from "./schema.js";

const AUDIT_SECRET_KEY = /token|password|secret|approval|authorization|cookie|credential|private.?key/iu;

const redactAuditValue = (value: unknown, depth = 0): unknown => {
  if (depth > 8) return "[TRUNCATED]";
  if (Array.isArray(value)) return value.slice(0, 100).map((item) => redactAuditValue(item, depth + 1));
  if (typeof value !== "object" || value === null) {
    if (typeof value === "string" && /^Bearer\s+/iu.test(value)) return "[REDACTED]";
    return value;
  }
  return Object.fromEntries(
    Object.entries(value as Record<string, unknown>).slice(0, 100).map(([key, item]) => [
      key,
      AUDIT_SECRET_KEY.test(key) ? "[REDACTED]" : redactAuditValue(item, depth + 1),
    ]),
  );
};

export interface SqliteStoreOptions {
  readonly filename: string;
  readonly busyTimeoutMs?: number;
}

export class SqliteStore {
  readonly #database: DatabaseSync;
  #closed = false;

  private constructor(database: DatabaseSync) {
    this.#database = database;
  }

  static async open(options: SqliteStoreOptions): Promise<SqliteStore> {
    const filename = resolve(options.filename);
    await mkdir(dirname(filename), { recursive: true, mode: 0o700 });
    const parentPath = dirname(filename);
    const parent = await lstat(parentPath);
    if (!parent.isDirectory() || parent.isSymbolicLink()) {
      throw new Error("SQLite parent path must be a real directory");
    }
    await chmod(parentPath, 0o700);
    try {
      const existing = await lstat(filename);
      if (existing.isSymbolicLink() || !existing.isFile()) {
        throw new Error("SQLite database path must be a regular file, not a symlink");
      }
    } catch (error) {
      if (!(error instanceof Error && "code" in error && error.code === "ENOENT")) {
        throw error;
      }
    }
    const database = new DatabaseSync(filename);
    const store = new SqliteStore(database);
    try {
      database.exec("PRAGMA foreign_keys = ON");
      database.exec("PRAGMA journal_mode = WAL");
      database.exec("PRAGMA synchronous = FULL");
      database.exec(`PRAGMA busy_timeout = ${Math.max(0, Math.min(options.busyTimeoutMs ?? 5000, 30000))}`);
      database.exec("PRAGMA trusted_schema = OFF");
      database.exec(`
        CREATE TABLE IF NOT EXISTS schema_migrations (
          version INTEGER PRIMARY KEY,
          applied_at TEXT NOT NULL
        )
      `);
      store.#migrate();
      await chmod(filename, 0o600);
      return store;
    } catch (error) {
      store.close();
      throw error;
    }
  }

  get database(): DatabaseSync {
    if (this.#closed) throw new Error("SQLite store is closed");
    return this.#database;
  }

  #migrate(): void {
    const current = this.#database
      .prepare("SELECT COALESCE(MAX(version), 0) AS version FROM schema_migrations")
      .get() as { version: number };
    for (const migration of REMOTE_PLATFORM_MIGRATIONS) {
      if (migration.version <= current.version) continue;
      this.#database.exec("BEGIN IMMEDIATE");
      try {
        this.#database.exec(migration.sql);
        this.#database
          .prepare("INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)")
          .run(migration.version, new Date().toISOString());
        this.#database.exec("COMMIT");
      } catch (error) {
        this.#database.exec("ROLLBACK");
        throw error;
      }
    }
  }

  transaction<T>(work: () => T): T {
    if (this.#closed) throw new Error("SQLite store is closed");
    this.#database.exec("BEGIN IMMEDIATE");
    try {
      const result = work();
      this.#database.exec("COMMIT");
      return result;
    } catch (error) {
      this.#database.exec("ROLLBACK");
      throw error;
    }
  }

  audit(input: {
    readonly actor: string;
    readonly eventType: string;
    readonly subjectId?: string;
    readonly details?: Readonly<Record<string, unknown>>;
  }): void {
    this.database
      .prepare(
        "INSERT INTO audit_events(id, actor, event_type, subject_id, details_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
      )
      .run(
        randomUUID(),
        input.actor,
        input.eventType,
        input.subjectId ?? null,
        JSON.stringify(redactAuditValue(input.details ?? {})),
        new Date().toISOString(),
      );
  }

  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    this.#database.close();
  }
}
