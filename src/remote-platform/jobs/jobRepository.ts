import { randomUUID } from "node:crypto";
import type { SqliteStore } from "../storage/sqliteStore.js";

export type RemoteJobStatus =
  | "queued"
  | "running"
  | "succeeded"
  | "failed"
  | "cancelled";

export interface RemoteJob {
  readonly id: string;
  readonly operation: string;
  readonly input: Readonly<Record<string, unknown>>;
  readonly status: RemoteJobStatus;
  readonly createdAt: string;
  readonly startedAt?: string;
  readonly finishedAt?: string;
  readonly errorCode?: string;
  readonly errorSummary?: string;
}

const redactErrorSummary = (value: string): string =>
  value
    .replace(/Bearer\s+[A-Za-z0-9._~-]+/giu, "Bearer [REDACTED]")
    .replace(
      /(password|token|secret|api[_-]?key|authorization)\s*[:=]\s*[^\s,;]+/giu,
      "$1=[REDACTED]",
    )
    .slice(0, 1000);

const toJob = (row: Record<string, unknown>): RemoteJob => ({
  id: String(row.id),
  operation: String(row.operation),
  input: JSON.parse(String(row.input_json)) as Record<string, unknown>,
  status: row.status as RemoteJobStatus,
  createdAt: String(row.created_at),
  ...(row.started_at ? { startedAt: String(row.started_at) } : {}),
  ...(row.finished_at ? { finishedAt: String(row.finished_at) } : {}),
  ...(row.error_code ? { errorCode: String(row.error_code) } : {}),
  ...(row.error_summary ? { errorSummary: String(row.error_summary) } : {}),
});

export class JobRepository {
  constructor(private readonly store: SqliteStore) {}

  create(input: {
    readonly operation: string;
    readonly parameters: Readonly<Record<string, unknown>>;
    readonly idempotencyKey?: string;
  }): RemoteJob {
    if (!/^[a-z][a-z0-9_.-]{1,95}$/u.test(input.operation)) {
      throw new Error("Invalid operation identifier");
    }
    if (
      input.idempotencyKey !== undefined &&
      (input.idempotencyKey.length === 0 || input.idempotencyKey.length > 128)
    ) {
      throw new Error("Idempotency key must contain 1-128 characters");
    }
    const serialized = JSON.stringify(input.parameters);
    if (Buffer.byteLength(serialized, "utf8") > 256 * 1024) {
      throw new Error("Job input exceeds the 256 KiB limit");
    }
    return this.store.transaction(() => {
      if (input.idempotencyKey !== undefined) {
        const existing = this.store.database
          .prepare(
            "SELECT id, operation, input_json FROM jobs WHERE owner_id = 'owner' AND idempotency_key = ?",
          )
          .get(input.idempotencyKey) as
          | {
              id: string;
              operation: string;
              input_json: string;
            }
          | undefined;
        if (existing) {
          if (
            existing.operation !== input.operation ||
            existing.input_json !== serialized
          ) {
            throw new Error(
              "Idempotency key was already used for a different job request",
            );
          }
          return this.get(existing.id);
        }
      }

      const now = new Date().toISOString();
      const id = randomUUID();
      this.store.database
        .prepare(
          "INSERT INTO jobs(id, owner_id, operation, input_json, status, idempotency_key, created_at) VALUES (?, 'owner', ?, ?, 'queued', ?, ?)",
        )
        .run(
          id,
          input.operation,
          serialized,
          input.idempotencyKey ?? null,
          now,
        );
      this.store.audit({
        actor: "owner",
        eventType: "job.created",
        subjectId: id,
        details: { operation: input.operation },
      });
      return this.get(id);
    });
  }

  claimNext(): RemoteJob | undefined {
    return this.store.transaction(() => {
      const row = this.store.database
        .prepare(
          "SELECT * FROM jobs WHERE status = 'queued' AND cancel_requested_at IS NULL ORDER BY created_at LIMIT 1",
        )
        .get() as Record<string, unknown> | undefined;
      if (!row) return undefined;
      const now = new Date().toISOString();
      const result = this.store.database
        .prepare(
          "UPDATE jobs SET status = 'running', started_at = ? WHERE id = ? AND status = 'queued' AND cancel_requested_at IS NULL",
        )
        .run(now, String(row.id));
      if (Number(result.changes) !== 1) return undefined;
      this.store.audit({
        actor: "worker",
        eventType: "job.started",
        subjectId: String(row.id),
      });
      return this.get(String(row.id));
    });
  }

  requestCancellation(id: string): void {
    this.store.transaction(() => {
      const row = this.store.database
        .prepare("SELECT status FROM jobs WHERE id = ?")
        .get(id) as { status: RemoteJobStatus } | undefined;
      if (!row || (row.status !== "queued" && row.status !== "running")) {
        throw new Error("Job not found or already finished");
      }
      const now = new Date().toISOString();
      if (row.status === "queued") {
        this.store.database
          .prepare(
            "UPDATE jobs SET status = 'cancelled', cancel_requested_at = ?, finished_at = ? WHERE id = ? AND status = 'queued'",
          )
          .run(now, now, id);
        this.store.audit({
          actor: "owner",
          eventType: "job.cancelled_before_start",
          subjectId: id,
        });
      } else {
        this.store.database
          .prepare(
            "UPDATE jobs SET cancel_requested_at = ? WHERE id = ? AND status = 'running'",
          )
          .run(now, id);
        this.store.audit({
          actor: "owner",
          eventType: "job.cancel_requested",
          subjectId: id,
        });
      }
    });
  }

  isCancellationRequested(id: string): boolean {
    const row = this.store.database
      .prepare("SELECT cancel_requested_at FROM jobs WHERE id = ?")
      .get(id) as { cancel_requested_at: string | null } | undefined;
    if (!row) throw new Error("Job not found");
    return row.cancel_requested_at !== null;
  }

  finish(
    id: string,
    outcome:
      | { readonly status: "succeeded" }
      | {
          readonly status: "failed";
          readonly errorCode: string;
          readonly errorSummary: string;
        }
      | { readonly status: "cancelled" },
  ): void {
    const finishedAt = new Date().toISOString();
    const result = this.store.database
      .prepare(
        "UPDATE jobs SET status = ?, finished_at = ?, error_code = ?, error_summary = ? WHERE id = ? AND status = 'running'",
      )
      .run(
        outcome.status,
        finishedAt,
        outcome.status === "failed" ? outcome.errorCode : null,
        outcome.status === "failed"
          ? redactErrorSummary(outcome.errorSummary)
          : null,
        id,
      );
    if (Number(result.changes) !== 1) throw new Error("Job is not running");
    this.store.audit({
      actor: "worker",
      eventType: `job.${outcome.status}`,
      subjectId: id,
    });
  }

  get(id: string): RemoteJob {
    const row = this.store.database
      .prepare("SELECT * FROM jobs WHERE id = ?")
      .get(id) as Record<string, unknown> | undefined;
    if (!row) throw new Error("Job not found");
    return toJob(row);
  }

  list(limit = 50): readonly RemoteJob[] {
    const bounded = Math.max(1, Math.min(Math.trunc(limit), 100));
    const rows = this.store.database
      .prepare("SELECT * FROM jobs ORDER BY created_at DESC LIMIT ?")
      .all(bounded) as Record<string, unknown>[];
    return rows.map(toJob);
  }
}
