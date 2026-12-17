import { createHash, randomBytes } from "node:crypto";
import type { SqliteStore } from "../storage/sqliteStore.js";

const tokenHash = (token: string): string =>
  createHash("sha256").update(token, "utf8").digest("hex");

export interface OwnerSession {
  readonly token: string;
  readonly expiresAt: string;
}

export class OwnerSessionService {
  constructor(
    private readonly store: SqliteStore,
    private readonly lifetimeMs = 8 * 60 * 60 * 1000,
  ) {}

  create(): OwnerSession {
    const owner = this.store.database
      .prepare("SELECT 1 AS configured FROM owner WHERE id = 'owner'")
      .get();
    if (!owner) throw new Error("Initial owner setup is required");

    const token = randomBytes(32).toString("base64url");
    const hash = tokenHash(token);
    const now = new Date();
    const expiresAt = new Date(now.getTime() + this.lifetimeMs).toISOString();
    this.store.database
      .prepare("INSERT INTO auth_sessions(id_hash, owner_id, created_at, last_seen_at, expires_at) VALUES (?, 'owner', ?, ?, ?)")
      .run(hash, now.toISOString(), now.toISOString(), expiresAt);
    this.store.audit({ actor: "owner", eventType: "owner.session_created" });
    return { token, expiresAt };
  }

  authenticate(token: string): boolean {
    if (!/^[A-Za-z0-9_-]{40,60}$/u.test(token)) return false;
    const hash = tokenHash(token);
    const now = new Date().toISOString();
    const row = this.store.database
      .prepare("SELECT id_hash FROM auth_sessions WHERE id_hash = ? AND owner_id = 'owner' AND revoked_at IS NULL AND expires_at > ?")
      .get(hash, now) as { id_hash: string } | undefined;
    if (!row) return false;
    this.store.database
      .prepare("UPDATE auth_sessions SET last_seen_at = ? WHERE id_hash = ? AND revoked_at IS NULL")
      .run(now, hash);
    return true;
  }

  revoke(token: string): void {
    if (!/^[A-Za-z0-9_-]{40,60}$/u.test(token)) return;
    this.store.database
      .prepare("UPDATE auth_sessions SET revoked_at = ? WHERE id_hash = ? AND revoked_at IS NULL")
      .run(new Date().toISOString(), tokenHash(token));
    this.store.audit({ actor: "owner", eventType: "owner.session_revoked" });
  }

  revokeAll(): void {
    this.store.database
      .prepare("UPDATE auth_sessions SET revoked_at = ? WHERE owner_id = 'owner' AND revoked_at IS NULL")
      .run(new Date().toISOString());
    this.store.audit({ actor: "owner", eventType: "owner.sessions_revoked_all" });
  }

  pruneExpired(): number {
    const result = this.store.database
      .prepare("DELETE FROM auth_sessions WHERE expires_at <= ? OR revoked_at IS NOT NULL")
      .run(new Date().toISOString());
    return Number(result.changes);
  }
}
