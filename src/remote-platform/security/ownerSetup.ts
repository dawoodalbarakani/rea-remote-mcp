import { createHash, randomBytes, randomInt, timingSafeEqual } from "node:crypto";
import type { SqliteStore } from "../storage/sqliteStore.js";

const USERNAME_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{2,31}$/u;

export interface PasswordHasher {
  hash(password: string): Promise<string>;
  verify(password: string, encodedHash: string): Promise<boolean>;
}

export interface Argon2idPort {
  hash(password: string): Promise<string>;
  verify(encodedHash: string, password: string): Promise<boolean>;
}

/** Adapter contract for the deployment's Argon2id implementation. */
export class Argon2idPasswordHasher implements PasswordHasher {
  constructor(private readonly argon2: Argon2idPort) {}

  hash(password: string): Promise<string> {
    return this.argon2.hash(password);
  }

  verify(password: string, encodedHash: string): Promise<boolean> {
    return this.argon2.verify(encodedHash, password);
  }
}

export class OwnerSetupService {
  constructor(
    private readonly store: SqliteStore,
    private readonly passwords: PasswordHasher,
  ) {}

  isConfigured(): boolean {
    return this.store.database
      .prepare("SELECT 1 AS configured FROM owner WHERE id = 'owner'")
      .get() !== undefined;
  }

  async createOwner(input: {
    readonly username: string;
    readonly password: string;
  }): Promise<void> {
    const username = input.username.trim();
    if (!USERNAME_PATTERN.test(username)) {
      throw new Error("Username must be 3-32 characters and use letters, digits, dot, underscore, or hyphen");
    }
    if (input.password.length < 14 || input.password.length > 256) {
      throw new Error("Password must be between 14 and 256 characters");
    }
    if (this.isConfigured()) {
      throw new Error("Initial owner setup has already been completed");
    }
    const passwordHash = await this.passwords.hash(input.password);
    const now = new Date().toISOString();
    this.store.transaction(() => {
      if (this.isConfigured()) {
        throw new Error("Initial owner setup has already been completed");
      }
      this.store.database
        .prepare("INSERT INTO owner(id, username, password_hash, created_at, password_changed_at) VALUES ('owner', ?, ?, ?, ?)")
        .run(username, passwordHash, now, now);
      this.store.audit({ actor: "system", eventType: "owner.initialized", subjectId: "owner" });
    });
  }

  async verifyCredentials(username: string, password: string): Promise<boolean> {
    if (password.length === 0 || password.length > 256) {
      await this.passwords.hash("invalid-credential-timing-equalizer");
      return false;
    }
    const row = this.store.database
      .prepare("SELECT username, password_hash FROM owner WHERE id = 'owner'")
      .get() as { username: string; password_hash: string } | undefined;
    if (!row || row.username !== username.trim()) {
      await this.passwords.hash("invalid-credential-timing-equalizer");
      return false;
    }
    return this.passwords.verify(password, row.password_hash);
  }
}

export interface ApprovalHasher {
  hash(value: string): Promise<string>;
  verify(value: string, encodedHash: string): Promise<boolean>;
}

/** Approval-key service requires an Argon2id-backed adapter supplied by composition. */
export class ApprovalKeyService {
  constructor(
    private readonly store: SqliteStore,
    private readonly hasher: ApprovalHasher,
    private readonly maxFailures = 5,
    private readonly lockoutMs = 15 * 60 * 1000,
  ) {}

  async setInitialKey(key: string): Promise<void> {
    this.#validate(key);
    const encoded = await this.hasher.hash(key);
    this.store.transaction(() => {
      if (this.store.database
        .prepare("SELECT 1 AS configured FROM approval_key WHERE id = 'active'")
        .get()) throw new Error("Approval Access Key is already configured");
      this.store.database
        .prepare("INSERT INTO approval_key(id, argon2id_hash, changed_at) VALUES ('active', ?, ?)")
        .run(encoded, new Date().toISOString());
      this.store.audit({ actor: "owner", eventType: "approval_key.created" });
    });
  }

  async verify(key: string): Promise<boolean> {
    const snapshot = this.store.database
      .prepare("SELECT argon2id_hash, locked_until FROM approval_key WHERE id = 'active'")
      .get() as { argon2id_hash: string; locked_until: string | null } | undefined;
    if (!snapshot) throw new Error("Approval Access Key is not configured");
    if (snapshot.locked_until && Date.parse(snapshot.locked_until) > Date.now()) return false;

    const validFormat = /^\\d{9}$/u.test(key);
    const verified = validFormat && await this.hasher.verify(key, snapshot.argon2id_hash);
    return this.store.transaction(() => {
      const current = this.store.database
        .prepare("SELECT argon2id_hash, failed_attempts, locked_until FROM approval_key WHERE id = 'active'")
        .get() as { argon2id_hash: string; failed_attempts: number; locked_until: string | null } | undefined;
      if (!current || current.argon2id_hash !== snapshot.argon2id_hash) return false;
      const now = Date.now();
      if (current.locked_until && Date.parse(current.locked_until) > now) return false;

      if (verified) {
        this.store.database
          .prepare("UPDATE approval_key SET failed_attempts = 0, locked_until = NULL WHERE id = 'active'")
          .run();
        this.store.audit({ actor: "owner", eventType: "approval_key.verified" });
        return true;
      }

      const failures = current.failed_attempts + 1;
      const lockedUntil = failures >= this.maxFailures
        ? new Date(now + this.lockoutMs).toISOString()
        : null;
      this.store.database
        .prepare("UPDATE approval_key SET failed_attempts = ?, locked_until = ? WHERE id = 'active'")
        .run(failures, lockedUntil);
      this.store.audit({
        actor: "owner",
        eventType: "approval_key.failed",
        details: { failures, locked: lockedUntil !== null },
      });
      return false;
    });
  }

  async createGrant(key: string, actionDigest: string): Promise<{
    readonly grantToken: string;
    readonly expiresAt: string;
  }> {
    if (!/^[a-f0-9]{64}$/u.test(actionDigest)) {
      throw new Error("Action digest must be a SHA-256 hex string");
    }
    const snapshot = this.store.database
      .prepare("SELECT argon2id_hash FROM approval_key WHERE id = 'active'")
      .get() as { argon2id_hash: string } | undefined;
    if (!snapshot || !(await this.verify(key))) {
      throw new Error("Approval Access Key is invalid or locked");
    }

    const grantToken = randomBytes(32).toString("base64url");
    const grantHash = createHash("sha256").update(grantToken, "utf8").digest("hex");
    const now = new Date();
    const expiresAt = new Date(now.getTime() + 5 * 60 * 1000).toISOString();
    this.store.transaction(() => {
      const current = this.store.database
        .prepare("SELECT argon2id_hash FROM approval_key WHERE id = 'active'")
        .get() as { argon2id_hash: string } | undefined;
      if (!current || current.argon2id_hash !== snapshot.argon2id_hash) {
        throw new Error("Approval Access Key changed while authorizing the action");
      }
      this.store.database
        .prepare("INSERT INTO approval_grants(grant_hash, action_digest, created_at, expires_at) VALUES (?, ?, ?, ?)")
        .run(grantHash, actionDigest, now.toISOString(), expiresAt);
      this.store.audit({
        actor: "owner",
        eventType: "approval_grant.created",
      });
    });
    return { grantToken, expiresAt };
  }

  consumeGrant(grantToken: string, actionDigest: string): void {
    if (!/^[A-Za-z0-9_-]{40,60}$/u.test(grantToken) || !/^[a-f0-9]{64}$/u.test(actionDigest)) {
      throw new Error("Approval grant is invalid");
    }
    const grantHash = createHash("sha256").update(grantToken, "utf8").digest("hex");
    this.store.transaction(() => {
      const row = this.store.database
        .prepare("SELECT action_digest, expires_at, consumed_at FROM approval_grants WHERE grant_hash = ?")
        .get(grantHash) as {
          action_digest: string;
          expires_at: string;
          consumed_at: string | null;
        } | undefined;
      if (!row || row.consumed_at || Date.parse(row.expires_at) <= Date.now()) {
        throw new Error("Approval grant is invalid, expired, or already consumed");
      }
      const expected = Buffer.from(row.action_digest, "hex");
      const actual = Buffer.from(actionDigest, "hex");
      if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) {
        throw new Error("Approval grant does not authorize this action");
      }
      const result = this.store.database
        .prepare("UPDATE approval_grants SET consumed_at = ? WHERE grant_hash = ? AND consumed_at IS NULL AND expires_at > ?")
        .run(new Date().toISOString(), grantHash, new Date().toISOString());
      if (Number(result.changes) !== 1) {
        throw new Error("Approval grant has already been consumed");
      }
      this.store.audit({ actor: "owner", eventType: "approval_grant.consumed" });
    });
  }

  async rotate(currentKey: string, nextKey: string): Promise<void> {
    this.#validate(nextKey);
    const snapshot = this.store.database
      .prepare("SELECT argon2id_hash FROM approval_key WHERE id = 'active'")
      .get() as { argon2id_hash: string } | undefined;
    const currentValid = await this.verify(currentKey);
    if (!snapshot || !currentValid) {
      throw new Error("Current Approval Access Key is invalid or locked");
    }
    const encoded = await this.hasher.hash(nextKey);
    this.store.transaction(() => {
      const current = this.store.database
        .prepare("SELECT argon2id_hash FROM approval_key WHERE id = 'active'")
        .get() as { argon2id_hash: string } | undefined;
      if (!current || current.argon2id_hash !== snapshot.argon2id_hash) {
        throw new Error("Approval Access Key changed while rotating");
      }
      this.store.database
        .prepare("UPDATE approval_key SET argon2id_hash = ?, changed_at = ?, failed_attempts = 0, locked_until = NULL WHERE id = 'active'")
        .run(encoded, new Date().toISOString());
      this.store.database.exec("DELETE FROM approval_grants");
      this.store.audit({ actor: "owner", eventType: "approval_key.rotated" });
    });
  }

  async #verifyWithinTransaction(key: string): Promise<boolean> {
    const row = this.store.database
      .prepare("SELECT argon2id_hash, failed_attempts, locked_until FROM approval_key WHERE id = 'active'")
      .get() as { argon2id_hash: string; failed_attempts: number; locked_until: string | null } | undefined;
    if (!row) throw new Error("Approval Access Key is not configured");
    const now = Date.now();
    if (row.locked_until && Date.parse(row.locked_until) > now) return false;

    const validFormat = /^\d{9}$/u.test(key);
    const matches = await this.hasher.verify(
      validFormat ? key : "000000000",
      row.argon2id_hash,
    );
    const verified = validFormat && matches;
    if (verified) {
      this.store.database
        .prepare("UPDATE approval_key SET failed_attempts = 0, locked_until = NULL WHERE id = 'active'")
        .run();
      this.store.audit({ actor: "owner", eventType: "approval_key.verified" });
      return true;
    }

    const failures = row.failed_attempts + 1;
    const lockedUntil = failures >= this.maxFailures
      ? new Date(now + this.lockoutMs).toISOString()
      : null;
    this.store.database
      .prepare("UPDATE approval_key SET failed_attempts = ?, locked_until = ? WHERE id = 'active'")
      .run(failures, lockedUntil);
    this.store.audit({
      actor: "owner",
      eventType: "approval_key.failed",
      details: { failures, locked: lockedUntil !== null },
    });
    return false;
  }

  #validate(key: string): void {
    if (!/^\d{9}$/u.test(key)) {
      throw new Error("Approval Access Key must contain exactly 9 digits");
    }
  }
}

export const generateApprovalAccessKey = (): string =>
  String(randomInt(0, 1_000_000_000)).padStart(9, "0");
