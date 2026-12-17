import { randomBytes, scrypt as scryptCallback, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";
import type { SqliteStore } from "../storage/sqliteStore.js";

const scrypt = promisify(scryptCallback);
const USERNAME_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{2,31}$/u;

export interface PasswordHasher {
  hash(password: string): Promise<string>;
  verify(password: string, encodedHash: string): Promise<boolean>;
}

export interface Argon2idPort {
  hash(password: string): Promise<string>;
  verify(encodedHash: string, password: string): Promise<boolean>;
}

/**
 * Adapter contract for the deployment's Argon2id implementation.
 * Wire this to a maintained Argon2id library in the application composition root.
 * This module deliberately has no insecure automatic hashing fallback.
 */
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
    const row = this.store.database
      .prepare("SELECT 1 AS configured FROM owner WHERE id = 'owner'")
      .get();
    return row !== undefined;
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
      const existing = this.store.database
        .prepare("SELECT 1 AS configured FROM owner WHERE id = 'owner'")
        .get();
      if (existing !== undefined) {
        throw new Error("Initial owner setup has already been completed");
      }
      this.store.database
        .prepare("INSERT INTO owner(id, username, password_hash, created_at, password_changed_at) VALUES ('owner', ?, ?, ?, ?)")
        .run(username, passwordHash, now, now);
      this.store.audit({
        actor: "system",
        eventType: "owner.initialized",
        subjectId: "owner",
      });
    });
  }

  async verifyCredentials(username: string, password: string): Promise<boolean> {
    const row = this.store.database
      .prepare("SELECT username, password_hash FROM owner WHERE id = 'owner'")
      .get() as { username: string; password_hash: string } | undefined;
    if (!row || row.username !== username.trim()) {
      // Keep the negative path expensive to reduce username enumeration timing.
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
    const now = new Date().toISOString();
    this.store.transaction(() => {
      const exists = this.store.database
        .prepare("SELECT 1 AS configured FROM approval_key WHERE id = 'active'")
        .get();
      if (exists) throw new Error("Approval Access Key is already configured");
      this.store.database
        .prepare("INSERT INTO approval_key(id, argon2id_hash, changed_at) VALUES ('active', ?, ?)")
        .run(encoded, now);
      this.store.audit({ actor: "owner", eventType: "approval_key.created" });
    });
  }

  async verify(key: string): Promise<boolean> {
    const row = this.store.database
      .prepare("SELECT argon2id_hash, failed_attempts, locked_until FROM approval_key WHERE id = 'active'")
      .get() as { argon2id_hash: string; failed_attempts: number; locked_until: string | null } | undefined;
    if (!row) throw new Error("Approval Access Key is not configured");
    const now = Date.now();
    if (row.locked_until && Date.parse(row.locked_until) > now) return false;

    const validFormat = /^\d{9}$/u.test(key);
    const verified = validFormat && await this.hasher.verify(key, row.argon2id_hash);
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

  async rotate(currentKey: string, nextKey: string): Promise<void> {
    this.#validate(nextKey);
    if (!(await this.verify(currentKey))) throw new Error("Current Approval Access Key is invalid or locked");
    const encoded = await this.hasher.hash(nextKey);
    this.store.transaction(() => {
      this.store.database
        .prepare("UPDATE approval_key SET argon2id_hash = ?, changed_at = ?, failed_attempts = 0, locked_until = NULL WHERE id = 'active'")
        .run(encoded, new Date().toISOString());
      this.store.database.exec("DELETE FROM approval_grants");
      this.store.audit({ actor: "owner", eventType: "approval_key.rotated" });
    });
  }

  #validate(key: string): void {
    if (!/^\d{9}$/u.test(key)) {
      throw new Error("Approval Access Key must contain exactly 9 digits");
    }
  }
}

export const generateApprovalAccessKey = (): string =>
  String(Number.parseInt(randomBytes(4).toString("hex"), 16) % 1_000_000_000).padStart(9, "0");

export const verifySecretDigest = (left: Uint8Array, right: Uint8Array): boolean =>
  left.byteLength === right.byteLength && timingSafeEqual(left, right);

export const deriveOpaqueSecretHash = async (secret: string, salt: Uint8Array): Promise<Uint8Array> =>
  (await scrypt(secret, salt, 32)) as Buffer;
