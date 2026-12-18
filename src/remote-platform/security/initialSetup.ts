import type { SqliteStore } from "../storage/sqliteStore.js";
import type { ApprovalHasher, PasswordHasher } from "./ownerSetup.js";

const USERNAME_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{2,31}$/u;
const APPROVAL_KEY_PATTERN = /^\d{9}$/u;

export class InitialSetupService {
  constructor(
    private readonly store: SqliteStore,
    private readonly passwords: PasswordHasher,
    private readonly approvalKeys: ApprovalHasher,
  ) {}

  isConfigured(): boolean {
    return this.store.database
      .prepare("SELECT 1 AS configured FROM owner WHERE id = 'owner'")
      .get() !== undefined;
  }

  async initialize(input: {
    readonly username: string;
    readonly password: string;
    readonly approvalKey: string;
  }): Promise<void> {
    const username = input.username.trim();
    if (!USERNAME_PATTERN.test(username)) {
      throw new Error("Username must be 3-32 characters and use letters, digits, dot, underscore, or hyphen");
    }
    if (input.password.length < 14 || input.password.length > 256) {
      throw new Error("Password must be between 14 and 256 characters");
    }
    if (!APPROVAL_KEY_PATTERN.test(input.approvalKey)) {
      throw new Error("Approval Access Key must contain exactly 9 digits");
    }

    const [passwordHash, approvalHash] = await Promise.all([
      this.passwords.hash(input.password),
      this.approvalKeys.hash(input.approvalKey),
    ]);
    const now = new Date().toISOString();

    this.store.transaction(() => {
      if (this.isConfigured()) {
        throw new Error("Initial setup has already been completed");
      }
      this.store.database
        .prepare("INSERT INTO owner(id, username, password_hash, created_at, password_changed_at) VALUES ('owner', ?, ?, ?, ?)")
        .run(username, passwordHash, now, now);
      this.store.database
        .prepare("INSERT INTO approval_key(id, argon2id_hash, changed_at) VALUES ('active', ?, ?)")
        .run(approvalHash, now);
      this.store.audit({
        actor: "system",
        eventType: "owner.initialized",
        subjectId: "owner",
      });
      this.store.audit({
        actor: "owner",
        eventType: "approval_key.created",
      });
    });
  }
}

/** Adapts the Argon2id port to the ApprovalHasher argument order. */
export class Argon2idApprovalHasher implements ApprovalHasher {
  constructor(
    private readonly argon2: {
      hash(password: string): Promise<string>;
      verify(encodedHash: string, password: string): Promise<boolean>;
    },
  ) {}

  hash(value: string): Promise<string> {
    return this.argon2.hash(value);
  }

  verify(value: string, encodedHash: string): Promise<boolean> {
    return this.argon2.verify(encodedHash, value);
  }
}
