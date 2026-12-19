export const REMOTE_PLATFORM_SCHEMA_VERSION = 1;

export const REMOTE_PLATFORM_MIGRATIONS: readonly {
  readonly version: number;
  readonly sql: string;
}[] = [
  {
    version: 1,
    sql: `
      CREATE TABLE IF NOT EXISTS owner (
        id TEXT PRIMARY KEY CHECK (id = 'owner'),
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL,
        password_changed_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS auth_sessions (
        id_hash TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL REFERENCES owner(id) ON DELETE CASCADE,
        created_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked_at TEXT
      );
      CREATE INDEX IF NOT EXISTS auth_sessions_owner_idx
        ON auth_sessions(owner_id, expires_at);

      CREATE TABLE IF NOT EXISTS oauth_clients (
        client_id TEXT PRIMARY KEY,
        client_name TEXT NOT NULL,
        redirect_uris_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        revoked_at TEXT
      );

      CREATE TABLE IF NOT EXISTS oauth_authorization_codes (
        code_hash TEXT PRIMARY KEY,
        client_id TEXT NOT NULL REFERENCES oauth_clients(client_id),
        redirect_uri TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        code_challenge_method TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
        scope TEXT NOT NULL,
        resource TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        consumed_at TEXT
      );

      CREATE TABLE IF NOT EXISTS oauth_tokens (
        token_hash TEXT PRIMARY KEY,
        token_type TEXT NOT NULL CHECK (token_type IN ('access', 'refresh')),
        family_id TEXT NOT NULL,
        client_id TEXT NOT NULL REFERENCES oauth_clients(client_id),
        scope TEXT NOT NULL,
        resource TEXT NOT NULL,
        issued_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked_at TEXT,
        replaced_by_hash TEXT
      );
      CREATE INDEX IF NOT EXISTS oauth_tokens_family_idx
        ON oauth_tokens(family_id, token_type);

      CREATE TABLE IF NOT EXISTS approval_key (
        id TEXT PRIMARY KEY CHECK (id = 'active'),
        argon2id_hash TEXT NOT NULL,
        changed_at TEXT NOT NULL,
        failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
        locked_until TEXT
      );

      CREATE TABLE IF NOT EXISTS approval_grants (
        grant_hash TEXT PRIMARY KEY,
        action_digest TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        consumed_at TEXT
      );

      CREATE TABLE IF NOT EXISTS jobs (
        id TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL REFERENCES owner(id),
        operation TEXT NOT NULL,
        input_json TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('queued','running','succeeded','failed','cancelled')),
        idempotency_key TEXT,
        execution_node_id TEXT,
        created_at TEXT NOT NULL,
        started_at TEXT,
        finished_at TEXT,
        cancel_requested_at TEXT,
        error_code TEXT,
        error_summary TEXT,
        UNIQUE(owner_id, idempotency_key)
      );
      CREATE INDEX IF NOT EXISTS jobs_status_created_idx
        ON jobs(status, created_at);

      CREATE TABLE IF NOT EXISTS artifacts (
        id TEXT PRIMARY KEY,
        job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
        storage_key TEXT NOT NULL UNIQUE,
        filename TEXT NOT NULL,
        media_type TEXT NOT NULL,
        byte_length INTEGER NOT NULL CHECK (byte_length >= 0),
        sha256 TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT
      );

      CREATE TABLE IF NOT EXISTS audit_events (
        id TEXT PRIMARY KEY,
        actor TEXT NOT NULL,
        event_type TEXT NOT NULL,
        subject_id TEXT,
        details_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS audit_events_created_idx
        ON audit_events(created_at);

      CREATE TABLE IF NOT EXISTS execution_nodes (
        id TEXT PRIMARY KEY,
        display_name TEXT NOT NULL,
        credential_hash TEXT NOT NULL,
        capabilities_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        last_seen_at TEXT,
        revoked_at TEXT
      );

      CREATE TABLE IF NOT EXISTS job_leases (
        job_id TEXT PRIMARY KEY REFERENCES jobs(id) ON DELETE CASCADE,
        node_id TEXT NOT NULL REFERENCES execution_nodes(id),
        lease_hash TEXT NOT NULL,
        leased_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        acknowledged_at TEXT
      );
    `,
  },
  {
    version: 2,
    sql: `
      CREATE TABLE IF NOT EXISTS dev_projects (
        id TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL REFERENCES owner(id) ON DELETE CASCADE,
        display_name TEXT NOT NULL,
        github_owner TEXT NOT NULL,
        github_repo TEXT NOT NULL,
        default_branch TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(owner_id, github_owner, github_repo)
      );
      CREATE INDEX IF NOT EXISTS dev_projects_owner_created_idx
        ON dev_projects(owner_id, created_at);
    `,
  },
];
