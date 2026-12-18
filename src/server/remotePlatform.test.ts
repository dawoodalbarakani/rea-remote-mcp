import { mkdtemp, rm } from "node:fs/promises";
import { createHash, randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
  ApprovalKeyService,
  OwnerSetupService,
} from "../remote-platform/security/ownerSetup.js";
import { OwnerSessionService } from "../remote-platform/security/ownerSessions.js";
import { InitialSetupService } from "../remote-platform/security/initialSetup.js";
import { createOwnerAuthRoutes } from "../remote-platform/security/ownerAuthRoutes.js";
import { isOpaqueFirstRunSetupRequest } from "./http/serveStreamableHttp.js";
import { createRemotePlatformRuntime } from "../remote-platform/runtime/createRemotePlatformRuntime.js";
import {
  createNodeArgon2idPort,
  supportsNativeArgon2id,
} from "../remote-platform/security/nodeArgon2id.js";
import { JobRepository } from "../remote-platform/jobs/jobRepository.js";
import { JobWorker } from "../remote-platform/jobs/jobWorker.js";
import { SqliteStore } from "../remote-platform/storage/sqliteStore.js";
import { ArtifactStore } from "../remote-platform/artifacts/artifactStore.js";
import {
  OAuthAuthorizationServer,
  OAuthError,
} from "../remote-platform/oauth/oauthAuthorizationServer.js";
import {
  createMcpBearerAuthenticator,
  createOAuthRoutes,
} from "../remote-platform/oauth/oauthRoutes.js";

describe("opaque setup Origin routing exception", () => {
  it("matches only POST /setup requests with Origin null", () => {
    expect(isOpaqueFirstRunSetupRequest(new Request("https://rea.example.test/setup", { method: "POST", headers: { origin: "null" } }))).toBe(true);
    expect(isOpaqueFirstRunSetupRequest(new Request("https://rea.example.test/mcp", { method: "POST", headers: { origin: "null" } }))).toBe(false);
    expect(isOpaqueFirstRunSetupRequest(new Request("https://rea.example.test/setup", { method: "POST", headers: { origin: "https://evil.example" } }))).toBe(false);
    expect(isOpaqueFirstRunSetupRequest(new Request("https://rea.example.test/setup", { method: "GET", headers: { origin: "null" } }))).toBe(false);
  });
});

class TestHasher {
  async hash(value: string): Promise<string> {
    return `test-hash:${value}`;
  }

  async verify(value: string, encodedHash: string): Promise<boolean> {
    return encodedHash === `test-hash:${value}`;
  }
}

describe("remote platform SQLite foundation", () => {
  let directory: string;
  let store: SqliteStore;

  beforeEach(async () => {
    directory = await mkdtemp(join(tmpdir(), "rea-remote-platform-"));
    store = await SqliteStore.open({
      filename: join(directory, "state.sqlite"),
    });
  });

  afterEach(async () => {
    store.close();
    await rm(directory, { recursive: true, force: true });
  });

  const createTestOwner = async (): Promise<void> => {
    await new OwnerSetupService(store, new TestHasher()).createOwner({
      username: "owner",
      password: "a-long-test-password-123",
    });
  };

  it("applies schema migrations and creates exactly one owner", async () => {
    const hasher = new TestHasher();
    const owners = new OwnerSetupService(store, hasher);
    expect(owners.isConfigured()).toBe(false);

    await owners.createOwner({
      username: "owner",
      password: "a-long-test-password-123",
    });
    expect(owners.isConfigured()).toBe(true);
    expect(
      await owners.verifyCredentials("owner", "a-long-test-password-123"),
    ).toBe(true);
    expect(
      await owners.verifyCredentials(
        "someone-else",
        "a-long-test-password-123",
      ),
    ).toBe(false);

    await expect(
      owners.createOwner({
        username: "another",
        password: "another-long-test-password",
      }),
    ).rejects.toThrow("already been completed");

    const migrations = store.database
      .prepare("SELECT version FROM schema_migrations ORDER BY version")
      .all() as { version: number }[];
    expect(migrations.map(({ version }) => version)).toEqual([1]);
  });

  it("locks approval-key verification after five failed attempts", async () => {
    const approval = new ApprovalKeyService(store, new TestHasher(), 5, 60_000);
    await approval.setInitialKey("123456789");

    for (let attempt = 0; attempt < 5; attempt += 1) {
      expect(await approval.verify("000000000")).toBe(false);
    }
    expect(await approval.verify("123456789")).toBe(false);

    const row = store.database
      .prepare(
        "SELECT failed_attempts, locked_until FROM approval_key WHERE id = 'active'",
      )
      .get() as { failed_attempts: number; locked_until: string | null };
    expect(row.failed_attempts).toBe(5);
    expect(row.locked_until).not.toBeNull();
  });

  it("claims jobs atomically and cancels queued jobs before execution", async () => {
    await createTestOwner();
    const jobs = new JobRepository(store);
    const cancelled = jobs.create({
      operation: "inspect_artifact",
      parameters: { path: "artifact.bin" },
    });
    jobs.requestCancellation(cancelled.id);
    expect(jobs.get(cancelled.id).status).toBe("cancelled");

    const queued = jobs.create({
      operation: "inspect_artifact",
      parameters: { path: "another.bin" },
    });
    expect(jobs.claimNext()?.id).toBe(queued.id);
    expect(jobs.get(queued.id).status).toBe("running");
    jobs.finish(queued.id, { status: "succeeded" });
    expect(jobs.get(queued.id).status).toBe("succeeded");
  });

  it("enforces operation identifiers and bounded job input", () => {
    const jobs = new JobRepository(store);
    expect(() =>
      jobs.create({ operation: "../shell", parameters: {} }),
    ).toThrow("Invalid operation identifier");
    expect(() =>
      jobs.create({
        operation: "inspect_artifact",
        parameters: { payload: "x".repeat(300 * 1024) },
      }),
    ).toThrow("256 KiB");
  });
  it("stores artifacts privately and verifies their content digest", async () => {
    await createTestOwner();
    const jobs = new JobRepository(store);
    const job = jobs.create({
      operation: "inspect_artifact",
      parameters: {},
    });
    const artifacts = await ArtifactStore.open(store, {
      directory: join(directory, "private-artifacts"),
      maxArtifactBytes: 1024,
    });
    const metadata = await artifacts.put({
      jobId: job.id,
      filename: "../../report.json",
      mediaType: "application/json; charset=utf-8",
      bytes: Buffer.from('{"safe":true}', "utf8"),
    });

    expect(metadata.filename).toBe(".._.._report.json");
    expect(metadata.byteLength).toBe(13);
    const stored = await artifacts.read(metadata.id);
    expect(stored.bytes.toString("utf8")).toBe('{"safe":true}');
    expect(stored.metadata.sha256).toBe(metadata.sha256);

    await expect(
      artifacts.put({
        jobId: job.id,
        filename: "large.bin",
        mediaType: "application/octet-stream",
        bytes: Buffer.alloc(2048),
      }),
    ).rejects.toThrow("size limit");
  });

  it("creates hashed opaque owner sessions and supports revocation", async () => {
    const owners = new OwnerSetupService(store, new TestHasher());
    await owners.createOwner({
      username: "owner",
      password: "a-long-test-password-123",
    });
    const sessions = new OwnerSessionService(store);
    const session = sessions.create();

    expect(session.token).toMatch(/^[A-Za-z0-9_-]{40,60}$/u);
    expect(sessions.authenticate(session.token)).toBe(true);

    const persisted = store.database
      .prepare("SELECT id_hash FROM auth_sessions")
      .get() as { id_hash: string };
    expect(persisted.id_hash).not.toBe(session.token);

    sessions.revoke(session.token);
    expect(sessions.authenticate(session.token)).toBe(false);
  });

  it("runs bounded jobs and marks active work cancelled on shutdown", async () => {
    await createTestOwner();
    const jobs = new JobRepository(store);
    const job = jobs.create({
      operation: "inspect_artifact",
      parameters: {},
    });
    const shutdown = new AbortController();
    const worker = new JobWorker(
      jobs,
      {
        async execute() {
          shutdown.abort();
        },
      },
      { concurrency: 1, pollIntervalMs: 100 },
    );

    await worker.run(shutdown.signal);
    expect(jobs.get(job.id).status).toBe("cancelled");
  });

  it("enforces OAuth PKCE, single-use codes, token rotation, and reuse revocation", () => {
    const oauth = new OAuthAuthorizationServer(
      store,
      "https://rea.example.com",
    );
    const client = oauth.registerClient({
      clientName: "ChatGPT",
      redirectUris: ["https://chatgpt.com/connector/oauth/callback"],
    });
    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256")
      .update(verifier, "ascii")
      .digest("base64url");
    const resource = "https://rea.example.com/mcp";
    const authorization = oauth.createAuthorizationCode({
      clientId: client.clientId,
      redirectUri: client.redirectUris[0]!,
      codeChallenge: challenge,
      codeChallengeMethod: "S256",
      scope: "rea:read rea:execute",
      resource,
    });
    const tokens = oauth.exchangeAuthorizationCode({
      clientId: client.clientId,
      code: authorization.code,
      redirectUri: client.redirectUris[0]!,
      codeVerifier: verifier,
      resource,
    });

    expect(
      oauth.authenticateAccessToken(tokens.access_token, resource).scope,
    ).toEqual(["rea:execute", "rea:read"]);
    expect(() =>
      oauth.exchangeAuthorizationCode({
        clientId: client.clientId,
        code: authorization.code,
        redirectUri: client.redirectUris[0]!,
        codeVerifier: verifier,
        resource,
      }),
    ).toThrowError(OAuthError);

    const rotated = oauth.refresh({
      clientId: client.clientId,
      refreshToken: tokens.refresh_token,
      resource,
    });
    expect(
      oauth.authenticateAccessToken(rotated.access_token, resource).clientId,
    ).toBe(client.clientId);

    expect(() =>
      oauth.refresh({
        clientId: client.clientId,
        refreshToken: tokens.refresh_token,
        resource,
      }),
    ).toThrow("reuse detected");
    expect(() =>
      oauth.authenticateAccessToken(rotated.access_token, resource),
    ).toThrow("invalid or expired");
  });

  it("rejects insecure OAuth redirect URIs and non-S256 PKCE", () => {
    const oauth = new OAuthAuthorizationServer(
      store,
      "https://rea.example.com",
    );
    expect(() =>
      oauth.registerClient({
        clientName: "Bad client",
        redirectUris: ["http://example.com/callback"],
      }),
    ).toThrow("HTTPS");

    const client = oauth.registerClient({
      clientName: "Local client",
      redirectUris: ["http://localhost:4567/callback"],
    });
    expect(() =>
      oauth.createAuthorizationCode({
        clientId: client.clientId,
        redirectUri: client.redirectUris[0]!,
        codeChallenge: "not-a-pkce-challenge",
        codeChallengeMethod: "plain",
        scope: "rea:read",
        resource: "https://rea.example.com/mcp",
      }),
    ).toThrow("PKCE S256");
  });

  it("protects MCP requests with bearer tokens and advertises OAuth metadata", async () => {
    const oauth = new OAuthAuthorizationServer(
      store,
      "https://rea.example.com",
    );
    const client = oauth.registerClient({
      clientName: "ChatGPT",
      redirectUris: ["https://chatgpt.com/connector/oauth/callback"],
    });
    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256")
      .update(verifier, "ascii")
      .digest("base64url");
    const resource = "https://rea.example.com/mcp";
    const authorization = oauth.createAuthorizationCode({
      clientId: client.clientId,
      redirectUri: client.redirectUris[0]!,
      codeChallenge: challenge,
      codeChallengeMethod: "S256",
      scope: "rea:read",
      resource,
    });
    const tokens = oauth.exchangeAuthorizationCode({
      clientId: client.clientId,
      code: authorization.code,
      redirectUri: client.redirectUris[0]!,
      codeVerifier: verifier,
      resource,
    });

    const authenticate = createMcpBearerAuthenticator({
      service: oauth,
      resource,
      resourceMetadataUrl:
        "https://rea.example.com/.well-known/oauth-protected-resource/mcp",
    });
    const anonymousList = await authenticate(
      new Request(resource, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }),
    );
    expect(anonymousList).toBeUndefined();

    const unauthenticatedToolCall = await authenticate(
      new Request(resource, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "inspect_artifact", arguments: {} },
        }),
      }),
    );
    expect(unauthenticatedToolCall).toBeUndefined();

    const missing = await authenticate(new Request(resource));
    expect(missing).toBeInstanceOf(Response);
    if (!(missing instanceof Response))
      throw new Error("Expected bearer challenge response");
    expect(missing.status).toBe(401);
    expect(missing.headers.get("www-authenticate")).toContain(
      "oauth-protected-resource/mcp",
    );

    const authenticated = await authenticate(
      new Request(resource, {
        headers: { authorization: `Bearer ${tokens.access_token}` },
      }),
    );
    expect(authenticated).not.toBeInstanceOf(Response);
    expect(
      authenticated && !(authenticated instanceof Response)
        ? authenticated.clientId
        : undefined,
    ).toBe(client.clientId);

    const routes = createOAuthRoutes({
      issuer: "https://rea.example.com",
      resource,
      service: oauth,
      authenticateOwner: () => true,
    });
    const metadataRoute = routes.find(
      (route) =>
        route.path === "/.well-known/oauth-authorization-server" &&
        route.method === "GET",
    );
    expect(metadataRoute).toBeDefined();
    const response = await metadataRoute!.handle(
      new Request(
        "https://rea.example.com/.well-known/oauth-authorization-server",
      ),
    );
    expect(response.status).toBe(200);
    const metadata = (await response.json()) as {
      code_challenge_methods_supported: string[];
    };
    expect(metadata.code_challenge_methods_supported).toEqual(["S256"]);
  });

  it("atomically initializes the single owner and Approval Access Key", async () => {
    const setup = new InitialSetupService(
      store,
      new TestHasher(),
      new TestHasher(),
    );
    await setup.initialize({
      username: "owner",
      password: "a-long-test-password-123",
      approvalKey: "987654321",
    });

    expect(setup.isConfigured()).toBe(true);
    const owner = store.database
      .prepare("SELECT username, password_hash FROM owner WHERE id = 'owner'")
      .get() as { username: string; password_hash: string };
    const approval = store.database
      .prepare("SELECT argon2id_hash FROM approval_key WHERE id = 'active'")
      .get() as { argon2id_hash: string };

    expect(owner.username).toBe("owner");
    expect(owner.password_hash).not.toBe("a-long-test-password-123");
    expect(approval.argon2id_hash).not.toBe("987654321");
  });

  it("serves first-run setup and issues an opaque owner session", async () => {
    const owners = new OwnerSetupService(store, new TestHasher());
    const sessions = new OwnerSessionService(store);
    const setup = new InitialSetupService(
      store,
      new TestHasher(),
      new TestHasher(),
    );
    const routes = createOwnerAuthRoutes({
      issuer: "http://localhost:8787",
      setup,
      owners,
      sessions,
      secureCookies: false,
    });
    const setupPage = routes.find(
      (route) => route.method === "GET" && route.path === "/setup",
    );
    const setupSubmit = routes.find(
      (route) => route.method === "POST" && route.path === "/setup",
    );
    expect(setupPage).toBeDefined();
    expect(setupSubmit).toBeDefined();

    const pageResponse = await setupPage!.handle(
      new Request("http://localhost:8787/setup"),
    );
    const pageText = await pageResponse.text();
    const csrf = /name="csrf" value="([^"]+)"/u.exec(pageText)?.[1];
    const csrfCookie = pageResponse.headers.get("set-cookie")?.split(";")[0];
    expect(csrf).toBeTruthy();
    expect(csrfCookie).toContain("rea_auth_csrf=");

    const form = new URLSearchParams({
      csrf: csrf!,
      username: "owner",
      password: "a-long-test-password-123",
      approval_key: "987654321",
    });
    const response = await setupSubmit!.handle(
      new Request("http://localhost:8787/setup", {
        method: "POST",
        headers: {
          origin: "http://localhost:8787",
          cookie: csrfCookie!,
          "content-type": "application/x-www-form-urlencoded",
        },
        body: form,
      }),
    );
    expect(response.status).toBe(303);
    const cookies = response.headers.get("set-cookie") ?? "";
    const sessionToken = /rea_owner_session=([^;]+)/u.exec(cookies)?.[1];
    expect(sessionToken).toBeTruthy();
    expect(sessions.authenticate(decodeURIComponent(sessionToken!))).toBe(true);
  });

  it("allows an opaque Origin on first-run setup only when the CSRF token is valid", async () => {
    const owners = new OwnerSetupService(store, new TestHasher());
    const sessions = new OwnerSessionService(store);
    const setup = new InitialSetupService(
      store,
      new TestHasher(),
      new TestHasher(),
    );
    const routes = createOwnerAuthRoutes({
      issuer: "https://rea.example.test",
      setup,
      owners,
      sessions,
      secureCookies: true,
    });
    const setupPage = routes.find(
      (route) => route.method === "GET" && route.path === "/setup",
    );
    const setupSubmit = routes.find(
      (route) => route.method === "POST" && route.path === "/setup",
    );
    const pageResponse = await setupPage!.handle(
      new Request("https://rea.example.test/setup"),
    );
    const pageText = await pageResponse.text();
    const csrf = /name="csrf" value="([^"]+)"/u.exec(pageText)?.[1];
    const csrfCookie = pageResponse.headers.get("set-cookie")?.split(";")[0];
    const invalidCsrfResponse = await setupSubmit!.handle(
      new Request("https://rea.example.test/setup", {
        method: "POST",
        headers: {
          origin: "null",
          cookie: csrfCookie!,
          "content-type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          csrf: "invalid-token",
          username: "owner",
          password: "a-long-test-password-123",
          approval_key: "987654321",
        }),
      }),
    );
    expect(invalidCsrfResponse.status).toBe(400);
    expect(setup.isConfigured()).toBe(false);

    const response = await setupSubmit!.handle(
      new Request("https://rea.example.test/setup", {
        method: "POST",
        headers: {
          origin: "null",
          cookie: csrfCookie!,
          "content-type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          csrf: csrf!,
          username: "owner",
          password: "a-long-test-password-123",
          approval_key: "987654321",
        }),
      }),
    );

    expect(response.status).toBe(303);
    expect(setup.isConfigured()).toBe(true);
  });

  it("enforces a hard timeout when a job executor ignores its abort signal", async () => {
    await createTestOwner();
    const jobs = new JobRepository(store);
    const job = jobs.create({
      operation: "inspect_artifact",
      parameters: {},
    });
    const shutdown = new AbortController();
    const worker = new JobWorker(
      jobs,
      {
        async execute() {
          await new Promise<void>(() => undefined);
        },
      },
      { concurrency: 1, pollIntervalMs: 100, jobTimeoutMs: 1_000 },
    );

    const running = worker.run(shutdown.signal);
    setTimeout(() => shutdown.abort(), 1_200);
    await running;
    expect(jobs.get(job.id).status).toBe("failed");
    expect(jobs.get(job.id).errorCode).toBe("JOB_TIMEOUT");
  });

  it("issues one-use approval grants bound to a specific action digest", async () => {
    const approval = new ApprovalKeyService(store, new TestHasher());
    await approval.setInitialKey("123456789");
    const digest = createHash("sha256")
      .update("deploy-worker", "utf8")
      .digest("hex");
    const otherDigest = createHash("sha256")
      .update("delete-data", "utf8")
      .digest("hex");
    const grant = await approval.createGrant("123456789", digest);

    expect(() => approval.consumeGrant(grant.grantToken, otherDigest)).toThrow(
      "does not authorize this action",
    );
    approval.consumeGrant(grant.grantToken, digest);
    expect(() => approval.consumeGrant(grant.grantToken, digest)).toThrow(
      "already consumed",
    );
  });

  it("returns the original job for an identical idempotency key and rejects key reuse", async () => {
    await createTestOwner();
    const jobs = new JobRepository(store);
    const first = jobs.create({
      operation: "inspect_artifact",
      parameters: { fileId: "artifact-1" },
      idempotencyKey: "request-123",
    });
    const replay = jobs.create({
      operation: "inspect_artifact",
      parameters: { fileId: "artifact-1" },
      idempotencyKey: "request-123",
    });
    expect(replay.id).toBe(first.id);

    expect(() =>
      jobs.create({
        operation: "inspect_artifact",
        parameters: { fileId: "artifact-2" },
        idempotencyKey: "request-123",
      }),
    ).toThrow("different job request");
  });

  it("composes the remote platform runtime without external AI credentials", async () => {
    const runtime = await createRemotePlatformRuntime({
      databasePath: join(directory, "runtime", "state.sqlite"),
      artifactDirectory: join(directory, "runtime", "artifacts"),
      issuer: "https://rea.example.com",
      resource: "https://rea.example.com/mcp",
      argon2id: {
        async hash(value) {
          return `argon2-test:${value}`;
        },
        async verify(encodedHash, value) {
          return encodedHash === `argon2-test:${value}`;
        },
      },
    });

    expect(runtime.http.routes.map((route) => route.path)).toContain("/setup");
    expect(runtime.http.routes.map((route) => route.path)).toContain(
      "/oauth/token",
    );
    expect(runtime.http.remoteOAuthScopes).toEqual(["rea:read", "rea:execute"]);
    expect(runtime.jobs).toBeInstanceOf(JobRepository);
    await runtime.close();
  });
});

describe.skipIf(!supportsNativeArgon2id())(
  "native Node Argon2id adapter",
  () => {
    let nativeDirectory: string;
    beforeEach(async () => {
      nativeDirectory = await mkdtemp(join(tmpdir(), "rea-native-argon2-"));
    });
    afterEach(async () => {
      await rm(nativeDirectory, { recursive: true, force: true });
    });
    it("writes a PHC Argon2id hash and verifies only the original password", async () => {
      const argon2id = createNodeArgon2idPort();
      const encoded = await argon2id.hash(
        "a long test password with sufficient entropy",
      );
      expect(encoded).toMatch(/^\$argon2id\$v=19\$m=65536,t=3,p=1\$/u);
      await expect(
        argon2id.verify(
          encoded,
          "a long test password with sufficient entropy",
        ),
      ).resolves.toBe(true);
      await expect(
        argon2id.verify(encoded, "a different password"),
      ).resolves.toBe(false);
      await expect(
        argon2id.verify("not-a-phc-hash", "a different password"),
      ).resolves.toBe(false);
    });

    it.skipIf(!supportsNativeArgon2id())(
      "uses native Argon2id by default for owner and approval setup",
      async () => {
        const runtimeDirectory = join(nativeDirectory, "runtime");
        const runtime = await createRemotePlatformRuntime({
          databasePath: join(runtimeDirectory, "state.sqlite"),
          artifactDirectory: join(runtimeDirectory, "artifacts"),
          issuer: "https://native-rea.example.com",
          resource: "https://native-rea.example.com/mcp",
        });
        try {
          await runtime.initialSetup.initialize({
            username: "owner",
            password: "a sufficiently long owner password",
            approvalKey: "123456789",
          });
          await expect(
            runtime.ownerSetup.verifyCredentials(
              "owner",
              "a sufficiently long owner password",
            ),
          ).resolves.toBe(true);
          await expect(runtime.approvalKeys.verify("123456789")).resolves.toBe(
            true,
          );
        } finally {
          await runtime.close();
        }
      },
    );
  },
);

describe.skipIf(supportsNativeArgon2id())(
  "remote runtime without native Argon2id",
  () => {
    let unsupportedDirectory: string;
    beforeEach(async () => {
      unsupportedDirectory = await mkdtemp(
        join(tmpdir(), "rea-no-native-argon2-"),
      );
    });
    afterEach(async () => {
      await rm(unsupportedDirectory, { recursive: true, force: true });
    });

    it("refuses to start without native or injected Argon2id support", async () => {
      await expect(
        createRemotePlatformRuntime({
          databasePath: join(unsupportedDirectory, "state.sqlite"),
          artifactDirectory: join(unsupportedDirectory, "artifacts"),
          issuer: "https://unsupported-rea.example.com",
          resource: "https://unsupported-rea.example.com/mcp",
        }),
      ).rejects.toThrow("requires Node.js 24.7+");
    });
  },
);
