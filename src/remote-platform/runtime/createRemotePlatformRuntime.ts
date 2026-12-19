import { ArtifactStore } from "../artifacts/artifactStore.js";
import { JobRepository } from "../jobs/jobRepository.js";
import { OAuthAuthorizationServer } from "../oauth/oauthAuthorizationServer.js";
import { createRemotePlatformHttp } from "../http/remotePlatformHttp.js";
import {
  ApprovalKeyService,
  Argon2idPasswordHasher,
  OwnerSetupService,
} from "../security/ownerSetup.js";
import {
  Argon2idApprovalHasher,
  InitialSetupService,
} from "../security/initialSetup.js";
import { OwnerSessionService } from "../security/ownerSessions.js";
import {
  createNodeArgon2idPort,
  supportsNativeArgon2id,
} from "../security/nodeArgon2id.js";
import { SqliteStore } from "../storage/sqliteStore.js";
import { DevProjectRepository } from "../projects/projectRepository.js";
import { DevWorkspaceService } from "../projects/workspaceService.js";

export interface RemotePlatformRuntimeOptions {
  readonly databasePath: string;
  readonly artifactDirectory: string;
  readonly issuer: string;
  readonly resource: string;
  readonly argon2id?: {
    hash(password: string): Promise<string>;
    verify(encodedHash: string, password: string): Promise<boolean>;
  };
  readonly secureCookies?: boolean;
  readonly maxArtifactBytes?: number;
  readonly workspaceDirectory?: string;
}

export const createRemotePlatformRuntime = async (
  options: RemotePlatformRuntimeOptions,
) => {
  const issuer = new URL(options.issuer);
  const resource = new URL(options.resource);
  if (issuer.origin !== resource.origin) {
    throw new Error("OAuth issuer and MCP resource must share the same origin");
  }

  const argon2id = options.argon2id ?? createNodeArgon2idPort();
  if (!options.argon2id && !supportsNativeArgon2id()) {
    throw new Error(
      "Remote platform requires Node.js 24.7+ for native Argon2id, or an explicitly supplied Argon2id adapter",
    );
  }

  const store = await SqliteStore.open({ filename: options.databasePath });
  try {
    const passwordHasher = new Argon2idPasswordHasher(argon2id);
    const approvalHasher = new Argon2idApprovalHasher(argon2id);
    const ownerSetup = new OwnerSetupService(store, passwordHasher);
    const initialSetup = new InitialSetupService(
      store,
      passwordHasher,
      approvalHasher,
    );
    const sessions = new OwnerSessionService(store);
    const approvalKeys = new ApprovalKeyService(store, approvalHasher);
    const oauth = new OAuthAuthorizationServer(store, issuer.origin);
    const jobs = new JobRepository(store);
    const projects = new DevProjectRepository(store);
    const workspace = new DevWorkspaceService(options.workspaceDirectory);
    await workspace.initialize();
    const artifacts = await ArtifactStore.open(store, {
      directory: options.artifactDirectory,
      ...(options.maxArtifactBytes === undefined
        ? {}
        : { maxArtifactBytes: options.maxArtifactBytes }),
    });
    const http = createRemotePlatformHttp({
      issuer: issuer.origin,
      resource: resource.toString(),
      oauth,
      setup: initialSetup,
      owners: ownerSetup,
      sessions,
      ...(options.secureCookies === undefined
        ? {}
        : { secureCookies: options.secureCookies }),
    });

    return {
      store,
      ownerSetup,
      initialSetup,
      sessions,
      approvalKeys,
      oauth,
      jobs,
      artifacts,
      projects,
      workspace,
      http,
      close: () => store.close(),
    };
  } catch (error) {
    store.close();
    throw error;
  }
};
