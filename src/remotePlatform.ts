/**
 * Additive remote-platform primitives.
 *
 * These exports are intentionally not wired into the existing CLI or HTTP
 * listener yet. The next integration step composes them into the authenticated
 * control plane without changing REA's local MCP behavior.
 */
export {
  REMOTE_PLATFORM_MIGRATIONS,
  REMOTE_PLATFORM_SCHEMA_VERSION,
} from "./remote-platform/storage/schema.js";
export { SqliteStore } from "./remote-platform/storage/sqliteStore.js";
export type { SqliteStoreOptions } from "./remote-platform/storage/sqliteStore.js";
export {
  ApprovalKeyService,
  Argon2idPasswordHasher,
  OwnerSetupService,
  generateApprovalAccessKey,
} from "./remote-platform/security/ownerSetup.js";
export type {
  ApprovalHasher,
  Argon2idPort,
  PasswordHasher,
} from "./remote-platform/security/ownerSetup.js";
export { JobRepository } from "./remote-platform/jobs/jobRepository.js";
export type { RemoteJob, RemoteJobStatus } from "./remote-platform/jobs/jobRepository.js";
export { ArtifactStore } from "./remote-platform/artifacts/artifactStore.js";
export type { ArtifactMetadata, ArtifactStoreOptions } from "./remote-platform/artifacts/artifactStore.js";
export { OwnerSessionService } from "./remote-platform/security/ownerSessions.js";
export type { OwnerSession } from "./remote-platform/security/ownerSessions.js";
export { JobWorker } from "./remote-platform/jobs/jobWorker.js";
export type { JobExecutionContext, JobExecutor, JobWorkerOptions } from "./remote-platform/jobs/jobWorker.js";
export { OAuthAuthorizationServer, OAuthError } from "./remote-platform/oauth/oauthAuthorizationServer.js";
export type { OAuthAccessToken, OAuthTokenResponse, RegisteredOAuthClient } from "./remote-platform/oauth/oauthAuthorizationServer.js";
export { createMcpBearerAuthenticator, createOAuthRoutes } from "./remote-platform/oauth/oauthRoutes.js";
export type { McpBearerAuthenticatorOptions, OAuthRouteOptions } from "./remote-platform/oauth/oauthRoutes.js";
export { Argon2idApprovalHasher, InitialSetupService } from "./remote-platform/security/initialSetup.js";
export { createOwnerAuthRoutes, createOwnerSessionAuthenticator } from "./remote-platform/security/ownerAuthRoutes.js";
export type { OwnerAuthRouteOptions } from "./remote-platform/security/ownerAuthRoutes.js";
export { createRemotePlatformHttp, REMOTE_MCP_REQUIRED_SCOPES } from "./remote-platform/http/remotePlatformHttp.js";
export type { RemotePlatformHttpIntegration, RemotePlatformHttpOptions } from "./remote-platform/http/remotePlatformHttp.js";
export { createRemotePlatformRuntime } from "./remote-platform/runtime/createRemotePlatformRuntime.js";
export type { RemotePlatformRuntimeOptions } from "./remote-platform/runtime/createRemotePlatformRuntime.js";
export { startRemotePlatformHttp } from "./remote-platform/runtime/startRemotePlatformHttp.js";
export type { RemotePlatformRuntimeHandle, StartRemotePlatformHttpOptions } from "./remote-platform/runtime/startRemotePlatformHttp.js";
export { createNodeArgon2idPort, supportsNativeArgon2id } from "./remote-platform/security/nodeArgon2id.js";
