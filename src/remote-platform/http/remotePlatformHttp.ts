import type { OwnerSetupService } from "../security/ownerSetup.js";
import type { InitialSetupService } from "../security/initialSetup.js";
import type { OwnerSessionService } from "../security/ownerSessions.js";
import {
  createOwnerAuthRoutes,
  createOwnerSessionAuthenticator,
} from "../security/ownerAuthRoutes.js";
import type { OAuthAuthorizationServer } from "../oauth/oauthAuthorizationServer.js";
import {
  createMcpBearerAuthenticator,
  createOAuthRoutes,
} from "../oauth/oauthRoutes.js";
import type { StreamableHttpRoute } from "../../../server/http/serveStreamableHttp.js";
import type { McpRequestContext } from "@modelcontextprotocol/server";

type McpAuthInfo = NonNullable<McpRequestContext["authInfo"]>;

export const REMOTE_MCP_REQUIRED_SCOPES = [
  "rea:read",
  "rea:execute",
] as const;

export interface RemotePlatformHttpOptions {
  readonly issuer: string;
  readonly resource: string;
  readonly oauth: OAuthAuthorizationServer;
  readonly setup: InitialSetupService;
  readonly owners: OwnerSetupService;
  readonly sessions: OwnerSessionService;
  readonly secureCookies?: boolean;
}

export interface RemotePlatformHttpIntegration {
  readonly routes: readonly StreamableHttpRoute[];
  readonly authorizeMcpRequest: (
    request: Request,
  ) => Promise<McpAuthInfo | Response | undefined>;
  readonly remoteOAuthScopes: typeof REMOTE_MCP_REQUIRED_SCOPES;
  readonly remoteOAuthResourceMetadataUrl: string;
}

/**
 * Composes the owner setup/login UI, OAuth authorization endpoints, and
 * per-request MCP bearer verification. Pass the returned routes and
 * authorizeMcpRequest callback to serveStreamableHttp, and pass
 * remoteOAuthScopes and remoteOAuthResourceMetadataUrl to createServer options.
 */
export const createRemotePlatformHttp = (
  options: RemotePlatformHttpOptions,
): RemotePlatformHttpIntegration => {
  const ownerAuthenticator = createOwnerSessionAuthenticator(options.sessions);
  const resourceMetadataUrl = new URL(
    "/.well-known/oauth-protected-resource/mcp",
    options.issuer,
  ).toString();
  const ownerRoutes = createOwnerAuthRoutes({
    issuer: options.issuer,
    setup: options.setup,
    owners: options.owners,
    sessions: options.sessions,
    ...(options.secureCookies === undefined
      ? {}
      : { secureCookies: options.secureCookies }),
  });
  const oauthRoutes = createOAuthRoutes({
    issuer: options.issuer,
    resource: options.resource,
    service: options.oauth,
    authenticateOwner: ownerAuthenticator,
  });
  const authorizeMcpRequest = createMcpBearerAuthenticator({
    service: options.oauth,
    resource: options.resource,
    resourceMetadataUrl,
  });
  return {
    routes: [...ownerRoutes, ...oauthRoutes],
    authorizeMcpRequest,
    remoteOAuthScopes: REMOTE_MCP_REQUIRED_SCOPES,
    remoteOAuthResourceMetadataUrl: resourceMetadataUrl,
  };
};
