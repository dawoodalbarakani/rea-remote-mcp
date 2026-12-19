import type { Logger } from "pino";
import { createServer } from "../../server/createServer.js";
import { serveStreamableHttp } from "../../server/http/serveStreamableHttp.js";
import type { HttpHostname } from "../../domain/httpHostname.js";
import type { RemotePlatformHttpIntegration } from "../http/remotePlatformHttp.js";
import { registerProjectTools } from "../projects/registerProjectTools.js";
import type { DevProjectRepository } from "../projects/projectRepository.js";
import type { DevWorkspaceService } from "../projects/workspaceService.js";

export interface RemotePlatformRuntimeHandle {
  readonly http: RemotePlatformHttpIntegration;
  readonly projects?: DevProjectRepository;
  readonly workspace?: DevWorkspaceService;
  close(): void;
}

export interface StartRemotePlatformHttpOptions {
  readonly host: string;
  readonly port: number;
  readonly source: Parameters<typeof createServer>[0];
  readonly runtime: RemotePlatformRuntimeHandle;
  readonly serverOptions?: Omit<
    NonNullable<Parameters<typeof createServer>[1]>,
    "remoteOAuthScopes" | "remoteOAuthResourceMetadataUrl" | "mcpServer"
  >;
  readonly allowedHosts?: readonly HttpHostname[];
  readonly signal?: AbortSignal;
  readonly logger?: Logger;
}

export const startRemotePlatformHttp = async (
  options: StartRemotePlatformHttpOptions,
) => {
  let server: Awaited<ReturnType<typeof serveStreamableHttp>>;
  try {
    server = await serveStreamableHttp({
      host: options.host,
      port: options.port,
      ...(options.allowedHosts === undefined
        ? {}
        : { allowedHosts: options.allowedHosts }),
      ...(options.signal === undefined ? {} : { signal: options.signal }),
      ...(options.logger === undefined ? {} : { logger: options.logger }),
      routes: options.runtime.http.routes,
      authorizeMcpRequest: options.runtime.http.authorizeMcpRequest,
      createMcpServer: () => {
        const server = createServer(options.source, {
          ...(options.serverOptions ?? {}),
          remoteOAuthScopes: options.runtime.http.remoteOAuthScopes,
          remoteOAuthResourceMetadataUrl:
            options.runtime.http.remoteOAuthResourceMetadataUrl,
        });
        const projects = options.runtime.projects;
        const workspace = options.runtime.workspace;
        if (projects !== undefined && workspace !== undefined)
          registerProjectTools(server, projects, workspace);
        return server;
      },
    });
  } catch (error) {
    options.runtime.close();
    throw error;
  }

  let closed = false;
  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    try {
      await server.close();
    } finally {
      options.runtime.close();
    }
  };

  return {
    url: server.url,
    prepareShutdown: server.prepareShutdown,
    close,
  };
};
