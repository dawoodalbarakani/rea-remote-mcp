import { isAbsolute } from "node:path";
import { mcpAllowedHostsTextSchema } from "../config/mcpHttpEndpoint.js";
import type { HttpHostname } from "../domain/httpHostname.js";

export interface RemotePlatformConfig {
  readonly enabled: true;
  readonly host: string;
  readonly port: number;
  readonly allowedHosts?: readonly HttpHostname[];
  readonly issuer: string;
  readonly resource: string;
  readonly databasePath: string;
  readonly artifactDirectory: string;
}

export type RemotePlatformConfigResult =
  | { readonly enabled: false }
  | { readonly enabled: true; readonly config: RemotePlatformConfig }
  | { readonly enabled: true; readonly error: Error };

const required = (environment: NodeJS.ProcessEnv, name: string): string => {
  const value = environment[name]?.trim();
  if (!value) throw new Error(`Remote platform requires ${name}`);
  return value;
};

const parseUrl = (value: string, name: string): URL => {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`${name} must be an absolute URL`);
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`${name} must use HTTPS`);
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error(`${name} must not contain credentials, query, or fragment`);
  }
  return parsed;
};

/**
 * Remote MCP is opt-in. An incomplete or unsafe configuration fails closed
 * before the REA session is exposed through an HTTP listener.
 */
export const parseRemotePlatformConfig = (
  environment: NodeJS.ProcessEnv,
): RemotePlatformConfigResult => {
  const enabled = environment.REA_REMOTE_PLATFORM_ENABLED?.trim().toLowerCase();
  if (
    enabled === undefined ||
    enabled === "" ||
    enabled === "false" ||
    enabled === "0"
  ) {
    return { enabled: false };
  }
  if (enabled !== "true" && enabled !== "1") {
    return {
      enabled: true,
      error: new Error("REA_REMOTE_PLATFORM_ENABLED must be true or false"),
    };
  }

  try {
    const host = environment.REA_REMOTE_PLATFORM_HOST?.trim() || "127.0.0.1";
    const portText = required(environment, "REA_REMOTE_PLATFORM_PORT");
    if (!/^\d{1,5}$/u.test(portText)) {
      throw new Error(
        "REA_REMOTE_PLATFORM_PORT must be an integer from 1 to 65535",
      );
    }
    const port = Number(portText);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(
        "REA_REMOTE_PLATFORM_PORT must be an integer from 1 to 65535",
      );
    }

    const allowedHostsText =
      environment.REA_REMOTE_PLATFORM_ALLOWED_HOSTS?.trim();
    const allowedHosts = allowedHostsText
      ? mcpAllowedHostsTextSchema.safeParse(allowedHostsText)
      : undefined;
    if (allowedHosts !== undefined && !allowedHosts.success) {
      throw new Error(
        "REA_REMOTE_PLATFORM_ALLOWED_HOSTS must be comma-separated host names or IP addresses without ports or URL components",
      );
    }

    const issuer = parseUrl(
      required(environment, "REA_REMOTE_PLATFORM_ISSUER"),
      "REA_REMOTE_PLATFORM_ISSUER",
    );
    const resource = parseUrl(
      required(environment, "REA_REMOTE_PLATFORM_RESOURCE"),
      "REA_REMOTE_PLATFORM_RESOURCE",
    );
    if (issuer.origin !== resource.origin) {
      throw new Error(
        "Remote platform issuer and resource must share the same origin",
      );
    }

    const databasePath = required(
      environment,
      "REA_REMOTE_PLATFORM_DATABASE_PATH",
    );
    const artifactDirectory = required(
      environment,
      "REA_REMOTE_PLATFORM_ARTIFACT_DIRECTORY",
    );
    if (!isAbsolute(databasePath) || !isAbsolute(artifactDirectory)) {
      throw new Error(
        "Remote platform database and artifact paths must be absolute",
      );
    }
    if (databasePath === artifactDirectory) {
      throw new Error(
        "Remote platform database and artifact paths must be different",
      );
    }

    return {
      enabled: true,
      config: {
        enabled: true,
        host,
        port,
        ...(allowedHosts?.success ? { allowedHosts: allowedHosts.data } : {}),
        issuer: issuer.toString(),
        resource: resource.toString(),
        databasePath,
        artifactDirectory,
      },
    };
  } catch (cause) {
    return {
      enabled: true,
      error:
        cause instanceof Error
          ? cause
          : new Error("Invalid remote platform configuration"),
    };
  }
};
