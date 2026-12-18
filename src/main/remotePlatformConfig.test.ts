import { expect, it } from "vitest";
import { parseRemotePlatformConfig } from "./remotePlatformConfig.js";

const validEnvironment = (): NodeJS.ProcessEnv => ({
  REA_REMOTE_PLATFORM_ENABLED: "true",
  REA_REMOTE_PLATFORM_HOST: "127.0.0.1",
  REA_REMOTE_PLATFORM_PORT: "8787",
  REA_REMOTE_PLATFORM_ISSUER: "https://rea.example",
  REA_REMOTE_PLATFORM_RESOURCE: "https://rea.example/mcp",
  REA_REMOTE_PLATFORM_DATABASE_PATH: "/var/lib/rea/remote.sqlite",
  REA_REMOTE_PLATFORM_ARTIFACT_DIRECTORY: "/var/lib/rea/artifacts",
});

it("keeps the remote platform disabled unless explicitly enabled", () => {
  expect(parseRemotePlatformConfig({})).toEqual({ enabled: false });
  expect(
    parseRemotePlatformConfig({ REA_REMOTE_PLATFORM_ENABLED: "false" }),
  ).toEqual({ enabled: false });
});

it("parses a complete explicit configuration", () => {
  const result = parseRemotePlatformConfig(validEnvironment());
  expect(result).toMatchObject({
    enabled: true,
    config: {
      host: "127.0.0.1",
      port: 8787,
      issuer: "https://rea.example/",
      resource: "https://rea.example/mcp",
      databasePath: "/var/lib/rea/remote.sqlite",
      artifactDirectory: "/var/lib/rea/artifacts",
    },
  });
});

it("fails closed when required settings are missing", () => {
  const environment = validEnvironment();
  delete environment.REA_REMOTE_PLATFORM_DATABASE_PATH;
  const result = parseRemotePlatformConfig(environment);
  expect(result.enabled).toBe(true);
  if ("error" in result) expect(result.error).toBeInstanceOf(Error);
});

it("rejects an issuer and resource on different origins", () => {
  const environment = validEnvironment();
  environment.REA_REMOTE_PLATFORM_RESOURCE = "https://other.example/mcp";
  const result = parseRemotePlatformConfig(environment);
  expect(result.enabled).toBe(true);
  if ("error" in result) {
    expect(result.error.message).toContain("same origin");
  }
});

it("rejects relative storage paths and invalid ports", () => {
  const relativePath = validEnvironment();
  relativePath.REA_REMOTE_PLATFORM_ARTIFACT_DIRECTORY = "./artifacts";
  const pathResult = parseRemotePlatformConfig(relativePath);
  expect(pathResult.enabled).toBe(true);
  if ("error" in pathResult) {
    expect(pathResult.error.message).toContain("absolute");
  }

  const invalidPort = validEnvironment();
  invalidPort.REA_REMOTE_PLATFORM_PORT = "70000";
  const portResult = parseRemotePlatformConfig(invalidPort);
  expect(portResult.enabled).toBe(true);
  if ("error" in portResult) {
    expect(portResult.error.message).toContain("1 to 65535");
  }
});

it("parses allowed host names for a non-loopback listener", () => {
  const environment = validEnvironment();
  environment.REA_REMOTE_PLATFORM_HOST = "0.0.0.0";
  environment.REA_REMOTE_PLATFORM_ALLOWED_HOSTS = "rea.example, mcp.example";
  const result = parseRemotePlatformConfig(environment);
  expect(result).toMatchObject({
    enabled: true,
    config: { allowedHosts: ["rea.example", "mcp.example"] },
  });
});

it("rejects malformed allowed host entries", () => {
  const environment = validEnvironment();
  environment.REA_REMOTE_PLATFORM_ALLOWED_HOSTS = "https://rea.example:443";
  const result = parseRemotePlatformConfig(environment);
  expect(result.enabled).toBe(true);
  if ("error" in result) {
    expect(result.error.message).toContain("ALLOWED_HOSTS");
  }
});

it("rejects plaintext OAuth issuer URLs", () => {
  const environment = validEnvironment();
  environment.REA_REMOTE_PLATFORM_ISSUER = "http://rea.example";
  environment.REA_REMOTE_PLATFORM_RESOURCE = "http://rea.example/mcp";
  const result = parseRemotePlatformConfig(environment);
  expect(result.enabled).toBe(true);
  if ("error" in result) {
    expect(result.error.message).toContain("HTTPS");
  }
});
