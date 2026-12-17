import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { createRemotePlatformRuntime } from "../remote-platform/runtime/createRemotePlatformRuntime.js";
import { serveStreamableHttp } from "./http/serveStreamableHttp.js";
import { RequestTrackingMcpServer } from "./RequestTrackingMcpServer.js";

const directories: string[] = [];
afterEach(async () => {
  await Promise.all(
    directories
      .splice(0)
      .map((directory) => rm(directory, { recursive: true, force: true })),
  );
});

it("serves live OAuth discovery and public-client registration over HTTP", async () => {
  const directory = await mkdtemp(join(tmpdir(), "rea-remote-http-"));
  directories.push(directory);
  const issuer = "https://127.0.0.1";
  const runtime = await createRemotePlatformRuntime({
    databasePath: join(directory, "runtime.sqlite"),
    artifactDirectory: join(directory, "artifacts"),
    issuer,
    resource: `${issuer}/mcp`,
    secureCookies: true,
    argon2id: {
      hash: async () => "$test$hash",
      verify: async () => true,
    },
  });
  const listener = await serveStreamableHttp({
    host: "127.0.0.1",
    port: 0,
    routes: runtime.http.routes,
    authorizeMcpRequest: runtime.http.authorizeMcpRequest,
    createMcpServer: async () =>
      new RequestTrackingMcpServer({
        name: "rea-live-http-smoke-test",
        version: "1.0.0",
      }),
  });

  try {
    const base = new URL(listener.url).origin;
    const authorizationMetadata = await fetch(
      `${base}/.well-known/oauth-authorization-server`,
    );
    expect(authorizationMetadata.status).toBe(200);
    const metadata = (await authorizationMetadata.json()) as Record<
      string,
      unknown
    >;
    expect(metadata.issuer).toBe(issuer);
    expect(metadata.registration_endpoint).toBe(`${issuer}/oauth/register`);
    expect(metadata.code_challenge_methods_supported).toEqual(["S256"]);

    const protectedResource = await fetch(
      `${base}/.well-known/oauth-protected-resource/mcp`,
    );
    expect(protectedResource.status).toBe(200);
    const resourceMetadata = (await protectedResource.json()) as Record<
      string,
      unknown
    >;
    expect(resourceMetadata.resource).toBe(`${issuer}/mcp`);
    expect(resourceMetadata.authorization_servers).toEqual([issuer]);

    const registration = await fetch(`${base}/oauth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_name: "ChatGPT live smoke test",
        redirect_uris: ["https://chatgpt.com/connector/oauth/callback"],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      }),
    });
    expect(registration.status).toBe(201);
    const client = (await registration.json()) as Record<string, unknown>;
    expect(client.client_id).toEqual(expect.any(String));
    expect(client.redirect_uris).toEqual([
      "https://chatgpt.com/connector/oauth/callback",
    ]);
  } finally {
    await listener.close();
    runtime.close();
  }
});
