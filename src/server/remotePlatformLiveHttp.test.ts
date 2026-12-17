import { createHash, randomBytes } from "node:crypto";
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
    directories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })),
  );
});

it("completes OAuth authorization, PKCE, refresh rotation, and MCP bearer checks over live HTTP", async () => {
  const directory = await mkdtemp(join(tmpdir(), "rea-remote-http-"));
  directories.push(directory);
  const issuer = "https://127.0.0.1";
  const runtime = await createRemotePlatformRuntime({
    databasePath: join(directory, "runtime.sqlite"),
    artifactDirectory: join(directory, "artifacts"),
    issuer,
    resource: `${issuer}/mcp`,
    secureCookies: true,
    argon2id: { hash: async () => "$test$hash", verify: async () => true },
  });
  const listener = await serveStreamableHttp({
    host: "127.0.0.1",
    port: 0,
    routes: runtime.http.routes,
    authorizeMcpRequest: runtime.http.authorizeMcpRequest,
    createMcpServer: async () => new RequestTrackingMcpServer({
      name: "rea-live-http-smoke-test",
      version: "1.0.0",
    }),
  });

  try {
    const base = new URL(listener.url).origin;
    const authorizationMetadata = await fetch(`${base}/.well-known/oauth-authorization-server`);
    expect(authorizationMetadata.status).toBe(200);
    const metadata = await authorizationMetadata.json() as Record<string, unknown>;
    expect(metadata.issuer).toBe(issuer);
    expect(metadata.registration_endpoint).toBe(`${issuer}/oauth/register`);
    expect(metadata.code_challenge_methods_supported).toEqual(["S256"]);

    const protectedResource = await fetch(`${base}/.well-known/oauth-protected-resource/mcp`);
    expect(protectedResource.status).toBe(200);
    const resourceMetadata = await protectedResource.json() as Record<string, unknown>;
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
    const client = await registration.json() as Record<string, unknown>;
    expect(client.client_id).toEqual(expect.any(String));
    expect(client.redirect_uris).toEqual(["https://chatgpt.com/connector/oauth/callback"]);

    await runtime.ownerSetup.createOwner({
      username: "owner",
      password: "long-live-http-test-password",
    });
    const ownerSession = runtime.sessions.create();
    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier, "ascii").digest("base64url");
    const state = randomBytes(18).toString("base64url");
    const redirectUri = "https://chatgpt.com/connector/oauth/callback";
    const resource = `${issuer}/mcp`;
    const authorizeUrl = new URL("/oauth/authorize", base);
    for (const [key, value] of Object.entries({
      client_id: String(client.client_id),
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "rea:read offline_access",
      state,
      code_challenge: challenge,
      code_challenge_method: "S256",
      resource,
    })) authorizeUrl.searchParams.set(key, value);

    const consent = await fetch(authorizeUrl, {
      headers: { cookie: `rea_owner_session=${ownerSession.token}` },
      redirect: "manual",
    });
    expect(consent.status).toBe(200);
    const html = await consent.text();
    const csrf = /name="csrf" value="([^"]+)"/u.exec(html)?.[1];
    const csrfCookie = consent.headers.get("set-cookie")?.split(";")[0];
    expect(csrf).toBeTruthy();
    expect(csrfCookie).toContain("rea_oauth_csrf=");

    const approved = await fetch(`${base}/oauth/authorize`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: `rea_owner_session=${ownerSession.token}; ${csrfCookie}`,
        origin: issuer,
      },
      body: new URLSearchParams({
        client_id: String(client.client_id),
        redirect_uri: redirectUri,
        response_type: "code",
        scope: "rea:read offline_access",
        state,
        code_challenge: challenge,
        code_challenge_method: "S256",
        resource,
        csrf: csrf!,
        decision: "approve",
      }),
      redirect: "manual",
    });
    expect(approved.status).toBe(302);
    const callback = new URL(approved.headers.get("location")!);
    expect(callback.origin + callback.pathname).toBe(redirectUri);
    expect(callback.searchParams.get("state")).toBe(state);
    const code = callback.searchParams.get("code");
    expect(code).toBeTruthy();

    const exchange = async (grant: Record<string, string>) => fetch(`${base}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(grant),
    });
    const tokenResponse = await exchange({
      grant_type: "authorization_code",
      client_id: String(client.client_id),
      code: code!,
      redirect_uri: redirectUri,
      code_verifier: verifier,
      resource,
    });
    expect(tokenResponse.status).toBe(200);
    const tokens = await tokenResponse.json() as {
      access_token: string;
      refresh_token: string;
      scope: string;
    };
    expect(tokens.scope).toContain("rea:read");

    const replayCode = await exchange({
      grant_type: "authorization_code",
      client_id: String(client.client_id),
      code: code!,
      redirect_uri: redirectUri,
      code_verifier: verifier,
      resource,
    });
    expect(replayCode.status).toBe(400);

    const makeMcpRequest = (token: string, id: number) => new Request(`${issuer}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id,
        method: "tools/call",
        params: { name: "test" },
      }),
    });
    const authenticated = await runtime.http.authorizeMcpRequest(makeMcpRequest(tokens.access_token, 1));
    expect(authenticated).toMatchObject({
      clientId: client.client_id,
      scopes: expect.arrayContaining(["rea:read"]),
    });

    const rotatedResponse = await exchange({
      grant_type: "refresh_token",
      client_id: String(client.client_id),
      refresh_token: tokens.refresh_token,
      resource,
    });
    expect(rotatedResponse.status).toBe(200);
    const rotated = await rotatedResponse.json() as {
      access_token: string;
      refresh_token: string;
    };
    const rotatedAuth = await runtime.http.authorizeMcpRequest(makeMcpRequest(rotated.access_token, 2));
    expect(rotatedAuth).toMatchObject({ clientId: client.client_id });

    const reused = await exchange({
      grant_type: "refresh_token",
      client_id: String(client.client_id),
      refresh_token: tokens.refresh_token,
      resource,
    });
    expect(reused.status).toBe(400);
    const revokedFamilyAuth = await runtime.http.authorizeMcpRequest(makeMcpRequest(rotated.access_token, 3));
    expect(revokedFamilyAuth).toBeInstanceOf(Response);
  } finally {
    await listener.close();
    runtime.close();
  }
});
