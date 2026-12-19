import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { createHash, randomBytes } from "node:crypto";
import {
  Client,
  StreamableHTTPClientTransport,
} from "@modelcontextprotocol/client";
import { z } from "zod";
import { EvidenceMcpServer } from "./EvidenceMcpServer.js";
import { createToolResultDelivery } from "./toolResult.js";
import { createRemotePlatformRuntime } from "../remote-platform/runtime/createRemotePlatformRuntime.js";
import { serveStreamableHttp } from "./http/serveStreamableHttp.js";

const directories: string[] = [];
afterEach(async () => {
  await Promise.all(
    directories
      .splice(0)
      .map((directory) => rm(directory, { recursive: true, force: true })),
  );
});

type LiveRuntime = Awaited<ReturnType<typeof createRemotePlatformRuntime>>;
type LiveClient = Record<string, unknown>;
type LiveTokens = {
  access_token: string;
  refresh_token: string;
  scope: string;
  authorizationCode: string;
  codeVerifier: string;
};

const issueLiveTokens = async (input: {
  runtime: LiveRuntime;
  base: string;
  issuer: string;
  client: LiveClient;
  requestedScope?: string;
  setupOwner?: boolean;
}): Promise<LiveTokens> => {
  const { runtime, base, issuer, client } = input;
  const requestedScope =
    input.requestedScope ?? "rea:read rea:execute offline_access";
  if (input.setupOwner !== false)
    await runtime.ownerSetup.createOwner({
      username: "owner",
      password: "long-live-http-test-password",
    });
  const ownerSession = runtime.sessions.create();
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256")
    .update(verifier, "ascii")
    .digest("base64url");
  const state = randomBytes(18).toString("base64url");
  const authorizeUrl = new URL("/oauth/authorize", base);
  for (const [key, value] of Object.entries({
    client_id: String(client.client_id),
    redirect_uri: "https://chatgpt.com/connector_platform_oauth_redirect",
    response_type: "code",
    scope: requestedScope,
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
    resource: `${issuer}/mcp`,
  }))
    authorizeUrl.searchParams.set(key, value);

  const invalidAuthorizeUrl = new URL(authorizeUrl);
  invalidAuthorizeUrl.searchParams.set("code_challenge_method", "plain");
  const invalidAuthorization = await fetch(invalidAuthorizeUrl, {
    headers: { cookie: "rea_owner_session=" + ownerSession.token },
    redirect: "manual",
  });
  expect(invalidAuthorization.status).toBe(302);
  const invalidCallback = new URL(
    invalidAuthorization.headers.get("location")!,
  );
  expect(invalidCallback.searchParams.get("error")).toBe("invalid_request");
  expect(invalidCallback.searchParams.get("state")).toBe(state);
  expect(invalidCallback.searchParams.get("iss")).toBe(issuer);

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

  const approval = new URLSearchParams({
    client_id: String(client.client_id),
    redirect_uri: "https://chatgpt.com/connector_platform_oauth_redirect",
    response_type: "code",
    scope: requestedScope,
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
    resource: `${issuer}/mcp`,
    csrf: csrf!,
    decision: "approve",
  });
  const approved = await fetch(`${base}/oauth/authorize`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      cookie: `rea_owner_session=${ownerSession.token}; ${csrfCookie}`,
      origin: issuer,
    },
    body: approval,
    redirect: "manual",
  });
  expect(approved.status).toBe(302);
  const callback = new URL(approved.headers.get("location")!);
  expect(callback.origin + callback.pathname).toBe(
    "https://chatgpt.com/connector_platform_oauth_redirect",
  );
  expect(callback.searchParams.get("state")).toBe(state);
  expect(callback.searchParams.get("iss")).toBe(issuer);
  const code = callback.searchParams.get("code");
  expect(code).toBeTruthy();

  const denial = new URLSearchParams(approval);
  denial.set("decision", "deny");
  const denied = await fetch(base + "/oauth/authorize", {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      cookie: "rea_owner_session=" + ownerSession.token + "; " + csrfCookie,
      origin: issuer,
    },
    body: denial,
    redirect: "manual",
  });
  expect(denied.status).toBe(302);
  const deniedCallback = new URL(denied.headers.get("location")!);
  expect(deniedCallback.searchParams.get("error")).toBe("access_denied");
  expect(deniedCallback.searchParams.get("state")).toBe(state);
  expect(deniedCallback.searchParams.get("iss")).toBe(issuer);

  const invalidScope = new URLSearchParams(approval);
  invalidScope.set("scope", "rea:unknown");
  const invalidScopeResponse = await fetch(base + "/oauth/authorize", {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      cookie: "rea_owner_session=" + ownerSession.token + "; " + csrfCookie,
      origin: issuer,
    },
    body: invalidScope,
    redirect: "manual",
  });
  expect(invalidScopeResponse.status).toBe(302);
  const invalidScopeCallback = new URL(
    invalidScopeResponse.headers.get("location")!,
  );
  expect(invalidScopeCallback.searchParams.get("error")).toBe("invalid_scope");
  expect(invalidScopeCallback.searchParams.get("state")).toBe(state);
  expect(invalidScopeCallback.searchParams.get("iss")).toBe(issuer);

  const tokenResponse = await fetch(`${base}/oauth/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: String(client.client_id),
      code: code!,
      redirect_uri: "https://chatgpt.com/connector_platform_oauth_redirect",
      code_verifier: verifier,
      resource: `${issuer}/mcp`,
    }),
  });
  expect(tokenResponse.status).toBe(200);
  const tokens = (await tokenResponse.json()) as {
    access_token: string;
    refresh_token: string;
    scope: string;
  };
  if (requestedScope.includes("rea:read"))
    expect(tokens.scope).toContain("rea:read");
  if (requestedScope.includes("rea:execute"))
    expect(tokens.scope).toContain("rea:execute");
  if (requestedScope.includes("dev:read"))
    expect(tokens.scope).toContain("dev:read");
  return { ...tokens, authorizationCode: code!, codeVerifier: verifier };
};

const exerciseMcpProtocol = async (
  base: string,
  accessToken: string,
): Promise<void> => {
  const anonymousTransport = new StreamableHTTPClientTransport(
    new URL(base + "/mcp"),
  );
  const anonymousClient = new Client({
    name: "rea-protocol-anonymous",
    version: "1",
  });
  await anonymousClient.connect(anonymousTransport);
  const advertised = await anonymousClient.listTools();
  const probe = advertised.tools.find((tool) => tool.name === "protocol_probe");
  expect(probe).toBeDefined();
  expect(probe?._meta?.securitySchemes).toEqual([
    { type: "oauth2", scopes: ["rea:execute", "rea:read"] },
  ]);
  const anonymousCall = await anonymousClient.callTool({
    name: "protocol_probe",
    arguments: { value: "anonymous" },
  });
  expect(anonymousCall.isError).toBe(true);
  expect(anonymousCall._meta?.["mcp/www_authenticate"]).toEqual([
    expect.stringContaining('error="invalid_token"'),
  ]);
  await anonymousClient.close();

  const authenticatedTransport = new StreamableHTTPClientTransport(
    new URL(base + "/mcp"),
    { authProvider: { token: async () => accessToken } },
  );
  const authenticatedClient = new Client({
    name: "rea-protocol-authenticated",
    version: "1",
  });
  await authenticatedClient.connect(authenticatedTransport);
  const successfulCall = await authenticatedClient.callTool({
    name: "protocol_probe",
    arguments: { value: "authorized" },
  });
  expect(successfulCall.isError).not.toBe(true);
  expect(successfulCall.content).toEqual([
    { type: "text", text: "probe:authorized" },
  ]);
  await authenticatedClient.close();

  const invalidBearerResponse = await fetch(base + "/mcp", {
    method: "POST",
    headers: {
      accept: "application/json, text/event-stream",
      "content-type": "application/json",
      authorization: "Bearer invalid-token-for-protocol-test",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 44,
      method: "initialize",
      params: {
        protocolVersion: "2025-11-25",
        capabilities: {},
        clientInfo: { name: "invalid-token-probe", version: "1" },
      },
    }),
  });
  expect(invalidBearerResponse.status).toBe(401);
  expect(invalidBearerResponse.headers.get("www-authenticate")).toContain(
    "resource_metadata=",
  );
  await invalidBearerResponse.body?.cancel();
};

const exerciseInsufficientScope = async (
  base: string,
  readOnlyAccessToken: string,
): Promise<void> => {
  const transport = new StreamableHTTPClientTransport(new URL(base + "/mcp"), {
    authProvider: { token: async () => readOnlyAccessToken },
  });
  const client = new Client({
    name: "rea-protocol-insufficient-scope",
    version: "1",
  });
  await client.connect(transport);
  const result = await client.callTool({
    name: "protocol_probe",
    arguments: { value: "read-only" },
  });
  expect(result.isError).toBe(true);
  expect(result.content).toEqual([
    {
      type: "text",
      text: "The following OAuth scopes are required: rea:execute",
    },
  ]);
  const challenges = result._meta?.["mcp/www_authenticate"];
  expect(challenges).toEqual([
    expect.stringContaining('error="insufficient_scope"'),
  ]);
  expect(String(challenges)).toContain('scope="rea:execute rea:read"');
  await client.close();
};

const exerciseDevelopmentScope = async (
  base: string,
  accessToken: string,
  expectedText: string,
): Promise<void> => {
  const transport = new StreamableHTTPClientTransport(new URL(base + "/mcp"), {
    authProvider: { token: async () => accessToken },
  });
  const client = new Client({ name: "rea-development-scope", version: "1" });
  await client.connect(transport);
  try {
    const result = await client.callTool({
      name: "dev_read_probe",
      arguments: { value: "development" },
    });
    if (expectedText === "allowed") {
      expect(result.isError).not.toBe(true);
      expect(result.content).toEqual([{ type: "text", text: "dev:development" }]);
    } else {
      expect(result.isError).toBe(true);
      expect(result.content).toEqual([
        { type: "text", text: "The following OAuth scopes are required: dev:read" },
      ]);
      expect(String(result._meta?.["mcp/www_authenticate"])).toContain('scope="dev:read"');
    }
  } finally {
    await client.close();
  }
};

const verifyTokenLifecycle = async (input: {
  runtime: LiveRuntime;
  base: string;
  issuer: string;
  client: LiveClient;
  tokens: LiveTokens;
}): Promise<void> => {
  const { runtime, base, issuer, client, tokens } = input;
  const replayCode = await fetch(`${base}/oauth/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: String(client.client_id),
      code: tokens.authorizationCode,
      redirect_uri: "https://chatgpt.com/connector_platform_oauth_redirect",
      code_verifier: tokens.codeVerifier,
      resource: `${issuer}/mcp`,
    }),
  });
  expect(replayCode.status).toBe(400);

  const authenticated = await runtime.http.authorizeMcpRequest(
    new Request(`${issuer}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${tokens.access_token}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "test" },
      }),
    }),
  );
  expect(authenticated).toMatchObject({
    clientId: client.client_id,
    scopes: expect.arrayContaining(["rea:read"]),
  });

  const rotatedResponse = await fetch(`${base}/oauth/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "refresh_token",
      client_id: String(client.client_id),
      refresh_token: tokens.refresh_token,
      resource: `${issuer}/mcp`,
    }),
  });
  expect(rotatedResponse.status).toBe(200);
  const rotated = (await rotatedResponse.json()) as {
    access_token: string;
    refresh_token: string;
  };
  const rotatedAuth = await runtime.http.authorizeMcpRequest(
    new Request(`${issuer}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${rotated.access_token}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "test" },
      }),
    }),
  );
  expect(rotatedAuth).toMatchObject({ clientId: client.client_id });

  const reused = await fetch(`${base}/oauth/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "refresh_token",
      client_id: String(client.client_id),
      refresh_token: tokens.refresh_token,
      resource: `${issuer}/mcp`,
    }),
  });
  expect(reused.status).toBe(400);
  const revokedFamilyAuth = await runtime.http.authorizeMcpRequest(
    new Request(`${issuer}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${rotated.access_token}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "test" },
      }),
    }),
  );
  expect(revokedFamilyAuth).toBeInstanceOf(Response);
};

it("serves live OAuth and authenticated MCP protocol operations over HTTP", async () => {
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
    createMcpServer: async () => {
      const server = new EvidenceMcpServer(
        { name: "rea-live-http-smoke-test", version: "1.0.0" },
        {},
        undefined,
        createToolResultDelivery(undefined),
      );
      server.enableRemoteOAuth(
        runtime.http.remoteOAuthScopes,
        runtime.http.remoteOAuthResourceMetadataUrl,
      );
      server.registerTool(
        "protocol_probe",
        {
          description: "Return a fixed protocol test value",
          inputSchema: z.object({ value: z.string() }),
        },
        ({ value }) => ({
          content: [{ type: "text", text: "probe:" + value }],
        }),
      );
      server.registerTool(
        "dev_read_probe",
        {
          description: "Verify a development-only OAuth scope",
          inputSchema: z.object({ value: z.string() }),
          requiredOAuthScopes: ["dev:read"],
        },
        ({ value }) => ({
          content: [{ type: "text", text: "dev:" + value }],
        }),
      );
      return server;
    },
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
    expect(metadata.authorization_response_iss_parameter_supported).toBe(true);
    expect(metadata.scopes_supported).toEqual(expect.arrayContaining(["dev:read", "dev:write", "dev:execute", "dev:deploy"]));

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
        redirect_uris: [
          "https://chatgpt.com/connector_platform_oauth_redirect",
        ],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      }),
    });
    expect(registration.status).toBe(201);
    const client = (await registration.json()) as Record<string, unknown>;
    expect(client.client_id).toEqual(expect.any(String));
    expect(client.redirect_uris).toEqual([
      "https://chatgpt.com/connector_platform_oauth_redirect",
    ]);

    const tokens = await issueLiveTokens({ runtime, base, issuer, client });
    await exerciseMcpProtocol(base, tokens.access_token);
    const readOnlyTokens = await issueLiveTokens({
      runtime,
      base,
      issuer,
      client,
      requestedScope: "rea:read offline_access",
      setupOwner: false,
    });
    expect(readOnlyTokens.scope).toContain("rea:read");
    expect(readOnlyTokens.scope).not.toContain("rea:execute");
    await exerciseInsufficientScope(base, readOnlyTokens.access_token);
    await exerciseDevelopmentScope(base, tokens.access_token, "insufficient");
    const developmentTokens = await issueLiveTokens({
      runtime,
      base,
      issuer,
      client,
      requestedScope: "dev:read offline_access",
      setupOwner: false,
    });
    await exerciseDevelopmentScope(base, developmentTokens.access_token, "allowed");
    await verifyTokenLifecycle({ runtime, base, issuer, client, tokens });
  } finally {
    await listener.close();
    runtime.close();
  }
});
