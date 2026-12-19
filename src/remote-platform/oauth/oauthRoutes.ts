import { randomBytes, timingSafeEqual } from "node:crypto";
import type { StreamableHttpRoute } from "../../server/http/serveStreamableHttp.js";
import {
  requireBearerAuth,
  OAuthError as McpOAuthError,
  OAuthErrorCode,
} from "@modelcontextprotocol/server";
import type { McpRequestContext } from "@modelcontextprotocol/server";

import {
  OAuthAuthorizationServer,
  OAuthError,
} from "./oauthAuthorizationServer.js";

type McpAuthInfo = NonNullable<McpRequestContext["authInfo"]>;

const OAUTH_CSRF_COOKIE = "rea_oauth_csrf";
const utf8Equal = (left: string, right: string): boolean => {
  const a = Buffer.from(left, "utf8");
  const b = Buffer.from(right, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
};

const cookieValue = (request: Request, name: string): string | undefined => {
  const header = request.headers.get("cookie") ?? "";
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() === name) {
      return decodeURIComponent(part.slice(separator + 1).trim());
    }
  }
  return undefined;
};

const json = (
  value: unknown,
  status = 200,
  headers: Record<string, string> = {},
): Response =>
  Response.json(value, {
    status,
    headers: {
      "cache-control": "no-store",
      ...Object.fromEntries(new Headers(headers)),
    },
  });

const oauthError = (error: unknown): Response => {
  if (error instanceof OAuthError) {
    return json(
      { error: error.code, error_description: error.message },
      error.status,
    );
  }
  return json(
    { error: "server_error", error_description: "OAuth request failed" },
    500,
  );
};

const redirectAuthorizationError = (
  callback: URL,
  state: string,
  error: unknown,
  issuer: string,
): Response => {
  const knownError = error instanceof OAuthError ? error : undefined;
  callback.searchParams.set("error", knownError?.code ?? "server_error");
  callback.searchParams.set(
    "error_description",
    knownError?.message ?? "Authorization request failed",
  );
  if (state) callback.searchParams.set("state", state);
  callback.searchParams.set("iss", issuer);
  return Response.redirect(callback, 302);
};

const htmlEscape = (value: string): string =>
  value.replace(
    /[&<>"']/gu,
    (character) =>
      ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      })[character] ?? character,
  );

const readTextLimited = async (
  request: Request,
  maxBytes: number,
): Promise<string> => {
  const declaredLength = Number(request.headers.get("content-length") ?? "0");
  if (declaredLength > maxBytes)
    throw new OAuthError("invalid_request", "Request body is too large");
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new OAuthError("invalid_request", "Request body is too large");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
};

const parseForm = async (request: Request): Promise<URLSearchParams> => {
  const type = request.headers
    .get("content-type")
    ?.split(";")[0]
    ?.trim()
    .toLowerCase();
  if (type !== "application/x-www-form-urlencoded") {
    throw new OAuthError(
      "invalid_request",
      "Expected application/x-www-form-urlencoded",
    );
  }
  const body = await readTextLimited(request, 16 * 1024);
  return new URLSearchParams(body);
};

const required = (params: URLSearchParams, name: string): string => {
  const value = params.get(name);
  if (!value) throw new OAuthError("invalid_request", `Missing ${name}`);
  return value;
};

const resourceMetadata = (issuer: string, resource: string) => ({
  resource,
  authorization_servers: [issuer],
  bearer_methods_supported: ["header"],
  scopes_supported: ["rea:read", "rea:execute", "dev:read", "dev:write", "dev:execute", "dev:deploy", "offline_access"],
});

export interface OAuthRouteOptions {
  readonly issuer: string;
  readonly resource: string;
  readonly service: OAuthAuthorizationServer;
  readonly authenticateOwner: (request: Request) => boolean | Promise<boolean>;
  readonly loginPath?: string;
}

const registrationTimes: number[] = [];

export const createOAuthRoutes = (
  options: OAuthRouteOptions,
): readonly StreamableHttpRoute[] => {
  const issuer = new URL(options.issuer).origin;
  const resource = new URL(options.resource).toString().replace(/\/$/u, "");
  const loginPath = options.loginPath ?? "/login";
  const authorizationServerMetadata = {
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    token_endpoint: `${issuer}/oauth/token`,
    registration_endpoint: `${issuer}/oauth/register`,
    revocation_endpoint: `${issuer}/oauth/revoke`,
    response_types_supported: ["code"],
    response_modes_supported: ["query"],
    authorization_response_iss_parameter_supported: true,
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    scopes_supported: ["rea:read", "rea:execute", "offline_access"],
    service_documentation: "https://github.com/dawoodalbarakani/rea-remote-mcp",
  };

  const routes: StreamableHttpRoute[] = [
    {
      method: "GET",
      path: "/.well-known/oauth-authorization-server",
      handle: () => json(authorizationServerMetadata),
    },
    {
      method: "GET",
      path: "/.well-known/oauth-protected-resource",
      handle: () => json(resourceMetadata(issuer, resource)),
    },
    {
      method: "GET",
      path: "/.well-known/oauth-protected-resource/mcp",
      handle: () => json(resourceMetadata(issuer, resource)),
    },
    {
      method: "POST",
      path: "/oauth/register",
      handle: async (request) => {
        try {
          const now = Date.now();
          while (
            registrationTimes.length > 0 &&
            (registrationTimes[0] ?? now) <= now - 60_000
          )
            registrationTimes.shift();
          if (registrationTimes.length >= 20) {
            return json(
              {
                error: "rate_limited",
                error_description: "Client registration rate limit exceeded",
              },
              429,
              { "retry-after": "60" },
            );
          }
          registrationTimes.push(now);
          const contentType = request.headers
            .get("content-type")
            ?.split(";")[0]
            ?.trim();
          if (contentType !== "application/json") {
            throw new OAuthError(
              "invalid_client_metadata",
              "Expected application/json",
            );
          }
          const rawBody = await readTextLimited(request, 16 * 1024);
          let metadata: {
            client_name?: unknown;
            redirect_uris?: unknown;
            grant_types?: unknown;
            response_types?: unknown;
            token_endpoint_auth_method?: unknown;
          };
          try {
            metadata = JSON.parse(rawBody) as typeof metadata;
          } catch {
            throw new OAuthError(
              "invalid_client_metadata",
              "Client metadata must be valid JSON",
            );
          }
          if (
            metadata.grant_types !== undefined &&
            (!Array.isArray(metadata.grant_types) ||
              metadata.grant_types.some(
                (v) => v !== "authorization_code" && v !== "refresh_token",
              ))
          )
            throw new OAuthError(
              "invalid_client_metadata",
              "Unsupported grant type",
            );
          if (
            metadata.response_types !== undefined &&
            (!Array.isArray(metadata.response_types) ||
              metadata.response_types.some((v) => v !== "code"))
          )
            throw new OAuthError(
              "invalid_client_metadata",
              "Only authorization code response is supported",
            );
          if (
            metadata.token_endpoint_auth_method !== undefined &&
            metadata.token_endpoint_auth_method !== "none"
          ) {
            throw new OAuthError(
              "invalid_client_metadata",
              "Only public clients using token_endpoint_auth_method none are supported",
            );
          }
          if (
            typeof metadata.client_name !== "string" ||
            !Array.isArray(metadata.redirect_uris) ||
            metadata.redirect_uris.some((uri) => typeof uri !== "string")
          ) {
            throw new OAuthError(
              "invalid_client_metadata",
              "client_name and redirect_uris are required",
            );
          }
          const client = options.service.registerClient({
            clientName: metadata.client_name,
            redirectUris: metadata.redirect_uris as string[],
          });
          return json(
            {
              client_id: client.clientId,
              client_name: client.clientName,
              redirect_uris: client.redirectUris,
              grant_types: ["authorization_code", "refresh_token"],
              response_types: ["code"],
              token_endpoint_auth_method: "none",
            },
            201,
          );
        } catch (error) {
          return oauthError(error);
        }
      },
    },
    {
      method: "GET",
      path: "/oauth/authorize",
      handle: async (request) => {
        let validatedCallback: URL | undefined;
        let state = "";
        try {
          const authenticated = await options.authenticateOwner(request);
          if (!authenticated) {
            const login = new URL(loginPath, issuer);
            const current = new URL(request.url);
            login.searchParams.set(
              "return_to",
              current.pathname + current.search,
            );
            return Response.redirect(login, 302);
          }
          const url = new URL(request.url);
          const client = options.service.getClient(
            required(url.searchParams, "client_id"),
          );
          const redirectUri = required(url.searchParams, "redirect_uri");
          if (!client.redirectUris.includes(redirectUri)) {
            throw new OAuthError(
              "invalid_request",
              "Redirect URI does not exactly match registration",
            );
          }
          validatedCallback = new URL(redirectUri);
          state = url.searchParams.get("state") ?? "";
          if (required(url.searchParams, "response_type") !== "code") {
            throw new OAuthError(
              "unsupported_response_type",
              "Only code response type is supported",
            );
          }
          if (required(url.searchParams, "code_challenge_method") !== "S256") {
            throw new OAuthError("invalid_request", "PKCE S256 is required");
          }
          const csrf = randomBytes(32).toString("base64url");
          const fields = [
            "client_id",
            "redirect_uri",
            "response_type",
            "scope",
            "state",
            "code_challenge",
            "code_challenge_method",
            "resource",
          ]
            .map((name) => {
              const value = url.searchParams.get(name) ?? "";
              return `<input type="hidden" name="${name}" value="${htmlEscape(value)}">`;
            })
            .join("");
          const page = `<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>تفويض اتصال REA</title><style>body{font:16px system-ui;max-width:560px;margin:8vh auto;padding:24px;color:#161616}main{border:1px solid #ddd;border-radius:12px;padding:24px}button{padding:12px 20px;margin:8px;border:0;border-radius:6px;cursor:pointer}button[type=submit]{background:#0f62fe;color:white}.muted{color:#525252}</style><main><h1>السماح بالاتصال بـ REA</h1><p>يطلب <strong>${htmlEscape(client.clientName)}</strong> الوصول إلى REA.</p><p class="muted">Scopes: ${htmlEscape(url.searchParams.get("scope") ?? "")}</p><p>لن تتم مشاركة كلمة مرور المالك أو مفتاح الموافقة مع التطبيق.</p><form method="post" action="/oauth/authorize">${fields}<input type="hidden" name="csrf" value="${csrf}"><button type="submit" name="decision" value="approve">موافقة</button><button type="submit" name="decision" value="deny">رفض</button></form></main></html>`;
          return new Response(page, {
            headers: {
              "content-type": "text/html; charset=utf-8",
              "cache-control": "no-store",
              "content-security-policy":
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
              "set-cookie": `${OAUTH_CSRF_COOKIE}=${csrf}; Path=/oauth/authorize; HttpOnly; Secure; SameSite=Strict; Max-Age=300`,
              "x-content-type-options": "nosniff",
              "referrer-policy": "no-referrer",
            },
          });
        } catch (error) {
          if (validatedCallback)
            return redirectAuthorizationError(
              validatedCallback,
              state,
              error,
              issuer,
            );
          return oauthError(error);
        }
      },
    },
    {
      method: "POST",
      path: "/oauth/authorize",
      handle: async (request) => {
        let validatedCallback: URL | undefined;
        let state = "";
        try {
          if (!(await options.authenticateOwner(request))) {
            throw new OAuthError(
              "access_denied",
              "Owner authentication is required",
              401,
            );
          }
          const origin = request.headers.get("origin");
          if (origin && origin !== issuer)
            throw new OAuthError(
              "invalid_request",
              "Cross-origin authorization request rejected",
            );
          const form = await parseForm(request);
          const csrfCookie = cookieValue(request, OAUTH_CSRF_COOKIE);
          const csrfForm = required(form, "csrf");
          if (!csrfCookie || !utf8Equal(csrfCookie, csrfForm)) {
            throw new OAuthError("invalid_request", "CSRF validation failed");
          }
          const clientId = required(form, "client_id");
          const redirectUri = required(form, "redirect_uri");
          state = form.get("state") ?? "";
          const client = options.service.getClient(clientId);
          if (!client.redirectUris.includes(redirectUri)) {
            throw new OAuthError(
              "invalid_request",
              "Redirect URI does not exactly match registration",
            );
          }
          validatedCallback = new URL(redirectUri);
          const callback = validatedCallback;
          if (form.get("decision") !== "approve") {
            callback.searchParams.set("error", "access_denied");
            if (state) callback.searchParams.set("state", state);
            callback.searchParams.set("iss", issuer);
            return Response.redirect(callback, 302);
          }
          const code = options.service.createAuthorizationCode({
            clientId,
            redirectUri,
            codeChallenge: required(form, "code_challenge"),
            codeChallengeMethod: required(form, "code_challenge_method"),
            scope: form.get("scope") ?? "rea:read",
            resource: required(form, "resource"),
          });
          callback.searchParams.set("code", code.code);
          if (state) callback.searchParams.set("state", state);
          callback.searchParams.set("iss", issuer);
          return Response.redirect(callback, 302);
        } catch (error) {
          if (validatedCallback)
            return redirectAuthorizationError(
              validatedCallback,
              state,
              error,
              issuer,
            );
          return oauthError(error);
        }
      },
    },
    {
      method: "POST",
      path: "/oauth/token",
      handle: async (request) => {
        try {
          const form = await parseForm(request);
          const grantType = required(form, "grant_type");
          if (grantType === "authorization_code") {
            return json(
              options.service.exchangeAuthorizationCode({
                clientId: required(form, "client_id"),
                code: required(form, "code"),
                redirectUri: required(form, "redirect_uri"),
                codeVerifier: required(form, "code_verifier"),
                resource: required(form, "resource"),
              }),
            );
          }
          if (grantType === "refresh_token") {
            return json(
              options.service.refresh({
                clientId: required(form, "client_id"),
                refreshToken: required(form, "refresh_token"),
                resource: required(form, "resource"),
              }),
            );
          }
          throw new OAuthError(
            "unsupported_grant_type",
            "Grant type is not supported",
          );
        } catch (error) {
          return oauthError(error);
        }
      },
    },
    {
      method: "POST",
      path: "/oauth/revoke",
      handle: async (request) => {
        try {
          const form = await parseForm(request);
          options.service.revokeToken(required(form, "token"));
          return new Response(null, {
            status: 200,
            headers: { "cache-control": "no-store" },
          });
        } catch (error) {
          return oauthError(error);
        }
      },
    },
  ];
  return routes;
};

export interface McpBearerAuthenticatorOptions {
  readonly service: OAuthAuthorizationServer;
  readonly resource: string;
  readonly resourceMetadataUrl: string;
}

const PUBLIC_MCP_METHODS = new Set([
  "initialize",
  "notifications/initialized",
  "ping",
  "tools/list",
  "resources/list",
  "resources/templates/list",
  "prompts/list",
]);

const isRecordValue = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const readMcpMethods = async (
  request: Request,
): Promise<readonly string[] | undefined> => {
  if (
    request.method !== "POST" ||
    request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() !==
      "application/json"
  )
    return undefined;
  try {
    const raw = await readTextLimited(request.clone(), 128 * 1024);
    const parsed: unknown = JSON.parse(raw);
    const messages = Array.isArray(parsed) ? parsed : [parsed];
    if (
      messages.length === 0 ||
      !messages.every(
        (message) =>
          isRecordValue(message) && typeof message.method === "string",
      )
    )
      return undefined;
    return messages.map((message) =>
      String((message as Record<string, unknown>).method),
    );
  } catch {
    return undefined;
  }
};

/**
 * Authenticates protected MCP requests and leaves initialization/list methods
 * anonymous so ChatGPT can discover per-tool OAuth security schemes. Calls
 * without a token are allowed through only for tools/call so the REA handler
 * can return the MCP mcp/www_authenticate tool-result metadata. Verified
 * McpAuthInfo is passed into the transport for scope checks in the tool wrapper.
 */
export const createMcpBearerAuthenticator = (
  options: McpBearerAuthenticatorOptions,
): ((request: Request) => Promise<McpAuthInfo | Response | undefined>) => {
  const resource = new URL(options.resource).toString().replace(/\/$/u, "");
  const gate = requireBearerAuth({
    verifier: {
      async verifyAccessToken(token: string): Promise<McpAuthInfo> {
        try {
          const verified = options.service.authenticateAccessToken(
            token,
            resource,
          );
          return {
            token,
            clientId: verified.clientId,
            scopes: [...verified.scope],
            expiresAt: Math.floor(Date.parse(verified.expiresAt) / 1000),
            resource: new URL(verified.resource),
          };
        } catch (error) {
          const message =
            error instanceof Error ? error.message : "Access token is invalid";
          throw new McpOAuthError(OAuthErrorCode.InvalidToken, message);
        }
      },
    },
    // Token validity is checked here; each MCP tool enforces its own OAuth scopes.
    requiredScopes: [],
    expectedResource: new URL(resource),
    resourceMetadataUrl: options.resourceMetadataUrl,
  });

  return async (request) => {
    const methods = await readMcpMethods(request);
    const publicMethod =
      methods !== undefined &&
      methods.every((method) => PUBLIC_MCP_METHODS.has(method));
    const toolCall =
      methods !== undefined &&
      methods.every((method) => method === "tools/call");
    const hasBearer = request.headers.has("authorization");
    if ((publicMethod || toolCall) && !hasBearer) return undefined;
    return gate(request);
  };
};
