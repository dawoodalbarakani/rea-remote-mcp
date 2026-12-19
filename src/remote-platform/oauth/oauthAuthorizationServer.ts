import {
  createHash,
  randomBytes,
  randomUUID,
  timingSafeEqual,
} from "node:crypto";
import type { SqliteStore } from "../storage/sqliteStore.js";

const ACCESS_TOKEN_TTL_MS = 10 * 60 * 1000;
const REFRESH_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const AUTHORIZATION_CODE_TTL_MS = 5 * 60 * 1000;
const CLIENT_NAME_MAX = 100;
const ALLOWED_SCOPES = new Set([
  "rea:read",
  "rea:execute",
  "dev:read",
  "dev:write",
  "dev:execute",
  "dev:deploy",
  "offline_access",
]);

const sha256 = (value: string): string =>
  createHash("sha256").update(value, "utf8").digest("hex");

const randomToken = (): string => randomBytes(32).toString("base64url");

const equalText = (left: string, right: string): boolean => {
  const a = Buffer.from(left, "utf8");
  const b = Buffer.from(right, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
};

const validRedirectUri = (value: string): boolean => {
  try {
    const url = new URL(value);
    if (url.username || url.password || url.hash) return false;
    if (url.protocol === "https:") return true;
    return (
      url.protocol === "http:" &&
      (url.hostname === "localhost" ||
        url.hostname === "127.0.0.1" ||
        url.hostname === "[::1]")
    );
  } catch {
    return false;
  }
};

const parseScopes = (value: string): string[] => {
  const requested = value.trim().split(/\s+/u).filter(Boolean);
  const scopes = [
    ...new Set(requested.length === 0 ? ["rea:read"] : requested),
  ];
  if (scopes.some((scope) => !ALLOWED_SCOPES.has(scope))) {
    throw new OAuthError("invalid_scope", "Requested scope is not supported");
  }
  return scopes.sort();
};

export class OAuthError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly status = 400,
  ) {
    super(message);
    this.name = "OAuthError";
  }
}

export interface RegisteredOAuthClient {
  readonly clientId: string;
  readonly clientName: string;
  readonly redirectUris: readonly string[];
}

export interface OAuthTokenResponse {
  readonly token_type: "Bearer";
  readonly access_token: string;
  readonly expires_in: number;
  readonly refresh_token: string;
  readonly scope: string;
}

export interface OAuthAccessToken {
  readonly clientId: string;
  readonly scope: readonly string[];
  readonly resource: string;
  readonly expiresAt: string;
}

interface OAuthClientRow {
  client_id: string;
  client_name: string;
  redirect_uris_json: string;
  revoked_at: string | null;
}

export class OAuthAuthorizationServer {
  constructor(
    private readonly store: SqliteStore,
    private readonly issuer: string,
  ) {
    const url = new URL(issuer);
    if (url.protocol !== "https:" && url.hostname !== "localhost") {
      throw new Error("OAuth issuer must use HTTPS");
    }
    if (url.pathname !== "/" || url.search || url.hash) {
      throw new Error("OAuth issuer must be an origin without a path");
    }
  }

  registerClient(input: {
    readonly clientName: string;
    readonly redirectUris: readonly string[];
  }): RegisteredOAuthClient {
    const clientName = input.clientName.trim().slice(0, CLIENT_NAME_MAX);
    if (!clientName)
      throw new OAuthError(
        "invalid_client_metadata",
        "Client name is required",
      );
    const redirectUris = [...new Set(input.redirectUris)];
    if (redirectUris.length === 0 || redirectUris.length > 10) {
      throw new OAuthError(
        "invalid_redirect_uri",
        "One to ten redirect URIs are required",
      );
    }
    if (redirectUris.some((uri) => !validRedirectUri(uri))) {
      throw new OAuthError(
        "invalid_redirect_uri",
        "Redirect URIs must be exact HTTPS URLs (or localhost HTTP)",
      );
    }
    const clientId = randomBytes(24).toString("base64url");
    this.store.database
      .prepare(
        "INSERT INTO oauth_clients(client_id, client_name, redirect_uris_json, created_at) VALUES (?, ?, ?, ?)",
      )
      .run(
        clientId,
        clientName,
        JSON.stringify(redirectUris),
        new Date().toISOString(),
      );
    this.store.audit({
      actor: "oauth",
      eventType: "oauth.client_registered",
      subjectId: clientId,
      details: { redirectUriCount: redirectUris.length },
    });
    return { clientId, clientName, redirectUris };
  }

  getClient(clientId: string): RegisteredOAuthClient {
    const row = this.store.database
      .prepare(
        "SELECT client_id, client_name, redirect_uris_json, revoked_at FROM oauth_clients WHERE client_id = ?",
      )
      .get(clientId) as OAuthClientRow | undefined;
    if (!row || row.revoked_at)
      throw new OAuthError(
        "invalid_client",
        "Client is unknown or revoked",
        401,
      );
    return {
      clientId: row.client_id,
      clientName: row.client_name,
      redirectUris: JSON.parse(row.redirect_uris_json) as string[],
    };
  }

  createAuthorizationCode(input: {
    readonly clientId: string;
    readonly redirectUri: string;
    readonly codeChallenge: string;
    readonly codeChallengeMethod: string;
    readonly scope: string;
    readonly resource: string;
  }): { readonly code: string; readonly expiresAt: string } {
    const client = this.getClient(input.clientId);
    if (!client.redirectUris.includes(input.redirectUri)) {
      throw new OAuthError(
        "invalid_request",
        "Redirect URI does not exactly match registration",
      );
    }
    if (
      input.codeChallengeMethod !== "S256" ||
      !/^[A-Za-z0-9_-]{43}$/u.test(input.codeChallenge)
    ) {
      throw new OAuthError("invalid_request", "PKCE S256 is required");
    }
    const resource = this.#validateResource(input.resource);
    const scope = parseScopes(input.scope).join(" ");
    const code = randomToken();
    const expiresAt = new Date(
      Date.now() + AUTHORIZATION_CODE_TTL_MS,
    ).toISOString();
    this.store.database
      .prepare(
        "INSERT INTO oauth_authorization_codes(code_hash, client_id, redirect_uri, code_challenge, code_challenge_method, scope, resource, expires_at) VALUES (?, ?, ?, ?, 'S256', ?, ?, ?)",
      )
      .run(
        sha256(code),
        input.clientId,
        input.redirectUri,
        input.codeChallenge,
        scope,
        resource,
        expiresAt,
      );
    this.store.audit({
      actor: "owner",
      eventType: "oauth.authorization_code_issued",
      subjectId: input.clientId,
      details: { scope },
    });
    return { code, expiresAt };
  }

  exchangeAuthorizationCode(input: {
    readonly clientId: string;
    readonly code: string;
    readonly redirectUri: string;
    readonly codeVerifier: string;
    readonly resource: string;
  }): OAuthTokenResponse {
    this.getClient(input.clientId);
    if (!/^[A-Za-z0-9._~-]{43,128}$/u.test(input.codeVerifier)) {
      throw new OAuthError("invalid_grant", "PKCE verifier is invalid");
    }
    const verifierChallenge = createHash("sha256")
      .update(input.codeVerifier, "ascii")
      .digest("base64url");
    const now = new Date().toISOString();
    const codeHash = sha256(input.code);
    const row = this.store.database
      .prepare("SELECT * FROM oauth_authorization_codes WHERE code_hash = ?")
      .get(codeHash) as
      | {
          client_id: string;
          redirect_uri: string;
          code_challenge: string;
          scope: string;
          resource: string;
          expires_at: string;
          consumed_at: string | null;
        }
      | undefined;
    if (
      !row ||
      row.consumed_at ||
      Date.parse(row.expires_at) <= Date.now() ||
      row.client_id !== input.clientId ||
      row.redirect_uri !== input.redirectUri ||
      row.resource !== this.#validateResource(input.resource) ||
      !equalText(row.code_challenge, verifierChallenge)
    ) {
      throw new OAuthError(
        "invalid_grant",
        "Authorization code is invalid, expired, or already used",
      );
    }

    return this.store.transaction(() => {
      const consumed = this.store.database
        .prepare(
          "UPDATE oauth_authorization_codes SET consumed_at = ? WHERE code_hash = ? AND consumed_at IS NULL AND expires_at > ?",
        )
        .run(now, codeHash, now);
      if (Number(consumed.changes) !== 1) {
        throw new OAuthError(
          "invalid_grant",
          "Authorization code has already been used",
        );
      }
      const tokens = this.#issueTokenPair(
        input.clientId,
        row.scope,
        row.resource,
      );
      this.store.audit({
        actor: "oauth",
        eventType: "oauth.token_pair_issued",
        subjectId: input.clientId,
        details: { scope: row.scope },
      });
      return tokens;
    });
  }

  refresh(input: {
    readonly clientId: string;
    readonly refreshToken: string;
    readonly resource: string;
  }): OAuthTokenResponse {
    this.getClient(input.clientId);
    const now = new Date().toISOString();
    const oldHash = sha256(input.refreshToken);
    const row = this.store.database
      .prepare(
        "SELECT * FROM oauth_tokens WHERE token_hash = ? AND token_type = 'refresh'",
      )
      .get(oldHash) as
      | {
          family_id: string;
          client_id: string;
          scope: string;
          resource: string;
          expires_at: string;
          revoked_at: string | null;
        }
      | undefined;
    if (
      !row ||
      row.client_id !== input.clientId ||
      row.resource !== this.#validateResource(input.resource) ||
      Date.parse(row.expires_at) <= Date.now()
    ) {
      throw new OAuthError(
        "invalid_grant",
        "Refresh token is invalid or expired",
      );
    }
    if (row.revoked_at) {
      this.#revokeFamily(row.family_id);
      throw new OAuthError(
        "invalid_grant",
        "Refresh token reuse detected; token family revoked",
      );
    }

    return this.store.transaction(() => {
      const consumed = this.store.database
        .prepare(
          "UPDATE oauth_tokens SET revoked_at = ? WHERE token_hash = ? AND token_type = 'refresh' AND revoked_at IS NULL",
        )
        .run(now, oldHash);
      if (Number(consumed.changes) !== 1) {
        this.#revokeFamily(row.family_id);
        throw new OAuthError("invalid_grant", "Refresh token reuse detected");
      }
      const pair = this.#issueTokenPair(
        input.clientId,
        row.scope,
        row.resource,
        row.family_id,
      );
      this.store.audit({
        actor: "oauth",
        eventType: "oauth.refresh_rotated",
        subjectId: input.clientId,
      });
      return pair;
    });
  }

  authenticateAccessToken(token: string, resource: string): OAuthAccessToken {
    const row = this.store.database
      .prepare(
        "SELECT t.*, c.revoked_at AS client_revoked_at FROM oauth_tokens t JOIN oauth_clients c ON c.client_id = t.client_id WHERE t.token_hash = ? AND t.token_type = 'access'",
      )
      .get(sha256(token)) as
      | {
          client_id: string;
          scope: string;
          resource: string;
          expires_at: string;
          revoked_at: string | null;
          client_revoked_at: string | null;
        }
      | undefined;
    if (
      !row ||
      row.revoked_at ||
      row.client_revoked_at ||
      Date.parse(row.expires_at) <= Date.now() ||
      row.resource !== this.#validateResource(resource)
    ) {
      throw new OAuthError(
        "invalid_token",
        "Bearer token is invalid or expired",
        401,
      );
    }
    return {
      clientId: row.client_id,
      scope: row.scope.split(" "),
      resource: row.resource,
      expiresAt: row.expires_at,
    };
  }

  revokeToken(token: string): void {
    const hash = sha256(token);
    this.store.transaction(() => {
      const row = this.store.database
        .prepare(
          "SELECT family_id, token_type FROM oauth_tokens WHERE token_hash = ?",
        )
        .get(hash) as { family_id: string; token_type: string } | undefined;
      if (!row) return;
      if (row.token_type === "refresh") {
        this.#revokeFamily(row.family_id);
      } else {
        this.store.database
          .prepare(
            "UPDATE oauth_tokens SET revoked_at = ? WHERE token_hash = ?",
          )
          .run(new Date().toISOString(), hash);
      }
      this.store.audit({ actor: "oauth", eventType: "oauth.token_revoked" });
    });
  }

  revokeClient(clientId: string): void {
    this.store.transaction(() => {
      const now = new Date().toISOString();
      this.store.database
        .prepare(
          "UPDATE oauth_clients SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL",
        )
        .run(now, clientId);
      this.store.database
        .prepare(
          "UPDATE oauth_tokens SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL",
        )
        .run(now, clientId);
      this.store.audit({
        actor: "owner",
        eventType: "oauth.client_revoked",
        subjectId: clientId,
      });
    });
  }

  #issueTokenPair(
    clientId: string,
    scope: string,
    resource: string,
    familyId: string = randomUUID(),
  ): OAuthTokenResponse {
    const accessToken = randomToken();
    const refreshToken = randomToken();
    const now = new Date();
    const accessExpiry = new Date(
      now.getTime() + ACCESS_TOKEN_TTL_MS,
    ).toISOString();
    const refreshExpiry = new Date(
      now.getTime() + REFRESH_TOKEN_TTL_MS,
    ).toISOString();
    const insert = this.store.database.prepare(
      "INSERT INTO oauth_tokens(token_hash, token_type, family_id, client_id, scope, resource, issued_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    );
    insert.run(
      sha256(accessToken),
      "access",
      familyId,
      clientId,
      scope,
      resource,
      now.toISOString(),
      accessExpiry,
    );
    insert.run(
      sha256(refreshToken),
      "refresh",
      familyId,
      clientId,
      scope,
      resource,
      now.toISOString(),
      refreshExpiry,
    );
    return {
      token_type: "Bearer",
      access_token: accessToken,
      expires_in: ACCESS_TOKEN_TTL_MS / 1000,
      refresh_token: refreshToken,
      scope,
    };
  }

  #revokeFamily(familyId: string): void {
    this.store.database
      .prepare(
        "UPDATE oauth_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL",
      )
      .run(new Date().toISOString(), familyId);
    this.store.audit({
      actor: "oauth",
      eventType: "oauth.refresh_reuse_family_revoked",
    });
  }

  #validateResource(resource: string): string {
    let parsed: URL;
    try {
      parsed = new URL(resource);
    } catch {
      throw new OAuthError(
        "invalid_target",
        "Resource indicator must be an absolute HTTPS URL",
      );
    }
    if (parsed.protocol !== "https:" && parsed.hostname !== "localhost") {
      throw new OAuthError(
        "invalid_target",
        "Resource indicator must use HTTPS",
      );
    }
    if (parsed.username || parsed.password || parsed.hash) {
      throw new OAuthError("invalid_target", "Resource indicator is invalid");
    }
    return parsed.toString().replace(/\/$/u, "");
  }
}
