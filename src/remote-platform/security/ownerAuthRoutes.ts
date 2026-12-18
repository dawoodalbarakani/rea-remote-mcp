import { randomBytes, timingSafeEqual } from "node:crypto";
import type { StreamableHttpRoute } from "../../server/http/serveStreamableHttp.js";
import type { OwnerSessionService } from "./ownerSessions.js";
import type { OwnerSetupService } from "./ownerSetup.js";
import type { InitialSetupService } from "./initialSetup.js";

const SESSION_COOKIE = "rea_owner_session";
const CSRF_COOKIE = "rea_auth_csrf";
const SESSION_MAX_AGE_SECONDS = 8 * 60 * 60;
const LOGIN_MAX_FAILURES = 5;
const LOGIN_LOCKOUT_MS = 15 * 60 * 1000;

let loginFailures = 0;
let loginLockedUntil = 0;

const escapeHtml = (value: string): string =>
  value.replace(/[&<>"']/gu, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[character] ?? character);

const cookieValue = (request: Request, name: string): string | undefined => {
  for (const part of (request.headers.get("cookie") ?? "").split(";")) {
    const index = part.indexOf("=");
    if (index >= 0 && part.slice(0, index).trim() === name) {
      try {
        return decodeURIComponent(part.slice(index + 1).trim());
      } catch {
        return undefined;
      }
    }
  }
  return undefined;
};

const readForm = async (request: Request): Promise<URLSearchParams> => {
  if (request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() !== "application/x-www-form-urlencoded") {
    throw new Error("Expected application/x-www-form-urlencoded");
  }
  const declared = Number(request.headers.get("content-length") ?? "0");
  if (declared > 16 * 1024) throw new Error("Form is too large");
  const reader = request.body?.getReader();
  if (!reader) return new URLSearchParams();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > 16 * 1024) {
        await reader.cancel();
        throw new Error("Form is too large");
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
  return new URLSearchParams(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
};

const page = (title: string, body: string, error = ""): Response => new Response(
  `<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)}</title><style>body{font:16px system-ui;max-width:520px;margin:7vh auto;padding:20px;color:#161616;background:#f4f4f4}main{background:white;border:1px solid #ddd;border-radius:12px;padding:26px}label{display:block;margin:16px 0 6px}input{box-sizing:border-box;width:100%;padding:12px;border:1px solid #8d8d8d;border-radius:6px;font:inherit}button{margin-top:20px;width:100%;padding:13px;border:0;border-radius:6px;background:#0f62fe;color:white;font:inherit;cursor:pointer}.error{color:#da1e28}.muted{color:#525252;font-size:14px}</style><main><h1>${escapeHtml(title)}</h1>${error ? `<p class="error">${escapeHtml(error)}</p>` : ""}${body}</main></html>`,
  { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer" } },
);

const cookieOptions = (secure: boolean): string => secure ? "; Secure" : "";

const issueCsrf = (secure: boolean): { token: string; cookie: string } => {
  const token = randomBytes(32).toString("base64url");
  return {
    token,
    cookie: `${CSRF_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=600${cookieOptions(secure)}`,
  };
};

const checkCsrf = (request: Request, form: URLSearchParams): boolean => {
  const cookie = cookieValue(request, CSRF_COOKIE);
  const value = form.get("csrf");
  if (!cookie || !value) return false;
  const left = Buffer.from(cookie, "utf8");
  const right = Buffer.from(value, "utf8");
  return left.length === right.length && timingSafeEqual(left, right);
};

const formField = (form: URLSearchParams, name: string): string => form.get(name) ?? "";

const redirectResponse = (url: URL, cookies: readonly string[] = []): Response => {
  const headers = new Headers({ location: url.toString(), "cache-control": "no-store" });
  for (const cookie of cookies) headers.append("set-cookie", cookie);
  return new Response(null, { status: 303, headers });
};

export interface OwnerAuthRouteOptions {
  readonly issuer: string;
  readonly setup: InitialSetupService;
  readonly owners: OwnerSetupService;
  readonly sessions: OwnerSessionService;
  readonly secureCookies?: boolean;
  readonly dashboardPath?: string;
}

export const createOwnerSessionAuthenticator = (
  sessions: OwnerSessionService,
  cookieName = SESSION_COOKIE,
): ((request: Request) => boolean) =>
  (request) => {
    const token = cookieValue(request, cookieName);
    return token !== undefined && sessions.authenticate(token);
  };

export const createOwnerAuthRoutes = (
  options: OwnerAuthRouteOptions,
): readonly StreamableHttpRoute[] => {
  const issuer = new URL(options.issuer);
  const secure = options.secureCookies ?? true;
  if (!secure && issuer.hostname !== "localhost" && issuer.hostname !== "127.0.0.1" && issuer.hostname !== "[::1]") {
    throw new Error("Insecure owner cookies are allowed only on localhost");
  }
  const dashboardPath = options.dashboardPath ?? "/dashboard";
  const cookieFlags = cookieOptions(secure);
  const sessionCookie = (token: string): string =>
    `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_MAX_AGE_SECONDS}${cookieFlags}`;
  const clearSessionCookie = `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${cookieFlags}`;
  const clearCsrfCookie = `${CSRF_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${cookieFlags}`;

  const assertSameOrigin = (request: Request, allowOpaqueOrigin = false): void => {
    const origin = request.headers.get("origin");
    if (
      origin &&
      !(allowOpaqueOrigin && origin === "null") &&
      origin !== issuer.origin
    ) {
      throw new Error("Cross-origin form submission rejected");
    }
  };

  const routes: StreamableHttpRoute[] = [
    {
      method: "GET",
      path: "/setup",
      handle: () => {
        if (options.setup.isConfigured()) return Response.redirect(new URL("/login", issuer), 302);
        const csrf = issueCsrf(secure);
        const response = page("إعداد REA لأول مرة", `<p class="muted">أنشئ حساب المالك الوحيد ومفتاح الموافقة. التسجيل العام غير متاح.</p><form method="post" action="/setup"><input type="hidden" name="csrf" value="${csrf.token}"><label>اسم المستخدم</label><input name="username" required minlength="3" maxlength="32" autocomplete="username"><label>كلمة المرور (14 حرفاً على الأقل)</label><input type="password" name="password" required minlength="14" maxlength="256" autocomplete="new-password"><label>مفتاح الموافقة (9 أرقام)</label><input name="approval_key" required inputmode="numeric" pattern="[0-9]{9}" minlength="9" maxlength="9"><p class="muted">احتفظ بالمفتاح؛ لن نعرضه مرة أخرى. يستخدم لتأكيد العمليات الحساسة ولا يغني عن تسجيل الدخول.</p><button type="submit">إنشاء المالك وبدء الاستخدام</button></form>`);
        response.headers.append("set-cookie", csrf.cookie);
        return response;
      },
    },
    {
      method: "POST",
      path: "/setup",
      handle: async (request) => {
        try {
          // Opaque browser origins can submit the first-run form; the mandatory
          // double-submit CSRF token remains the gate for this one-time action.
          assertSameOrigin(request, true);
          const form = await readForm(request);
          if (!checkCsrf(request, form)) throw new Error("CSRF validation failed");
          if (options.setup.isConfigured()) {
            return page("اكتمل الإعداد", "تم إعداد المالك مسبقاً. <a href='/login'>تسجيل الدخول</a>.", "الإعداد الأولي مغلق.");
          }
          await options.setup.initialize({
            username: formField(form, "username"),
            password: formField(form, "password"),
            approvalKey: formField(form, "approval_key"),
          });
          const session = options.sessions.create();
          return redirectResponse(new URL(dashboardPath, issuer), [
            sessionCookie(session.token),
            clearCsrfCookie,
          ]);
        } catch (error) {
          const csrf = issueCsrf(secure);
          const response = page("إعداد REA لأول مرة", `<form method="post" action="/setup"><input type="hidden" name="csrf" value="${csrf.token}"><label>اسم المستخدم</label><input name="username" required minlength="3" maxlength="32"><label>كلمة المرور</label><input type="password" name="password" required minlength="14" maxlength="256"><label>مفتاح الموافقة (9 أرقام)</label><input name="approval_key" required inputmode="numeric" pattern="[0-9]{9}" minlength="9" maxlength="9"><button type="submit">إعادة المحاولة</button></form>`, error instanceof Error ? error.message : "تعذر إكمال الإعداد");
          response.headers.append("set-cookie", csrf.cookie);
          return new Response(response.body, { status: 400, headers: response.headers });
        }
      },
    },
    {
      method: "GET",
      path: "/dashboard",
      handle: (request) => {
        if (!createOwnerSessionAuthenticator(options.sessions)(request)) {
          const login = new URL("/login", issuer);
          login.searchParams.set("return_to", "/dashboard");
          return Response.redirect(login, 302);
        }
        const csrf = issueCsrf(secure);
        const response = page("لوحة تحكم REA", `
          <p>مرحباً بك في بيئة REA الخاصة.</p>
          <section><h2>خادم MCP</h2><p><code>/mcp</code></p><p class="muted">اتصال ChatGPT يستخدم OAuth 2.1 وPKCE؛ لا حاجة إلى مفتاح OpenAI API.</p></section>
          <section><h2>اكتشاف OAuth</h2><p><a href="/.well-known/oauth-authorization-server">Authorization Server Metadata</a></p><p><a href="/.well-known/oauth-protected-resource/mcp">Protected Resource Metadata</a></p></section>
          <section><h2>الأمان</h2><p>وضع مستخدم واحد. مفتاح الموافقة منفصل عن تسجيل الدخول ورموز OAuth.</p></section>
          <form method="post" action="/logout"><input type="hidden" name="csrf" value="${csrf.token}"><button type="submit">تسجيل الخروج</button></form>
        `);
        response.headers.append("set-cookie", csrf.cookie);
        return response;
      },
    },
    {
      method: "GET",
      path: "/login",
      handle: (request) => {
        if (!options.setup.isConfigured()) return Response.redirect(new URL("/setup", issuer), 302);
        const csrf = issueCsrf(secure);
        const response = page("تسجيل الدخول إلى REA", `<form method="post" action="/login"><input type="hidden" name="csrf" value="${csrf.token}"><label>اسم المستخدم</label><input name="username" required autocomplete="username"><label>كلمة المرور</label><input type="password" name="password" required autocomplete="current-password"><input type="hidden" name="return_to" value="${escapeHtml(new URL(request.url).searchParams.get("return_to") ?? dashboardPath)}"><button type="submit">تسجيل الدخول</button></form>`);
        response.headers.append("set-cookie", csrf.cookie);
        return response;
      },
    },
    {
      method: "POST",
      path: "/login",
      handle: async (request) => {
        try {
          assertSameOrigin(request);
          const form = await readForm(request);
          if (!checkCsrf(request, form)) throw new Error("CSRF validation failed");
          if (!options.setup.isConfigured()) return Response.redirect(new URL("/setup", issuer), 303);
          if (Date.now() < loginLockedUntil) {
            const csrf = issueCsrf(secure);
            const response = page("تسجيل الدخول إلى REA", `<form method="post" action="/login"><input type="hidden" name="csrf" value="${csrf.token}"><label>اسم المستخدم</label><input name="username" required><label>كلمة المرور</label><input type="password" name="password" required><button type="submit">إعادة المحاولة</button></form>`, "تم إيقاف محاولات الدخول مؤقتاً. حاول لاحقاً.");
            response.headers.append("set-cookie", csrf.cookie);
            return response;
          }
          const username = formField(form, "username");
          const password = formField(form, "password");
          if (!(await options.owners.verifyCredentials(username, password))) {
            loginFailures += 1;
            if (loginFailures >= LOGIN_MAX_FAILURES) {
              loginLockedUntil = Date.now() + LOGIN_LOCKOUT_MS;
              loginFailures = 0;
            }
            const csrf = issueCsrf(secure);
            const response = page("تسجيل الدخول إلى REA", `<form method="post" action="/login"><input type="hidden" name="csrf" value="${csrf.token}"><label>اسم المستخدم</label><input name="username" required><label>كلمة المرور</label><input type="password" name="password" required><button type="submit">إعادة المحاولة</button></form>`, "اسم المستخدم أو كلمة المرور غير صحيحة.");
            response.headers.append("set-cookie", csrf.cookie);
            return response;
          }
          loginFailures = 0;
          loginLockedUntil = 0;
          const session = options.sessions.create();
          const returnTo = formField(form, "return_to") || dashboardPath;
          const destination = new URL(returnTo, issuer);
          const safeDestination = destination.origin === issuer.origin ? destination : new URL(dashboardPath, issuer);
          return redirectResponse(safeDestination, [
            sessionCookie(session.token),
            clearCsrfCookie,
          ]);
        } catch (error) {
          return page("تسجيل الدخول إلى REA", "", error instanceof Error ? error.message : "تعذر تسجيل الدخول");
        }
      },
    },
    {
      method: "POST",
      path: "/logout",
      handle: async (request) => {
        try {
          assertSameOrigin(request);
          const form = await readForm(request);
          if (!checkCsrf(request, form)) throw new Error("CSRF validation failed");
          const token = cookieValue(request, SESSION_COOKIE);
          if (token) options.sessions.revoke(token);
          return redirectResponse(new URL("/login", issuer), [
            clearSessionCookie,
            clearCsrfCookie,
          ]);
        } catch {
          return new Response(null, { status: 403, headers: { "cache-control": "no-store" } });
        }
      },
    },
  ];
  return routes;
};
