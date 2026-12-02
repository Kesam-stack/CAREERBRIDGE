import { Hono } from "hono";
import { cors } from "hono/cors";
import { getCookie, setCookie, deleteCookie } from "hono/cookie";
import { z } from "zod";
import type { Database } from "bun:sqlite";
import { createHash } from "crypto";
import { join, normalize, extname } from "path";
import { openCareerBridgeDb, type Role } from "./db";
import { getEnvironmentIssues, loadEnv, safeVersion, type CareerBridgeEnv } from "./env";
import { createPassidClient, type PassidClient } from "./passid";
import { createPassidPayClient, type PassidPayClient } from "./passid-pay";
import { createPkcePair, decryptSecret, encryptSecret, hashPassword, hmac, randomId, safeEqual, sanitizeScopes, verifyPassword } from "./security";

const APPROVED_SCOPES = [
  "identity.read",
  "verification_status.read",
  "accounts.read",
  "income.read",
];

const REQUIREMENT_TO_SCOPE: Record<string, string> = {
  identity_verified: "identity.read",
  income_verification: "income.read",
  account_ownership: "accounts.read",
};

const PASSID_PAY_PUBLIC_DEMO_BASE = "https://passid.io/api/pay/demo";
const PASSID_PAY_DEMO_SCENARIOS = new Set([
  "success", "identity_unsatisfied", "account_mismatch", "work_inactive",
  "credential_expired", "recipient_declines", "destination_changed",
  "merchant_expired", "duplicate_execution", "provider_timeout",
  "payment_failed", "payment_returned", "credential_revoked",
  "forged_webhook", "replayed_webhook", "cross_tenant",
]);

export interface AppOptions {
  env?: CareerBridgeEnv;
  db?: Database;
  passidClient?: PassidClient;
  passidPayClient?: PassidPayClient;
}

type User = { id: string; email: string; role: Role; name: string; suspended_at?: number | null };

function jsonArray(value: unknown): string[] {
  if (!value) return [];
  try {
    const parsed = JSON.parse(String(value));
    return Array.isArray(parsed) ? parsed.map(String) : [];
  } catch {
    return [];
  }
}

function now() {
  return Date.now();
}

function clientAddress(c: any): string {
  const railwayClient = c.req.header("x-real-ip")?.trim();
  if (railwayClient) return railwayClient;
  // Fallback for local/non-Railway deployments. Taking the last hop avoids
  // trusting an attacker-controlled value prepended to X-Forwarded-For.
  const forwarded = c.req.header("x-forwarded-for")?.split(",").map((value: string) => value.trim()).filter(Boolean).at(-1);
  return forwarded || "unknown-client";
}

function normalizePassidHostedUrl(value: string): string | null {
  try {
    const url = new URL(value, "https://passid.io");
    return url.protocol === "https:" && (url.hostname === "passid.io" || url.hostname.endsWith(".passid.io"))
      ? url.toString()
      : null;
  } catch {
    return null;
  }
}

function audit(db: Database, actor: string | null, action: string, targetType: string, targetId: string, detail: Record<string, unknown>) {
  db.prepare("INSERT INTO audit_logs (id,actor_user_id,action,target_type,target_id,detail_json,created_at) VALUES (?,?,?,?,?,?,?)")
    .run(randomId("audit"), actor, action, targetType, targetId, JSON.stringify(detail), now());
}

function publicUser(user: User) {
  return { id: user.id, email: user.email, role: user.role, name: user.name };
}

async function callPassidPayPublicDemo(path: string, body?: Record<string, unknown>) {
  try {
    const response = await fetch(`${PASSID_PAY_PUBLIC_DEMO_BASE}${path}`, {
      method: body ? "POST" : "GET",
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(12_000),
    });
    const payload = await response.json().catch(() => null) as any;
    if (!response.ok || !payload?.success) {
      return { ok: false as const, status: response.status, error: payload?.error?.message ?? payload?.error ?? "PASSID sandbox rejected the request" };
    }
    return { ok: true as const, data: payload.data, environment: payload.environment ?? "sandbox" };
  } catch {
    return { ok: false as const, status: 502, error: "PASSID sandbox is temporarily unreachable" };
  }
}

function payReadinessFromRow(row: any) {
  let result: Record<string, unknown> = {};
  try { result = row.result_json ? JSON.parse(row.result_json) : {}; } catch { result = {}; }
  const requirements = jsonArray(row.verification_requirements);
  const fieldByRequirement: Record<string, string> = {
    identity_verified: "identity",
    income_verification: "income",
    account_ownership: "account_ownership",
  };
  const acceptable = new Set(["verified", "approved", "active"]);
  const requirementsComplete = requirements.every((requirement) => {
    const field = fieldByRequirement[requirement];
    return field ? acceptable.has(String(result[field] ?? "").toLowerCase()) : false;
  });
  const connectionActive = row.connection_status === "approved"
    && row.consent_status === "active"
    && (!row.expires_at || Number(row.expires_at) > now());
  const state = row.application_status === "identity_conflict"
    ? "identity_conflict"
    : row.consent_status === "revoked"
      ? "revoked"
      : row.expires_at && Number(row.expires_at) <= now()
        ? "expired"
        : connectionActive && requirementsComplete && Boolean(row.identity_bound)
          ? "verification_complete"
          : "needs_verification";
  return {
    id: row.id,
    title: row.title,
    organization_name: row.organization_name,
    application_status: row.application_status,
    verification_state: state,
    identity_bound: Boolean(row.identity_bound),
    consent_status: row.consent_status ?? "not_connected",
  };
}

function localPayStatus(upstreamStatus: string, currentStatus: string): string {
  switch (upstreamStatus) {
    case "requires_recipient_consent":
    case "requires_consent":
    case "merchant_authorized":
      return "requires_consent";
    case "ready_for_execution":
    case "ready_to_execute":
      return "ready_to_execute";
    case "recipient_declined":
    case "consent_declined":
    case "declined":
      return "consent_declined";
    case "completed":
    case "simulated_completed":
      return "simulated_completed";
    case "failed":
    case "payment_failed":
    case "payment_returned":
      return "failed";
    default:
      return currentStatus;
  }
}

function contentType(path: string): string {
  switch (extname(path)) {
    case ".html": return "text/html; charset=utf-8";
    case ".js": return "text/javascript; charset=utf-8";
    case ".css": return "text/css; charset=utf-8";
    case ".svg": return "image/svg+xml";
    case ".png": return "image/png";
    case ".ico": return "image/x-icon";
    case ".json": return "application/json; charset=utf-8";
    default: return "application/octet-stream";
  }
}

async function serveCareerBridgeWeb(c: any) {
  const distDir = normalize(join(process.cwd(), "../web/dist"));
  const url = new URL(c.req.url);
  const requestedPath = decodeURIComponent(url.pathname);
  const relative = requestedPath === "/" ? "index.html" : requestedPath.replace(/^\/+/, "");
  const candidate = normalize(join(distDir, relative));
  const safePath = candidate.startsWith(distDir) ? candidate : join(distDir, "index.html");
  const file = Bun.file(safePath);
  const exists = await file.exists();
  const finalPath = exists ? safePath : join(distDir, "index.html");
  const finalFile = Bun.file(finalPath);
  if (!(await finalFile.exists())) return c.json({ error: "web_build_not_found" }, 404);
  return new Response(finalFile, {
    headers: {
      "Content-Type": contentType(finalPath),
      "Cache-Control": finalPath.endsWith("index.html") ? "no-cache" : "public, max-age=31536000, immutable",
    },
  });
}

async function deliverPasswordResetEmail(env: CareerBridgeEnv, email: string, resetUrl: string, deliveryId: string): Promise<boolean> {
  if (!env.RESEND_API_KEY || !env.PASSWORD_RESET_EMAIL_FROM) return false;
  try {
    const response = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${env.RESEND_API_KEY}`,
        "Content-Type": "application/json",
        "Idempotency-Key": deliveryId,
        "User-Agent": "CareerBridge/1.0",
      },
      body: JSON.stringify({
        from: env.PASSWORD_RESET_EMAIL_FROM,
        to: [email],
        subject: "Reset your CareerBridge password",
        text: `We received a request to reset your CareerBridge password. Use this secure link within 30 minutes:\n\n${resetUrl}\n\nIf you did not request this, you can ignore this email. Your password has not changed.`,
      }),
    });
    return response.ok;
  } catch {
    return false;
  }
}

export function createCareerBridgeApp(options: AppOptions = {}) {
  const env = options.env ?? loadEnv();
  const ownedDb = options.db ? null : openCareerBridgeDb(env.DATABASE_URL);
  const db = options.db ?? ownedDb!.db;
  const passid = options.passidClient ?? createPassidClient(env);
  const passidPay = options.passidPayClient ?? (env.PASSID_PAY_SECRET_KEY ? createPassidPayClient(env) : null);
  const app = new Hono();
  const passwordResetTestMode = env.PASSWORD_RESET_TEST_MODE && env.PASSID_ENVIRONMENT === "sandbox";

  function consumeRateLimits(checks: Array<{ action: string; key: string; limit: number; windowMs: number }>): { allowed: boolean; retryAfterSeconds: number; events: Array<{ action: string; id: string }> } {
    return db.transaction(() => {
      const timestamp = now();
      db.prepare("DELETE FROM security_rate_limit_events WHERE created_at < ?").run(timestamp - 1000 * 60 * 60 * 24 * 2);
      const entries = checks.map(({ action, key, limit, windowMs }) => {
        const keyHash = hmac(`${action}:${key}`, env.SESSION_SECRET);
        const row = db.prepare("SELECT COUNT(*) AS count, MIN(created_at) AS oldest FROM security_rate_limit_events WHERE action=? AND key_hash=? AND created_at>=?")
          .get(action, keyHash, timestamp - windowMs) as any;
        return { action, keyHash, limit, windowMs, count: Number(row?.count ?? 0), oldest: Number(row?.oldest ?? timestamp) };
      });
      const blocked = entries.filter((entry) => entry.count >= entry.limit);
      if (blocked.length) {
        const retryAfterSeconds = Math.max(...blocked.map((entry) => Math.max(1, Math.ceil((entry.oldest + entry.windowMs - timestamp) / 1000))));
        return { allowed: false, retryAfterSeconds, events: [] };
      }
      const insert = db.prepare("INSERT INTO security_rate_limit_events (id,action,key_hash,created_at) VALUES (?,?,?,?)");
      const events = entries.map((entry) => ({ action: entry.action, id: randomId("rate") }));
      for (let i = 0; i < entries.length; i++) insert.run(events[i].id, entries[i].action, entries[i].keyHash, timestamp);
      return { allowed: true, retryAfterSeconds: 0, events };
    })();
  }

  function consumeRateLimit(action: string, key: string, limit: number, windowMs: number): { allowed: boolean; retryAfterSeconds: number } {
    return consumeRateLimits([{ action, key, limit, windowMs }]);
  }

  function bindPassidSubject(candidateUserId: string, institutionSubjectId: string, connectionId: string): "bound" | "same" | "duplicate_identity" | "identity_mismatch" {
    const subjectHash = hmac(institutionSubjectId, env.ENCRYPTION_KEY);
    const subjectBinding = db.prepare("SELECT candidate_user_id FROM passid_subject_bindings WHERE subject_hash=?").get(subjectHash) as any;
    if (subjectBinding && subjectBinding.candidate_user_id !== candidateUserId) return "duplicate_identity";
    const candidateBinding = db.prepare("SELECT subject_hash FROM passid_subject_bindings WHERE candidate_user_id=?").get(candidateUserId) as any;
    if (candidateBinding && candidateBinding.subject_hash !== subjectHash) return "identity_mismatch";
    if (subjectBinding) {
      db.prepare("UPDATE passid_subject_bindings SET status='bound', updated_at=? WHERE subject_hash=?").run(now(), subjectHash);
      return "same";
    }
    db.prepare("INSERT INTO passid_subject_bindings (subject_hash,candidate_user_id,first_connection_id,status,created_at,updated_at) VALUES (?,?,?,?,?,?)")
      .run(subjectHash, candidateUserId, connectionId, "bound", now(), now());
    return "bound";
  }

  function createUserSession(c: any, user: User) {
    const sessionId = randomId("sess");
    const csrf = randomId("csrf");
    db.prepare("INSERT INTO sessions (id,user_id,csrf,expires_at,created_at) VALUES (?,?,?,?,?)").run(sessionId, user.id, csrf, now() + 1000 * 60 * 60 * 8, now());
    setCookie(c, "cb_session", sessionId, { httpOnly: true, secure: env.NODE_ENV === "production", sameSite: "Lax", path: "/", maxAge: 60 * 60 * 8 });
    return { csrf };
  }

  app.use("*", async (c, next) => {
    c.header("X-Content-Type-Options", "nosniff");
    c.header("X-Frame-Options", "DENY");
    c.header("Referrer-Policy", "strict-origin-when-cross-origin");
    c.header("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    await next();
  });

  app.use("/api/*", cors({
    origin: env.APP_URL,
    credentials: true,
    allowHeaders: ["Content-Type", "X-CSRF-Token"],
    allowMethods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
  }));

  async function currentUser(c: any): Promise<User | null> {
    const sessionId = getCookie(c, "cb_session");
    if (!sessionId) return null;
    const session = db.prepare("SELECT * FROM sessions WHERE id = ? AND expires_at > ?").get(sessionId, now()) as any;
    if (!session) return null;
    const user = db.prepare("SELECT id,email,role,name,suspended_at FROM users WHERE id = ?").get(session.user_id) as User | null;
    if (!user || user.suspended_at) return null;
    c.set("session", session);
    c.set("user", user);
    return user;
  }

  async function requireUser(c: any, roles?: Role[]): Promise<User | Response> {
    const user = await currentUser(c);
    if (!user) return c.json({ error: "unauthorized" }, 401);
    if (roles && !roles.includes(user.role)) return c.json({ error: "forbidden" }, 403);
    return user;
  }

  async function requireCsrf(c: any): Promise<Response | null> {
    if (!["POST", "PUT", "DELETE"].includes(c.req.method)) return null;
    const session = (c as any).get("session") as { id: string; csrf: string };
    const token = c.req.header("X-CSRF-Token") ?? "";
    if (!session || !token || !safeEqual(token, session.csrf)) return c.json({ error: "csrf_failed" }, 403);
    return null;
  }

  app.get("/health", (c) => c.json({ status: "ok", service: "careerbridge" }));
  app.get("/version", (c) => c.json({ ...safeVersion(), passidEnvironment: env.PASSID_ENVIRONMENT }));
  app.get("/api/config", (c) => c.json({
    service: "careerbridge",
    passidEnvironment: env.PASSID_ENVIRONMENT,
    approvedScopes: APPROVED_SCOPES,
    passwordResetAvailable: passwordResetTestMode || env.NODE_ENV !== "production" || Boolean(env.RESEND_API_KEY && env.PASSWORD_RESET_EMAIL_FROM),
    passwordResetTestMode,
    demoPasswordChangeAvailable: true,
  }));
  app.get("/api/admin/environment", async (c) => {
    const user = await requireUser(c, ["admin"]);
    if (user instanceof Response) return user;
    return c.json({ issues: getEnvironmentIssues(process.env).map((issue) => issue.split(":")[0]), passidEnvironment: env.PASSID_ENVIRONMENT });
  });

  app.post("/api/auth/signup", async (c) => {
    const signupLimit = consumeRateLimit("signup", clientAddress(c), 20, 1000 * 60 * 60);
    if (!signupLimit.allowed) {
      c.header("Retry-After", String(signupLimit.retryAfterSeconds));
      return c.json({ error: "signup_rate_limited", retry_after_seconds: signupLimit.retryAfterSeconds }, 429);
    }
    const parsed = z.object({
      email: z.string().trim().email().max(254),
      password: z.string().min(12).max(128)
        .regex(/[a-z]/, "password_requires_lowercase")
        .regex(/[A-Z]/, "password_requires_uppercase")
        .regex(/[0-9]/, "password_requires_number"),
      name: z.string().trim().min(2).max(100),
      role: z.enum(["candidate", "employer"]),
      organization_name: z.preprocess(
        (value) => typeof value === "string" && value.trim() === "" ? undefined : value,
        z.string().trim().min(2).max(160).optional(),
      ),
      website: z.preprocess(
        (value) => typeof value === "string" && value.trim() === "" ? undefined : value,
        z.string().trim().url().max(300).optional(),
      ),
      accepted_terms: z.literal(true),
    }).safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: "invalid_signup", fields: parsed.error.flatten().fieldErrors }, 400);
    const body = parsed.data;
    if (body.role === "employer" && !body.organization_name) {
      return c.json({ error: "organization_name_required" }, 400);
    }
    const id = randomId("usr");
    try {
      db.transaction(() => {
        db.prepare("INSERT INTO users (id,email,password_hash,role,name,email_verified,created_at) VALUES (?,?,?,?,?,0,?)")
          .run(id, body.email.toLowerCase(), hashPassword(body.password), body.role, body.name, now());
        if (body.role === "candidate") db.prepare("INSERT INTO candidate_profiles (user_id) VALUES (?)").run(id);
        if (body.role === "employer") {
          db.prepare("INSERT INTO organizations (id,owner_user_id,name,type,status,website,created_at) VALUES (?,?,?,?,?,?,?)")
            .run(randomId("org"), id, body.organization_name!, "employer", "pending", body.website || null, now());
        }
      })();
      const { csrf } = createUserSession(c, { id, email: body.email.toLowerCase(), role: body.role, name: body.name });
      audit(db, id, "user.signup", "user", id, { role: body.role, terms_accepted: true });
      return c.json({ user: { id, email: body.email.toLowerCase(), role: body.role, name: body.name }, csrf }, 201);
    } catch {
      return c.json({ error: "email_unavailable" }, 409);
    }
  });

  app.post("/api/auth/login", async (c) => {
    const parsed = z.object({ email: z.string().trim().email(), password: z.string().min(1) })
      .safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: "invalid_login", message: "Enter a valid email address and password." }, 400);
    const body = parsed.data;
    const user = db.prepare("SELECT id,email,password_hash,role,name,suspended_at FROM users WHERE email = ?").get(body.email.toLowerCase()) as any;
    const demoOk = env.NODE_ENV !== "production" && user?.password_hash === "pbkdf2$demo$demo" && body.password === "CareerBridgeDemo!2026";
    if (!user || user.suspended_at || (!demoOk && !verifyPassword(body.password, user.password_hash))) {
      return c.json({ error: "invalid_credentials" }, 401);
    }
    const { csrf } = createUserSession(c, user);
    audit(db, user.id, "auth.login", "user", user.id, {});
    return c.json({ user: publicUser(user), csrf });
  });

  app.post("/api/auth/password/demo-change", async (c) => {
    const parsed = z.object({
      email: z.string().trim().email().max(254),
      password: z.string().min(12).max(128)
        .regex(/[a-z]/, "password_requires_lowercase")
        .regex(/[A-Z]/, "password_requires_uppercase")
        .regex(/[0-9]/, "password_requires_number"),
    }).safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: "invalid_demo_password_change", fields: parsed.error.flatten().fieldErrors }, 400);
    const networkLimit = consumeRateLimit("demo_password_change_network", clientAddress(c), 20, 1000 * 60 * 60);
    const accountLimit = consumeRateLimit("demo_password_change_account", parsed.data.email.toLowerCase(), 10, 1000 * 60 * 60);
    if (!networkLimit.allowed || !accountLimit.allowed) {
      const retryAfterSeconds = Math.max(networkLimit.retryAfterSeconds, accountLimit.retryAfterSeconds);
      c.header("Retry-After", String(retryAfterSeconds));
      return c.json({ error: "password_reset_rate_limited", retry_after_seconds: retryAfterSeconds }, 429);
    }
    const demoIds = ["candidate_demo", "employer_demo", "admin_demo"];
    const user = db.prepare("SELECT id,password_hash,suspended_at FROM users WHERE email=?").get(parsed.data.email.toLowerCase()) as any;
    if (!user || user.suspended_at || !demoIds.includes(user.id)) return c.json({ error: "demo_account_not_found" }, 404);
    const demoPasswordReuse = user.password_hash === "pbkdf2$demo$demo" && parsed.data.password === "CareerBridgeDemo!2026";
    if (demoPasswordReuse || verifyPassword(parsed.data.password, user.password_hash)) return c.json({ error: "password_reuse_not_allowed" }, 400);
    const timestamp = now();
    db.transaction(() => {
      db.prepare("UPDATE users SET password_hash=? WHERE id=?").run(hashPassword(parsed.data.password), user.id);
      db.prepare("UPDATE password_reset_tokens SET used_at=? WHERE user_id=? AND used_at IS NULL").run(timestamp, user.id);
      db.prepare("DELETE FROM sessions WHERE user_id=?").run(user.id);
      audit(db, user.id, "auth.demo_password_change.complete", "user", user.id, { sessions_revoked: true, direct_test: true });
    })();
    deleteCookie(c, "cb_session", { path: "/" });
    return c.json({ ok: true, message: "Demo password changed. Sign in with the new password." });
  });

  app.post("/api/auth/password/forgot", async (c) => {
    if (!passwordResetTestMode && env.NODE_ENV === "production" && (!env.RESEND_API_KEY || !env.PASSWORD_RESET_EMAIL_FROM)) {
      return c.json({ error: "password_reset_unavailable", message: "Password recovery is temporarily unavailable. Contact CareerBridge support." }, 503);
    }
    const parsed = z.object({ email: z.string().trim().email().max(254) }).safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: "invalid_email", message: "Enter a valid email address." }, 400);
    const email = parsed.data.email.toLowerCase();
    const networkLimit = consumeRateLimit("password_reset_network", clientAddress(c), 12, 1000 * 60 * 60);
    const accountLimit = consumeRateLimit("password_reset_account", email, 5, 1000 * 60 * 60);
    if (!networkLimit.allowed || !accountLimit.allowed) {
      const retryAfterSeconds = Math.max(networkLimit.retryAfterSeconds, accountLimit.retryAfterSeconds);
      c.header("Retry-After", String(retryAfterSeconds));
      return c.json({ error: "password_reset_rate_limited", retry_after_seconds: retryAfterSeconds }, 429);
    }

    const user = db.prepare("SELECT id,email,suspended_at FROM users WHERE email=?").get(email) as any;
    let developmentResetUrl: string | undefined;
    const directTestEligible = passwordResetTestMode && user?.email.endsWith(".test");
    if (user && !user.suspended_at && (!passwordResetTestMode || directTestEligible)) {
      const token = randomId("cbrst");
      const tokenHash = hmac(token, env.SESSION_SECRET);
      const tokenId = randomId("reset");
      const resetUrl = `${env.APP_URL}/reset-password?token=${encodeURIComponent(token)}`;
      const timestamp = now();
      db.transaction(() => {
        db.prepare("UPDATE password_reset_tokens SET used_at=? WHERE user_id=? AND used_at IS NULL").run(timestamp, user.id);
        db.prepare("INSERT INTO password_reset_tokens (id,user_id,token_hash,requested_from_hash,expires_at,created_at) VALUES (?,?,?,?,?,?)")
          .run(tokenId, user.id, tokenHash, hmac(clientAddress(c), env.SESSION_SECRET), timestamp + 1000 * 60 * 30, timestamp);
        audit(db, user.id, "auth.password_reset.request", "user", user.id, {});
      })();
      if (passwordResetTestMode || env.NODE_ENV !== "production") developmentResetUrl = resetUrl;
      const delivered = passwordResetTestMode ? true : await deliverPasswordResetEmail(env, user.email, resetUrl, tokenId);
      if (!passwordResetTestMode && env.NODE_ENV === "production" && !delivered) {
        audit(db, user.id, "auth.password_reset.delivery_failed", "user", user.id, {});
      }
    }

    return c.json({
      ok: true,
      message: "If an eligible CareerBridge account matches that email, a password reset link will be sent.",
      ...(developmentResetUrl ? { test_reset_url: developmentResetUrl } : {}),
    }, 202);
  });

  app.post("/api/auth/password/reset", async (c) => {
    const resetLimit = consumeRateLimit("password_reset_attempt", clientAddress(c), 20, 1000 * 60 * 60);
    if (!resetLimit.allowed) {
      c.header("Retry-After", String(resetLimit.retryAfterSeconds));
      return c.json({ error: "password_reset_rate_limited", retry_after_seconds: resetLimit.retryAfterSeconds }, 429);
    }
    const parsed = z.object({
      token: z.string().min(20).max(200),
      password: z.string().min(12).max(128)
        .regex(/[a-z]/, "password_requires_lowercase")
        .regex(/[A-Z]/, "password_requires_uppercase")
        .regex(/[0-9]/, "password_requires_number"),
    }).safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: "invalid_password_reset", fields: parsed.error.flatten().fieldErrors }, 400);
    const tokenHash = hmac(parsed.data.token, env.SESSION_SECRET);
    const reset = db.prepare(`SELECT prt.id,prt.user_id,u.password_hash,u.suspended_at FROM password_reset_tokens prt
      JOIN users u ON u.id=prt.user_id WHERE prt.token_hash=? AND prt.used_at IS NULL AND prt.expires_at>?`).get(tokenHash, now()) as any;
    if (!reset || reset.suspended_at) return c.json({ error: "invalid_or_expired_reset_token" }, 400);
    const demoPasswordReuse = reset.password_hash === "pbkdf2$demo$demo" && parsed.data.password === "CareerBridgeDemo!2026";
    if (demoPasswordReuse || verifyPassword(parsed.data.password, reset.password_hash)) return c.json({ error: "password_reuse_not_allowed" }, 400);
    const timestamp = now();
    db.transaction(() => {
      db.prepare("UPDATE users SET password_hash=? WHERE id=?").run(hashPassword(parsed.data.password), reset.user_id);
      db.prepare("UPDATE password_reset_tokens SET used_at=? WHERE user_id=? AND used_at IS NULL").run(timestamp, reset.user_id);
      db.prepare("DELETE FROM sessions WHERE user_id=?").run(reset.user_id);
      audit(db, reset.user_id, "auth.password_reset.complete", "user", reset.user_id, { sessions_revoked: true });
    })();
    deleteCookie(c, "cb_session", { path: "/" });
    return c.json({ ok: true, message: "Password updated. Sign in with your new password." });
  });

  app.post("/api/auth/logout", async (c) => {
    const user = await requireUser(c);
    if (user instanceof Response) return user;
    const csrf = await requireCsrf(c);
    if (csrf) return csrf;
    const session = (c as any).get("session") as { id: string; csrf: string };
    db.prepare("DELETE FROM sessions WHERE id = ?").run(session.id);
    deleteCookie(c, "cb_session", { path: "/" });
    return c.json({ ok: true });
  });

  app.get("/api/auth/me", async (c) => {
    const user = await currentUser(c);
    if (!user) return c.json({ user: null });
    const session = (c as any).get("session") as { id: string; csrf: string };
    return c.json({ user: publicUser(user), csrf: session.csrf });
  });

  app.get("/api/profile", async (c) => {
    const user = await requireUser(c, ["candidate"]);
    if (user instanceof Response) return user;
    const profile = db.prepare("SELECT * FROM candidate_profiles WHERE user_id = ?").get(user.id) ?? {};
    return c.json({ user: publicUser(user), profile });
  });

  app.put("/api/profile", async (c) => {
    const user = await requireUser(c, ["candidate"]);
    if (user instanceof Response) return user;
    const csrf = await requireCsrf(c);
    if (csrf) return csrf;
    const body = z.object({ headline: z.string().max(160).optional(), education: z.string().max(2000).optional(), experience: z.string().max(3000).optional(), skills: z.string().max(1000).optional() }).parse(await c.req.json());
    db.prepare("UPDATE candidate_profiles SET headline=?, education=?, experience=?, skills=? WHERE user_id=?")
      .run(body.headline ?? "", body.education ?? "", body.experience ?? "", body.skills ?? "", user.id);
    audit(db, user.id, "profile.update", "candidate_profile", user.id, {});
    return c.json({ ok: true });
  });

  app.get("/api/jobs", (c) => {
    const q = (c.req.query("q") ?? "").toLowerCase();
    const jobs = db.prepare(`
      SELECT j.*, o.name AS organization_name
      FROM jobs j JOIN organizations o ON o.id = j.organization_id
      WHERE j.status = 'published'
      ORDER BY j.created_at DESC
    `).all().filter((job: any) => !q || `${job.title} ${job.organization_name} ${job.location} ${job.skills}`.toLowerCase().includes(q));
    return c.json({ jobs: jobs.map((job: any) => ({ ...job, verification_requirements: jsonArray(job.verification_requirements) })) });
  });

  app.get("/api/jobs/:id", (c) => {
    const job = db.prepare("SELECT j.*, o.name AS organization_name FROM jobs j JOIN organizations o ON o.id = j.organization_id WHERE j.id = ?").get(c.req.param("id")) as any;
    if (!job) return c.json({ error: "not_found" }, 404);
    return c.json({ job: { ...job, verification_requirements: jsonArray(job.verification_requirements) } });
  });

  app.get("/api/employer/jobs", async (c) => {
    const user = await requireUser(c, ["employer", "admin"]);
    if (user instanceof Response) return user;
    const rows = user.role === "admin"
      ? db.prepare(`
          SELECT j.*, o.name AS organization_name
          FROM jobs j JOIN organizations o ON o.id = j.organization_id
          ORDER BY j.created_at DESC
        `).all()
      : db.prepare(`
          SELECT j.*, o.name AS organization_name
          FROM jobs j JOIN organizations o ON o.id = j.organization_id
          WHERE o.owner_user_id = ?
          ORDER BY j.created_at DESC
        `).all(user.id);
    return c.json({ jobs: rows.map((job: any) => ({ ...job, verification_requirements: jsonArray(job.verification_requirements) })) });
  });

  app.post("/api/employer/jobs", async (c) => {
    const user = await requireUser(c, ["employer", "admin"]);
    if (user instanceof Response) return user;
    const csrf = await requireCsrf(c);
    if (csrf) return csrf;
    const body = z.object({
      title: z.string().min(3),
      location: z.string().min(2),
      work_mode: z.enum(["remote", "hybrid", "onsite"]),
      employment_type: z.enum(["internship", "full-time", "part-time", "contract"]),
      compensation: z.string().optional(),
      description: z.string().min(20),
      qualifications: z.string().optional(),
      skills: z.string().optional(),
      deadline: z.string().optional(),
      verification_requirements: z.array(z.string()).default(["identity_verified"]),
      status: z.enum(["draft", "published"]).default("draft"),
    }).parse(await c.req.json());
    const org = db.prepare("SELECT * FROM organizations WHERE owner_user_id = ? LIMIT 1").get(user.id) as any;
    if (!org && user.role !== "admin") return c.json({ error: "organization_required" }, 400);
    if (org?.status !== "approved" && user.role !== "admin") return c.json({ error: "organization_not_approved" }, 403);
    const safeReqs = body.verification_requirements.filter((r) => REQUIREMENT_TO_SCOPE[r]);
    const id = randomId("job");
    db.prepare(`
      INSERT INTO jobs (id,organization_id,title,location,work_mode,employment_type,compensation,description,qualifications,skills,deadline,verification_requirements,status,created_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    `).run(id, org?.id ?? "org_demo", body.title, body.location, body.work_mode, body.employment_type, body.compensation ?? "", body.description, body.qualifications ?? "", body.skills ?? "", body.deadline ?? "", JSON.stringify(safeReqs), body.status, now());
    audit(db, user.id, "job.create", "job", id, { verification_requirements: safeReqs });
    return c.json({ id }, 201);
  });

  app.post("/api/jobs/:id/apply", async (c) => {
    const user = await requireUser(c, ["candidate"]);
    if (user instanceof Response) return user;
    const csrf = await requireCsrf(c);
    if (csrf) return csrf;
    const job = db.prepare("SELECT * FROM jobs WHERE id = ? AND status = 'published'").get(c.req.param("id")) as any;
    if (!job) return c.json({ error: "not_found" }, 404);
    const id = randomId("app");
    const status = jsonArray(job.verification_requirements).length ? "verification_required" : "submitted";
    try {
      db.prepare("INSERT INTO applications (id,job_id,candidate_user_id,status,cover_note,created_at,updated_at) VALUES (?,?,?,?,?,?,?)")
        .run(id, job.id, user.id, status, (await c.req.json().catch(() => ({})) as any).cover_note ?? "", now(), now());
      audit(db, user.id, "application.submit", "application", id, { job_id: job.id });
      return c.json({ id, status }, 201);
    } catch {
      return c.json({ error: "already_applied" }, 409);
    }
  });

  app.get("/api/applications", async (c) => {
    const user = await requireUser(c);
    if (user instanceof Response) return user;
    const rows = user.role === "candidate"
      ? db.prepare("SELECT a.*, j.title, o.name AS organization_name FROM applications a JOIN jobs j ON j.id=a.job_id JOIN organizations o ON o.id=j.organization_id WHERE a.candidate_user_id=? ORDER BY a.created_at DESC").all(user.id)
      : db.prepare("SELECT a.*, j.title, u.name AS candidate_name FROM applications a JOIN jobs j ON j.id=a.job_id JOIN organizations o ON o.id=j.organization_id JOIN users u ON u.id=a.candidate_user_id WHERE o.owner_user_id=? ORDER BY a.created_at DESC").all(user.id);
    return c.json({ applications: rows });
  });

  app.get("/api/passid/pay/readiness", async (c) => {
    const user = await requireUser(c, ["candidate", "employer", "admin"]);
    if (user instanceof Response) return user;
    c.header("Cache-Control", "private, no-store");

    const product = {
      mode: env.PASSID_PAY_ENABLED && passidPay ? "live" : "unavailable",
      // PASSID documents no fund movement for sandbox or current trust-layer-only live keys.
      transfers_enabled: false,
      public_api_available: env.PASSID_PAY_ENABLED,
    } as const;

    const readinessRows = user.role === "candidate"
      ? db.prepare(`
          SELECT a.id, a.status AS application_status, j.title, o.name AS organization_name,
            j.verification_requirements, pc.status AS connection_status,
            pc.consent_status, pc.expires_at, vr.result_json,
            CASE WHEN psb.candidate_user_id IS NULL THEN 0 ELSE 1 END AS identity_bound
          FROM applications a
          JOIN jobs j ON j.id=a.job_id
          JOIN organizations o ON o.id=j.organization_id
          LEFT JOIN passid_connections pc ON pc.id=(
            SELECT latest.id FROM passid_connections latest
            WHERE latest.application_id=a.id AND latest.candidate_user_id=a.candidate_user_id
            ORDER BY latest.updated_at DESC LIMIT 1
          )
          LEFT JOIN verification_results vr ON vr.application_id=a.id
          LEFT JOIN passid_subject_bindings psb ON psb.candidate_user_id=a.candidate_user_id AND psb.status='bound'
          WHERE a.candidate_user_id=? ORDER BY a.created_at DESC
        `).all(user.id) as any[]
      : db.prepare(`
          SELECT a.id, a.status AS application_status, j.title, o.name AS organization_name,
            j.verification_requirements, pc.status AS connection_status,
            pc.consent_status, pc.expires_at, vr.result_json,
            CASE WHEN psb.candidate_user_id IS NULL THEN 0 ELSE 1 END AS identity_bound
          FROM applications a
          JOIN jobs j ON j.id=a.job_id
          JOIN organizations o ON o.id=j.organization_id
          LEFT JOIN passid_connections pc ON pc.id=(
            SELECT latest.id FROM passid_connections latest
            WHERE latest.application_id=a.id AND latest.candidate_user_id=a.candidate_user_id
            ORDER BY latest.updated_at DESC LIMIT 1
          )
          LEFT JOIN verification_results vr ON vr.application_id=a.id
          LEFT JOIN passid_subject_bindings psb ON psb.candidate_user_id=a.candidate_user_id AND psb.status='bound'
          WHERE (?='admin' OR o.owner_user_id=?) ORDER BY a.created_at DESC
        `).all(user.role, user.id) as any[];

    const applications = readinessRows.map(payReadinessFromRow);

    const summary = applications.reduce((counts, application) => {
      counts.total += 1;
      if (application.verification_state === "verification_complete") counts.verification_complete += 1;
      else if (["revoked", "expired", "identity_conflict"].includes(application.verification_state)) counts.attention_required += 1;
      else counts.needs_verification += 1;
      return counts;
    }, { total: 0, verification_complete: 0, needs_verification: 0, attention_required: 0 });

    return c.json({ product, role: user.role, summary, applications: user.role === "candidate" ? applications : undefined });
  });

  // PASSID's official public demo is intentionally separate from CareerBridge's
  // application readiness. It uses synthetic identities and never moves funds.
  app.post("/api/passid/pay/demo/intents", async (c) => {
    const user = await requireUser(c, ["candidate", "employer", "admin"]);
    if (user instanceof Response) return user;
    const csrf = await requireCsrf(c);
    if (csrf) return csrf;
    const parsed = z.object({
      amount: z.number().int().min(100).max(100_000_000),
      currency: z.literal("USD"),
      purpose: z.literal("contractor_payout"),
      scenario: z.string().refine((value) => PASSID_PAY_DEMO_SCENARIOS.has(value)),
    }).safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: "invalid_demo_payment_intent" }, 400);
    const limit = consumeRateLimit("passid_pay_demo", user.id, 30, 60 * 60 * 1000);
    if (!limit.allowed) return c.json({ error: "passid_pay_demo_rate_limited", retry_after_seconds: limit.retryAfterSeconds }, 429);
    const result = await callPassidPayPublicDemo("/payment-intents", parsed.data);
    if (!result.ok) return c.json({ error: "passid_pay_demo_unavailable", message: result.error }, 502);
    const hostedUrl = result.data?.hosted_url ? normalizePassidHostedUrl(String(result.data.hosted_url)) : null;
    if (result.data?.hosted_url && !hostedUrl) return c.json({ error: "passid_pay_demo_unavailable", message: "PASSID returned an invalid hosted URL" }, 502);
    audit(db, user.id, "pay.demo.intent.create", "passid_demo_intent", result.data.id, { scenario: parsed.data.scenario, amount: parsed.data.amount });
    return c.json({ environment: result.environment, intent: { ...result.data, hosted_url: hostedUrl } }, 201);
  });

  app.post("/api/passid/pay/demo/intents/:id/consent", async (c) => {
    const user = await requireUser(c, ["candidate", "employer", "admin"]);
    if (user instanceof Response) return user;
    const csrf = await requireCsrf(c);
    if (csrf) return csrf;
    const id = c.req.param("id");
    if (!/^pi_sbx_[a-zA-Z0-9]+$/.test(id)) return c.json({ error: "invalid_demo_payment_intent" }, 400);
    const parsed = z.object({ approved: z.boolean(), confirm_destination: z.boolean() }).safeParse(await c.req.json().catch(() => null));
    if (!parsed.success || parsed.data.confirm_destination !== parsed.data.approved) return c.json({ error: "invalid_demo_consent" }, 400);
    const result = await callPassidPayPublicDemo(`/payment-intents/${id}/consent`, parsed.data);
    if (!result.ok) return c.json({ error: "passid_pay_demo_unavailable", message: result.error }, 502);
    audit(db, user.id, "pay.demo.consent", "passid_demo_intent", id, { approved: parsed.data.approved });
    return c.json({ environment: result.environment, intent: result.data });
  });

  app.post("/api/passid/pay/demo/intents/:id/execute", async (c) => {
    const user = await requireUser(c, ["candidate", "employer", "admin"]);
    if (user instanceof Response) return user;
    const csrf = await requireCsrf(c);
    if (csrf) return csrf;
    const id = c.req.param("id");
    if (!/^pi_sbx_[a-zA-Z0-9]+$/.test(id)) return c.json({ error: "invalid_demo_payment_intent" }, 400);
    const result = await callPassidPayPublicDemo(`/payment-intents/${id}/execute`, {});
    if (!result.ok) return c.json({ error: "passid_pay_demo_unavailable", message: result.error }, 502);
    audit(db, user.id, "pay.demo.intent.execute", "passid_demo_intent", id, { outcome: result.data?.outcome ?? result.data?.intent?.status });
    return c.json({ environment: result.environment, result: result.data });
  });

  app.get("/api/passid/pay/intents", async (c) => {
    const user = await requireUser(c, ["candidate", "employer", "admin"]);
    if (user instanceof Response) return user;
    c.header("Cache-Control", "private, no-store");
    const intents = user.role === "candidate"
      ? db.prepare(`
          SELECT ppi.id,ppi.amount_minor,ppi.currency,ppi.purpose,ppi.status,ppi.hosted_url,ppi.created_at,ppi.updated_at,
            j.title,o.name AS organization_name
          FROM pay_payment_intents ppi
          JOIN applications a ON a.id=ppi.application_id
          JOIN jobs j ON j.id=a.job_id JOIN organizations o ON o.id=ppi.organization_id
          WHERE ppi.candidate_user_id=? ORDER BY ppi.created_at DESC
        `).all(user.id)
      : db.prepare(`
          SELECT ppi.id,ppi.amount_minor,ppi.currency,ppi.purpose,ppi.status,ppi.created_at,ppi.updated_at,
            j.title,o.name AS organization_name,u.name AS candidate_name
          FROM pay_payment_intents ppi
          JOIN applications a ON a.id=ppi.application_id
          JOIN jobs j ON j.id=a.job_id JOIN organizations o ON o.id=ppi.organization_id
          JOIN users u ON u.id=ppi.candidate_user_id
          WHERE (?='admin' OR o.owner_user_id=?) ORDER BY ppi.created_at DESC
        `).all(user.role, user.id);
    return c.json({
      environment: env.PASSID_ENVIRONMENT,
      // PassID Pay's own docs: no live funds move regardless of environment yet.
      transfers_enabled: false,
      intents,
    });
  });

  app.post("/api/passid/pay/intents", async (c) => {
    const user = await requireUser(c, ["employer", "admin"]);
    if (user instanceof Response) return user;
    const csrf = await requireCsrf(c);
    if (csrf) return csrf;
    if (!env.PASSID_PAY_ENABLED || !passidPay) return c.json({ error: "pay_not_configured" }, 404);
    const parsed = z.object({
      application_id: z.string().min(1).max(100),
      amount_minor: z.number().int().min(1).max(100000000),
      currency: z.literal("USD"),
      purpose: z.string().trim().min(3).max(160),
      destination_id: z.string().trim().min(3).max(160).regex(/^[A-Za-z0-9._:-]+$/),
      policy_id: z.string().trim().min(3).max(160).regex(/^[A-Za-z0-9._:-]+$/),
      idempotency_key: z.string().trim().min(8).max(100).regex(/^[A-Za-z0-9._:-]+$/),
    }).safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: "invalid_payment_intent", fields: parsed.error.flatten().fieldErrors }, 400);
    const row = db.prepare(`
      SELECT a.id,a.candidate_user_id,j.organization_id,o.owner_user_id,a.status AS application_status,j.title,o.name AS organization_name,j.verification_requirements,
        pc.connection_id,pc.status AS connection_status,pc.consent_status,pc.expires_at,vr.result_json,
        CASE WHEN psb.candidate_user_id IS NULL THEN 0 ELSE 1 END AS identity_bound
      FROM applications a JOIN jobs j ON j.id=a.job_id JOIN organizations o ON o.id=j.organization_id
      LEFT JOIN passid_connections pc ON pc.id=(SELECT latest.id FROM passid_connections latest WHERE latest.application_id=a.id AND latest.candidate_user_id=a.candidate_user_id ORDER BY latest.updated_at DESC LIMIT 1)
      LEFT JOIN verification_results vr ON vr.application_id=a.id
      LEFT JOIN passid_subject_bindings psb ON psb.candidate_user_id=a.candidate_user_id AND psb.status='bound'
      WHERE a.id=?
    `).get(parsed.data.application_id) as any;
    if (!row || (user.role !== "admin" && row.owner_user_id !== user.id)) return c.json({ error: "application_not_found" }, 404);
    if (payReadinessFromRow(row).verification_state !== "verification_complete") return c.json({ error: "passid_verification_required" }, 409);
    if (!row.connection_id) return c.json({ error: "passid_connection_required" }, 409);
    const replay = db.prepare("SELECT id,passid_intent_id,status,hosted_url FROM pay_payment_intents WHERE organization_id=? AND idempotency_key=?").get(row.organization_id, parsed.data.idempotency_key) as any;
    if (replay) return c.json({ ...replay, replayed: true });
    let created;
    let authorized;
    let hostedUrl: string;
    try {
      created = await passidPay.createPaymentIntent({
        amount: parsed.data.amount_minor,
        currency: parsed.data.currency,
        purpose: parsed.data.purpose,
        recipient: {
          connection_id: row.connection_id,
          destination_id: parsed.data.destination_id,
        },
        policy_id: parsed.data.policy_id,
        idempotency_key: parsed.data.idempotency_key,
      });
      authorized = await passidPay.merchantAuthorize(created.id);
      hostedUrl = normalizePassidHostedUrl(authorized.hosted_url ?? created.hosted_url ?? "") ?? "";
      if (!hostedUrl) throw new Error("PASSID_PAY_UNSAFE_HOSTED_URL");
    } catch (error) {
      console.error("[passid pay intent create failed]", { requestId: (error as any)?.requestId, status: (error as any)?.status });
      return c.json({ error: "passid_pay_unavailable" }, 502);
    }
    const localId = randomId("ppi");
    const timestamp = now();
    db.transaction(() => {
      db.prepare(`INSERT INTO pay_payment_intents (id,passid_intent_id,organization_id,application_id,candidate_user_id,created_by_user_id,amount_minor,currency,purpose,destination_id,policy_id,status,hosted_url,idempotency_key,created_at,updated_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
        .run(localId, created.id, row.organization_id, row.id, row.candidate_user_id, user.id, parsed.data.amount_minor, parsed.data.currency, parsed.data.purpose, parsed.data.destination_id, parsed.data.policy_id, "requires_consent", hostedUrl, parsed.data.idempotency_key, timestamp, timestamp);
      db.prepare("INSERT INTO pay_payment_events (id,payment_intent_id,type,actor_user_id,payload_summary,created_at) VALUES (?,?,?,?,?,?)")
        .run(randomId("ppevt"), localId, "intent.merchant_authorized", user.id, JSON.stringify({ amount_minor: parsed.data.amount_minor, currency: "USD", policy_id: parsed.data.policy_id }), timestamp);
      audit(db, user.id, "pay.intent.merchant_authorize", "payment_intent", localId, { amount_minor: parsed.data.amount_minor, currency: "USD", passid_intent_id: created.id, policy_id: parsed.data.policy_id });
    })();
    return c.json({ id: localId, passid_intent_id: created.id, status: "requires_consent", hosted_url: hostedUrl }, 201);
  });

  app.post("/api/passid/pay/intents/:id/refresh", async (c) => {
    const user = await requireUser(c, ["candidate", "employer", "admin"]);
    if (user instanceof Response) return user;
    const csrf = await requireCsrf(c);
    if (csrf) return csrf;
    if (!env.PASSID_PAY_ENABLED || !passidPay) return c.json({ error: "pay_not_configured" }, 404);
    const intent = db.prepare(`SELECT ppi.id,ppi.passid_intent_id,ppi.status,ppi.candidate_user_id,o.owner_user_id
      FROM pay_payment_intents ppi JOIN organizations o ON o.id=ppi.organization_id WHERE ppi.id=?`).get(c.req.param("id")) as any;
    const allowed = intent && (user.role === "admin" || intent.owner_user_id === user.id || intent.candidate_user_id === user.id);
    if (!allowed) return c.json({ error: "payment_intent_not_found" }, 404);
    try {
      const result = await passidPay.retrievePaymentIntent(intent.passid_intent_id);
      const status = localPayStatus(result.status, intent.status);
      const refreshedHostedUrl = result.hosted_url ? normalizePassidHostedUrl(result.hosted_url) : null;
      if (result.hosted_url && !refreshedHostedUrl) throw new Error("PASSID_PAY_UNSAFE_HOSTED_URL");
      const timestamp = now();
      db.prepare("UPDATE pay_payment_intents SET status=?,hosted_url=COALESCE(?,hosted_url),consented_at=CASE WHEN ?='ready_to_execute' AND consented_at IS NULL THEN ? ELSE consented_at END,updated_at=? WHERE id=?")
        .run(status, refreshedHostedUrl, status, timestamp, timestamp, intent.id);
      audit(db, user.id, "pay.intent.refresh", "payment_intent", intent.id, { status, passid_status: result.status });
      return c.json({ id: intent.id, status, passid_status: result.status, hosted_url: refreshedHostedUrl });
    } catch (error) {
      console.error("[passid pay intent refresh failed]", { requestId: (error as any)?.requestId, status: (error as any)?.status });
      return c.json({ error: "passid_pay_unavailable" }, 502);
    }
  });

  app.post("/api/passid/pay/intents/:id/execute", async (c) => {
    const user = await requireUser(c, ["employer", "admin"]);
    if (user instanceof Response) return user;
    const csrf = await requireCsrf(c);
    if (csrf) return csrf;
    if (!env.PASSID_PAY_ENABLED || !passidPay) return c.json({ error: "pay_not_configured" }, 404);
    const intent = db.prepare(`SELECT ppi.id,ppi.passid_intent_id,ppi.status,o.owner_user_id FROM pay_payment_intents ppi JOIN organizations o ON o.id=ppi.organization_id WHERE ppi.id=?`).get(c.req.param("id")) as any;
    if (!intent || (user.role !== "admin" && intent.owner_user_id !== user.id)) return c.json({ error: "payment_intent_not_found" }, 404);
    if (intent.status !== "ready_to_execute") return c.json({ error: "payment_intent_not_ready", status: intent.status }, 409);
    let result;
    try {
      result = await passidPay.execute(intent.passid_intent_id);
    } catch (error) {
      const timestamp = now();
      db.prepare("UPDATE pay_payment_intents SET status='failed',updated_at=? WHERE id=?").run(timestamp, intent.id);
      console.error("[passid pay execute failed]", { requestId: (error as any)?.requestId, status: (error as any)?.status });
      return c.json({ error: "passid_pay_execute_failed" }, 502);
    }
    const completed = result.outcome === "completed" || result.status === "completed" || result.status === "simulated_completed";
    const status = completed ? "simulated_completed" : "failed";
    let credentialVerified: boolean | null = null;
    let credentialStatus = result.credential_status ?? null;
    if (completed && result.credential_id) {
      try {
        const verification = await passidPay.verifyCredential(result.credential_id);
        credentialVerified = verification.verified;
        credentialStatus = verification.status ?? credentialStatus;
      } catch (error) {
        console.error("[passid pay credential verify failed]", { requestId: (error as any)?.requestId, status: (error as any)?.status });
        credentialVerified = false;
      }
    }
    const timestamp = now();
    db.transaction(() => {
      db.prepare("UPDATE pay_payment_intents SET status=?,credential_id=?,credential_verified=?,credential_status=?,executed_at=?,updated_at=? WHERE id=?")
        .run(status, result.credential_id ?? null, credentialVerified == null ? null : Number(credentialVerified), credentialStatus, timestamp, timestamp, intent.id);
      db.prepare("INSERT INTO pay_payment_events (id,payment_intent_id,type,actor_user_id,payload_summary,created_at) VALUES (?,?,?,?,?,?)")
        .run(randomId("ppevt"), intent.id, "intent.executed", user.id, JSON.stringify({ status, credential_id: result.credential_id ?? null }), timestamp);
      audit(db, user.id, "pay.intent.execute", "payment_intent", intent.id, { status });
    })();
    return c.json({ id: intent.id, status, credential_id: result.credential_id ?? null, credential_verified: credentialVerified, credential_status: credentialStatus });
  });

  app.get("/api/passid/pay/intents/:id/events", async (c) => {
    const user = await requireUser(c, ["candidate", "employer", "admin"]);
    if (user instanceof Response) return user;
    if (!env.PASSID_PAY_ENABLED || !passidPay) return c.json({ error: "pay_not_configured" }, 404);
    const intent = db.prepare(`SELECT ppi.id,ppi.passid_intent_id,ppi.candidate_user_id,o.owner_user_id
      FROM pay_payment_intents ppi JOIN organizations o ON o.id=ppi.organization_id WHERE ppi.id=?`).get(c.req.param("id")) as any;
    if (!intent) return c.json({ error: "payment_intent_not_found" }, 404);
    const allowed = user.role === "admin" || intent.owner_user_id === user.id || intent.candidate_user_id === user.id;
    if (!allowed) return c.json({ error: "payment_intent_not_found" }, 404);
    try {
      const events = await passidPay.listEvents(intent.passid_intent_id);
      return c.json({ events });
    } catch (error) {
      console.error("[passid pay events fetch failed]", { requestId: (error as any)?.requestId, status: (error as any)?.status });
      return c.json({ error: "passid_pay_unavailable" }, 502);
    }
  });

  app.get("/api/employer/applicants/:id", async (c) => {
    const user = await requireUser(c, ["employer", "admin"]);
    if (user instanceof Response) return user;
    const appRow = db.prepare(`
      SELECT a.*, u.name AS candidate_name, j.title, o.owner_user_id
      FROM applications a JOIN users u ON u.id=a.candidate_user_id JOIN jobs j ON j.id=a.job_id JOIN organizations o ON o.id=j.organization_id
      WHERE a.id=?
    `).get(c.req.param("id")) as any;
    if (!appRow) return c.json({ error: "not_found" }, 404);
    if (user.role !== "admin" && appRow.owner_user_id !== user.id) return c.json({ error: "not_found" }, 404);
    const verification = db.prepare("SELECT result_json, updated_at FROM verification_results WHERE application_id=?").get(appRow.id) as any;
    return c.json({
      applicant: appRow,
      passid_verification: verification ? JSON.parse(verification.result_json) : { status: "not_connected" },
    });
  });

  app.post("/api/passid/connect/sessions", async (c) => {
    const user = await requireUser(c, ["candidate"]);
    if (user instanceof Response) return user;
    const csrf = await requireCsrf(c);
    if (csrf) return csrf;
    const body = z.object({ application_id: z.string() }).parse(await c.req.json());
    const appRow = db.prepare("SELECT a.*, j.verification_requirements, j.title FROM applications a JOIN jobs j ON j.id=a.job_id WHERE a.id=? AND a.candidate_user_id=?").get(body.application_id, user.id) as any;
    if (!appRow) return c.json({ error: "application_not_found" }, 404);
    const profile = db.prepare("SELECT passid_status FROM candidate_profiles WHERE user_id=?").get(user.id) as any;
    if (profile?.passid_status === "identity_conflict") return c.json({ error: "passid_identity_conflict" }, 409);
    const existingConnection = db.prepare("SELECT id,status,consent_status FROM passid_connections WHERE application_id=? AND candidate_user_id=? AND consent_status NOT IN ('revoked','expired') ORDER BY created_at DESC LIMIT 1")
      .get(appRow.id, user.id) as any;
    if (existingConnection) return c.json({ error: "passid_already_connected", connection_id: existingConnection.id }, 409);
    const requiredScopes = jsonArray(appRow.verification_requirements).map((req) => REQUIREMENT_TO_SCOPE[req]).filter(Boolean);
    const scopes = sanitizeScopes(requiredScopes, APPROVED_SCOPES);
    if (!scopes.length) return c.json({ error: "no_approved_scopes" }, 400);

    const existingSession = db.prepare(`
      SELECT passid_session_id, hosted_url, expires_at, scopes, status
      FROM passid_sessions
      WHERE application_id=? AND candidate_user_id=? AND expires_at > ? AND used_at IS NULL
        AND status IN ('creating','pending','pending_customer')
      ORDER BY created_at DESC
      LIMIT 1
    `).get(appRow.id, user.id, now()) as any;
    if (existingSession?.status === "creating") {
      return c.json({ error: "session_creation_in_progress" }, 409);
    }
    if (existingSession?.hosted_url && existingSession?.passid_session_id) {
      return c.json({
        hosted_url: existingSession.hosted_url,
        session_id: existingSession.passid_session_id,
        expires_at: new Date(Number(existingSession.expires_at)).toISOString(),
        requested_scopes: jsonArray(existingSession.scopes),
        reused: true,
      });
    }

    // Reusing an active session does not create another upstream session and must not consume
    // the session-creation rate limit.
    // Sandbox runs power client demos where the same application is verified repeatedly in quick
    // succession; live keeps the tighter production-tuned limits.
    const isSandbox = env.PASSID_ENVIRONMENT === "sandbox";
    const address = clientAddress(c);
    // A missing proxy address is shared by every candidate. The authenticated
    // account limit still applies, but a shared fallback must not block
    // unrelated accounts from creating their own sessions.
    const checks = [
      { action: "passid_session_attempt", key: user.id, limit: 5, windowMs: 1000 * 60 },
      { action: "passid_session", key: user.id, limit: isSandbox ? 50 : 10, windowMs: 1000 * 60 * 60 },
    ];
    if (address !== "unknown-client") checks.push({ action: "passid_session_network", key: address, limit: isSandbox ? 300 : 60, windowMs: 1000 * 60 * 60 });
    const connectLimit = consumeRateLimits(checks);
    if (!connectLimit.allowed) {
      c.header("Retry-After", String(connectLimit.retryAfterSeconds));
      return c.json({ error: "passid_session_rate_limited", retry_after_seconds: connectLimit.retryAfterSeconds }, 429);
    }

    const state = randomId("state");
    const pkce = createPkcePair();
    const sessionRecordId = randomId("cbsess");
    const expiresAt = now() + 1000 * 60 * 15;
    db.prepare("INSERT INTO passid_sessions (id,application_id,candidate_user_id,state_hash,pkce_verifier_ciphertext,redirect_uri,status,scopes,purpose,environment,expires_at,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
      .run(sessionRecordId, appRow.id, user.id, hmac(state, env.SESSION_SECRET), encryptSecret(pkce.verifier, env.ENCRYPTION_KEY), env.PASSID_REDIRECT_URL, "creating", JSON.stringify(scopes), `CareerBridge application: ${appRow.title}`, env.PASSID_ENVIRONMENT, expiresAt, now());
    try {
      const created = await passid.createSession({
        scopes,
        purpose: `CareerBridge verification for ${appRow.title}`,
        return_url: env.PASSID_REDIRECT_URL,
        application_reference: appRow.id,
        idempotency_key: sessionRecordId,
        state,
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        access_duration: "90days",
      });
      const connectHostedUrl = normalizePassidHostedUrl(created.hosted_url);
      if (!connectHostedUrl || /client_secret|secret=/i.test(connectHostedUrl)) {
        throw new Error("PASSID_UNSAFE_HOSTED_URL");
      }
      const upstreamExpiry = created.expires_at ? Date.parse(created.expires_at) : NaN;
      const effectiveExpiry = Number.isFinite(upstreamExpiry) ? Math.min(expiresAt, upstreamExpiry) : expiresAt;
      db.prepare("UPDATE passid_sessions SET passid_session_id=?, hosted_url=?, status=?, expires_at=? WHERE id=?")
        .run(created.session_id, connectHostedUrl, created.status, effectiveExpiry, sessionRecordId);
      audit(db, user.id, "passid.session.create", "application", appRow.id, { scopes, environment: env.PASSID_ENVIRONMENT });
      return c.json({
        hosted_url: connectHostedUrl,
        session_id: created.session_id,
        expires_at: new Date(effectiveExpiry).toISOString(),
        requested_scopes: scopes,
      });
    } catch (error) {
      db.prepare("UPDATE passid_sessions SET status='failed' WHERE id=?").run(sessionRecordId);
      // Failed upstream calls are still subject to the short attempt limit,
      // but must not exhaust the hourly allowance for successful sessions.
      const refund = db.prepare("DELETE FROM security_rate_limit_events WHERE id=?");
      for (const event of connectLimit.events) {
        if (event.action !== "passid_session_attempt") refund.run(event.id);
      }
      const errorBody = (error as any)?.body ?? {};
      console.error("[passid.session.create error]", { 
        status: (error as any)?.status,
        code: errorBody?.error?.code,
        requestId: (error as any)?.requestId
      });
      const status = (error as any)?.status === 429 ? 429 : 502;
      const retryAfterSeconds = (error as any)?.retryAfterSeconds;
      if ((error as any)?.status === 401 || errorBody?.error?.code === "LIVE_MODE_NOT_ENABLED") {
        return c.json({ error: "passid_configuration_error", message: "PASSID Connect needs an administrator to check its live access and API key." }, 503);
      }
      if (status === 429) {
        if (retryAfterSeconds != null) c.header("Retry-After", String(retryAfterSeconds));
        return c.json({
          error: "passid_rate_limited",
          message: "PASSID is rate limiting session creation. Please retry shortly.",
          retry_after_seconds: retryAfterSeconds ?? 60,
          passid_request_id: (error as any)?.requestId,
        }, 429);
      }
      return c.json({
        error: "passid_session_failed",
        message: "Could not create a PASSID session. Please retry shortly.",
        passid_request_id: (error as any)?.requestId,
      }, status);
    }
  });

  app.get("/api/passid/callback", async (c) => {
    const state = c.req.query("state") ?? "";
    if (!state) return c.redirect(`${env.APP_URL}/verification?result=missing_state`);
    const stateHash = hmac(state, env.SESSION_SECRET);
    const row = db.prepare("SELECT * FROM passid_sessions WHERE state_hash=?").get(stateHash) as any;
    if (!row || row.used_at || row.expires_at < now()) return c.redirect(`${env.APP_URL}/verification?result=invalid_state`);
    if (!row.passid_session_id) return c.redirect(`${env.APP_URL}/verification?result=session_missing`);
    const callbackSessionId = c.req.query("session_id");
    if (callbackSessionId && callbackSessionId !== row.passid_session_id) {
      return c.redirect(`${env.APP_URL}/verification?result=invalid_state`);
    }
    try {
      const callbackStatus = c.req.query("status") ?? "";
      if (callbackStatus === "declined") {
        db.prepare("UPDATE passid_sessions SET used_at=?, status='declined', pkce_verifier_ciphertext=NULL WHERE id=? AND used_at IS NULL").run(now(), row.id);
        audit(db, row.candidate_user_id, "passid.callback.complete", "application", row.application_id, { status: "declined" });
        return c.redirect(`${env.APP_URL}/verification?result=declined`);
      }
      const code = c.req.query("code") ?? "";
      const result = code && row.pkce_verifier_ciphertext
        ? await passid.exchangeCode({
            session_id: row.passid_session_id,
            code,
            redirect_uri: row.redirect_uri ?? env.PASSID_REDIRECT_URL,
            code_verifier: decryptSecret(row.pkce_verifier_ciphertext, env.ENCRYPTION_KEY),
            idempotency_key: `${row.id}_token`,
          })
        : env.PASSID_ENVIRONMENT === "sandbox"
          ? await passid.retrieveSession(row.passid_session_id)
          : null;
      if (!result) return c.redirect(`${env.APP_URL}/verification?result=missing_code`);
      if (result.session_id !== row.passid_session_id) {
        return c.redirect(`${env.APP_URL}/verification?result=session_mismatch`);
      }
      if (result.status === "pending" || result.status === "pending_customer") {
        return c.redirect(`${env.APP_URL}/verification?result=pending`);
      }
      if (result.status !== "approved") {
        db.prepare("UPDATE passid_sessions SET used_at=?, status=?, pkce_verifier_ciphertext=NULL WHERE id=? AND used_at IS NULL").run(now(), result.status, row.id);
        audit(db, row.candidate_user_id, "passid.callback.complete", "application", row.application_id, { status: result.status });
        return c.redirect(`${env.APP_URL}/verification?result=${encodeURIComponent(result.status)}`);
      }
      if (!result.connection_id) throw new Error("PASSID_APPROVED_WITHOUT_CONNECTION");
      if (env.PASSID_ENVIRONMENT === "live" && !result.institution_subject_id) {
        throw new Error("PASSID_MISSING_INSTITUTION_SUBJECT");
      }

      const requestedScopes = jsonArray(row.scopes);
      const grantedScopes = sanitizeScopes(result.granted_scopes, requestedScopes);
      const committed = db.transaction(() => {
        const update = db.prepare("UPDATE passid_sessions SET used_at=?, status=?, pkce_verifier_ciphertext=NULL WHERE id=? AND used_at IS NULL").run(now(), result.status, row.id);
        if (update.changes !== 1) return false;
        const subjectHash = result.institution_subject_id ? hmac(result.institution_subject_id, env.ENCRYPTION_KEY) : null;
        if (result.institution_subject_id) {
          const binding = bindPassidSubject(row.candidate_user_id, result.institution_subject_id, result.connection_id!);
          if (binding === "duplicate_identity" || binding === "identity_mismatch") {
            db.prepare("UPDATE candidate_profiles SET passid_status='identity_conflict' WHERE user_id=?").run(row.candidate_user_id);
            db.prepare("UPDATE passid_sessions SET status=? WHERE id=?").run(binding, row.id);
            db.prepare("UPDATE applications SET status='identity_conflict', updated_at=? WHERE id=?").run(now(), row.application_id);
            audit(db, row.candidate_user_id, `passid.${binding}`, "application", row.application_id, {});
            return binding;
          }
        }
        const priorConnection = db.prepare("SELECT id FROM passid_connections WHERE application_id=? AND candidate_user_id=? AND consent_status NOT IN ('revoked','expired') LIMIT 1")
          .get(row.application_id, row.candidate_user_id) as any;
        if (priorConnection) return "already_connected";
        const connectionId = randomId("cbconn");
        db.prepare("INSERT INTO passid_connections (id,application_id,candidate_user_id,passid_session_id,connection_id,status,granted_scopes,consent_status,expires_at,last_api_request_id,institution_subject_hash,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)")
          .run(connectionId, row.application_id, row.candidate_user_id, row.passid_session_id, result.connection_id, result.status, JSON.stringify(grantedScopes), "active", result.expires_at ? Date.parse(result.expires_at) : null, result.request_id ?? null, subjectHash, now(), now());
        const scopeStatus = (scope: string, key: string) => requestedScopes.includes(scope)
          ? (grantedScopes.includes(scope) ? (result.verification[key] ?? "available") : "not_granted")
          : "not_requested";
        const safeResult = {
          identity: scopeStatus("identity.read", "identity"),
          income: scopeStatus("income.read", "income"),
          account_ownership: scopeStatus("accounts.read", "account_ownership"),
          verification_status: scopeStatus("verification_status.read", "verification_status"),
          consent_status: "active",
          granted_scopes: grantedScopes,
          updated_at: new Date().toISOString(),
        };
        const requiredStatuses = [
          ["identity.read", safeResult.identity],
          ["income.read", safeResult.income],
          ["accounts.read", safeResult.account_ownership],
          ["verification_status.read", safeResult.verification_status],
        ].filter(([scope]) => requestedScopes.includes(scope));
        const verificationComplete = requiredStatuses.every(([, status]) =>
          ["verified", "approved", "active"].includes(String(status).toLowerCase()),
        );
        db.prepare("INSERT OR REPLACE INTO verification_results (id,application_id,candidate_user_id,result_json,updated_at) VALUES (?,?,?,?,?)")
          .run(randomId("vresult"), row.application_id, row.candidate_user_id, JSON.stringify(safeResult), now());
        db.prepare("UPDATE applications SET status=?, updated_at=? WHERE id=?").run(verificationComplete ? "under_review" : "verification_required", now(), row.application_id);
        audit(db, row.candidate_user_id, "passid.callback.complete", "application", row.application_id, {
          status: result.status,
          verification_complete: verificationComplete,
        });
        return verificationComplete ? "complete" : "partial";
      })();
      if (!committed) return c.redirect(`${env.APP_URL}/verification?result=invalid_state`);
      if (committed === "duplicate_identity" || committed === "identity_mismatch" || committed === "already_connected") {
        try {
          await passid.revokeConnection(result.connection_id);
        } catch (error) {
          console.warn("[passid duplicate connection revoke failed]", { status: (error as any)?.status, requestId: (error as any)?.requestId });
        }
        return c.redirect(`${env.APP_URL}/verification?result=${committed}`);
      }
      return c.redirect(`${env.APP_URL}/verification?result=${committed === "complete" ? "success" : "partial_consent"}`);
    } catch (error) {
      if ((error as Error)?.message === "PASSID_MISSING_INSTITUTION_SUBJECT") {
        db.prepare("UPDATE passid_sessions SET used_at=?, status='identity_subject_missing', pkce_verifier_ciphertext=NULL WHERE id=? AND used_at IS NULL").run(now(), row.id);
        db.prepare("UPDATE applications SET status='verification_required', updated_at=? WHERE id=?").run(now(), row.application_id);
        audit(db, row.candidate_user_id, "passid.identity_subject_missing", "application", row.application_id, {});
        return c.redirect(`${env.APP_URL}/verification?result=identity_subject_missing`);
      }
      return c.redirect(`${env.APP_URL}/verification?result=retrieve_failed`);
    }
  });

  app.get("/api/passid/connections", async (c) => {
    const user = await requireUser(c, ["candidate"]);
    if (user instanceof Response) return user;
    const connections = db.prepare(`
      SELECT pc.id, pc.application_id, pc.status, pc.consent_status, pc.granted_scopes,
             pc.expires_at, pc.created_at, pc.updated_at, j.title
      FROM passid_connections pc
      JOIN applications a ON a.id=pc.application_id
      JOIN jobs j ON j.id=a.job_id
      WHERE pc.candidate_user_id=?
      ORDER BY pc.created_at DESC
    `).all(user.id) as any[];
    return c.json({
      connections: connections.map((connection) => ({
        ...connection,
        granted_scopes: jsonArray(connection.granted_scopes),
      })),
    });
  });

  app.post("/api/passid/connections/:id/revoke", async (c) => {
    const user = await requireUser(c, ["candidate"]);
    if (user instanceof Response) return user;
    const csrf = await requireCsrf(c);
    if (csrf) return csrf;
    const row = db.prepare("SELECT * FROM passid_connections WHERE id=? AND candidate_user_id=?").get(c.req.param("id"), user.id) as any;
    if (!row) return c.json({ error: "not_found" }, 404);
    if (row.consent_status === "revoked") return c.json({ ok: true, status: "revoked", already_revoked: true });
    try {
      if (row.connection_id) await passid.revokeConnection(row.connection_id);
    } catch {
      return c.json({ error: "passid_revoke_failed" }, 502);
    }
    db.prepare("UPDATE passid_connections SET status='revoked', consent_status='revoked', updated_at=? WHERE id=?").run(now(), row.id);
    db.prepare("UPDATE verification_results SET result_json=?, updated_at=? WHERE application_id=?")
      .run(JSON.stringify({ status: "revoked", consent_status: "revoked", updated_at: new Date().toISOString() }), now(), row.application_id);
    db.prepare("UPDATE applications SET status='verification_required', updated_at=? WHERE id=?").run(now(), row.application_id);
    audit(db, user.id, "passid.connection.revoke", "passid_connection", row.id, {});
    return c.json({ ok: true, status: "revoked" });
  });

  async function verifyPassidWebhook(c: any) {
    const raw = Buffer.from(await c.req.arrayBuffer());
    const sig = c.req.header("x-passid-signature") ?? c.req.header("PassID-Signature") ?? "";
    const received = sig.replace(/^sha256=/, "");

    if (!/^sha256=[0-9a-f]{64}$/.test(sig)) return { ok: false as const, response: c.json({ error: "invalid_signature" }, 401) };

    const expected = hmac(raw, env.PASSID_WEBHOOK_SECRET);
    if (!safeEqual(received, expected)) return { ok: false as const, response: c.json({ error: "invalid_signature" }, 401) };

    return { ok: true as const, body: raw.toString("utf8"), bodySha256: createHash("sha256").update(raw).digest("hex") };
  }

  app.post("/api/institution/webhook-catcher", async (c) => {
    const verified = await verifyPassidWebhook(c);
    if (!verified.ok) return verified.response;
    return c.json({ ok: true, body_sha256: verified.bodySha256 });
  });

  app.post("/api/webhooks/passid", async (c) => {
    const verified = await verifyPassidWebhook(c);
    if (!verified.ok) return verified.response;
    const eventIdHeader = c.req.header("x-passid-event") ?? c.req.header("PassID-Event") ?? "";

    let event: any;
    try {
      event = JSON.parse(verified.body);
    } catch {
      return c.json({ error: "invalid_json" }, 400);
    }
    const eventId = String(event.event_id ?? event.id ?? "");
    if (!eventId) return c.json({ error: "missing_event_id" }, 400);
    const existing = db.prepare("SELECT id FROM passid_webhook_events WHERE id=?").get(eventId);
    if (existing) return c.json({ ok: true, duplicate: true });
    const type = String(event.event_type ?? event.type ?? eventIdHeader ?? "unknown");
    const connectionId = event.data?.connection_id ?? event.data?.passid_connection_id ?? null;
    const institutionSubjectId = event.data?.institution_subject_id ? String(event.data.institution_subject_id) : null;
    db.prepare("INSERT INTO passid_webhook_events (id,type,passid_connection_id,processed_at,payload_summary) VALUES (?,?,?,?,?)")
      .run(eventId, type, connectionId, now(), JSON.stringify({ type, connection_id: connectionId, status: event.data?.status ?? null }));
    let identityConflictDiscovered = false;
    if (connectionId && institutionSubjectId && type === "connection.created") {
      const conn = db.prepare("SELECT * FROM passid_connections WHERE connection_id=?").get(connectionId) as any;
      if (conn) {
        db.transaction(() => {
          const binding = bindPassidSubject(conn.candidate_user_id, institutionSubjectId, connectionId);
          const subjectHash = hmac(institutionSubjectId, env.ENCRYPTION_KEY);
          if (binding === "duplicate_identity" || binding === "identity_mismatch") {
            db.prepare("UPDATE candidate_profiles SET passid_status='identity_conflict' WHERE user_id=?").run(conn.candidate_user_id);
            db.prepare("UPDATE passid_connections SET status='identity_conflict', consent_status='revoked', last_webhook_event=?, updated_at=? WHERE id=?")
              .run(type, now(), conn.id);
            db.prepare("UPDATE applications SET status='identity_conflict', updated_at=? WHERE id=?").run(now(), conn.application_id);
            audit(db, conn.candidate_user_id, `passid.${binding}.webhook`, "application", conn.application_id, {});
            identityConflictDiscovered = true;
          } else {
            db.prepare("UPDATE passid_connections SET institution_subject_hash=?, last_webhook_event=?, updated_at=? WHERE id=?")
              .run(subjectHash, type, now(), conn.id);
          }
        })();
      }
    }
    if (identityConflictDiscovered && connectionId) {
      try {
        await passid.revokeConnection(String(connectionId));
      } catch (error) {
        // Let PASSID retry the signed event instead of acknowledging a connection
        // that is only locally revoked.
        db.prepare("DELETE FROM passid_webhook_events WHERE id=?").run(eventId);
        console.warn("[passid webhook identity-conflict revoke failed]", { status: (error as any)?.status, requestId: (error as any)?.requestId });
        return c.json({ error: "passid_revoke_failed" }, 502);
      }
    }
    if (connectionId && /revoked|consent\.revoked|connection\.revoked|connection\.expired/.test(type)) {
      const conn = db.prepare("SELECT * FROM passid_connections WHERE connection_id=?").get(connectionId) as any;
      if (conn) {
        const lifecycleStatus = type === "connection.expired" ? "expired" : "revoked";
        db.prepare("UPDATE passid_connections SET status=?, consent_status=?, last_webhook_event=?, updated_at=? WHERE id=?").run(lifecycleStatus, lifecycleStatus, type, now(), conn.id);
        db.prepare("UPDATE verification_results SET result_json=?, updated_at=? WHERE application_id=?")
          .run(JSON.stringify({ status: lifecycleStatus, consent_status: lifecycleStatus, updated_at: new Date().toISOString() }), now(), conn.application_id);
        db.prepare("UPDATE applications SET status='verification_required', updated_at=? WHERE id=?").run(now(), conn.application_id);
      }
    }
    // PassID fires this once verification evidence (often manually reviewed) finishes
    // processing after the connection already exists; without this, CareerBridge only
    // ever saw the evidence available at the initial /token exchange.
    if (connectionId && type === "verification.result_ready") {
      const conn = db.prepare("SELECT * FROM passid_connections WHERE connection_id=? AND consent_status='active'").get(connectionId) as any;
      if (conn) {
        try {
          const refreshed = await passid.retrieveSession(conn.passid_session_id);
          if (refreshed.status === "approved" && refreshed.connection_id === connectionId) {
            const grantedScopes = jsonArray(conn.granted_scopes);
            const scopeStatus = (scope: string, key: string) => grantedScopes.includes(scope) ? (refreshed.verification[key] ?? "available") : "not_granted";
            const safeResult = {
              identity: scopeStatus("identity.read", "identity"),
              income: scopeStatus("income.read", "income"),
              account_ownership: scopeStatus("accounts.read", "account_ownership"),
              verification_status: scopeStatus("verification_status.read", "verification_status"),
              consent_status: "active",
              granted_scopes: grantedScopes,
              updated_at: new Date().toISOString(),
            } as Record<string, unknown>;
            const job = db.prepare("SELECT j.verification_requirements FROM applications a JOIN jobs j ON j.id=a.job_id WHERE a.id=?").get(conn.application_id) as any;
            const fieldByRequirement: Record<string, string> = { identity_verified: "identity", income_verification: "income", account_ownership: "account_ownership" };
            const acceptable = new Set(["verified", "approved", "active"]);
            const verificationComplete = jsonArray(job?.verification_requirements).every((requirement) => {
              const field = fieldByRequirement[requirement];
              return field ? acceptable.has(String(safeResult[field] ?? "").toLowerCase()) : false;
            });
            db.transaction(() => {
              db.prepare("UPDATE verification_results SET result_json=?, updated_at=? WHERE application_id=?").run(JSON.stringify(safeResult), now(), conn.application_id);
              db.prepare("UPDATE passid_connections SET last_webhook_event=?, updated_at=? WHERE id=?").run(type, now(), conn.id);
              db.prepare("UPDATE applications SET status=?, updated_at=? WHERE id=?").run(verificationComplete ? "under_review" : "verification_required", now(), conn.application_id);
              audit(db, conn.candidate_user_id, "passid.webhook.verification_result_ready", "application", conn.application_id, { verification_complete: verificationComplete });
            })();
          }
        } catch (error) {
          // Let PASSID retry the signed event instead of acknowledging a refresh that never happened.
          db.prepare("DELETE FROM passid_webhook_events WHERE id=?").run(eventId);
          console.warn("[passid webhook verification refresh failed]", { status: (error as any)?.status, requestId: (error as any)?.requestId });
          return c.json({ error: "passid_verification_refresh_failed" }, 502);
        }
      }
    }
    return c.json({ ok: true });
  });

  app.get("/api/admin/passid", async (c) => {
    const user = await requireUser(c, ["admin"]);
    if (user instanceof Response) return user;
    const connections = db.prepare(`
      SELECT pc.id, pc.connection_id, pc.status, pc.consent_status, pc.granted_scopes, pc.created_at, pc.updated_at, pc.last_webhook_event, a.id AS application_id, u.email AS candidate_reference
      FROM passid_connections pc JOIN applications a ON a.id=pc.application_id JOIN users u ON u.id=pc.candidate_user_id
      ORDER BY pc.created_at DESC
    `).all();
    const events = db.prepare("SELECT id,type,passid_connection_id,processed_at,payload_summary FROM passid_webhook_events ORDER BY processed_at DESC LIMIT 50").all();
    const identityConflicts = db.prepare("SELECT COUNT(*) AS count FROM candidate_profiles WHERE passid_status='identity_conflict'").get() as any;
    const subjectBindings = db.prepare("SELECT COUNT(*) AS count FROM passid_subject_bindings WHERE status='bound'").get() as any;
    return c.json({
      environment: env.PASSID_ENVIRONMENT,
      connections,
      events,
      identityConflictCount: Number(identityConflicts?.count ?? 0),
      boundIdentityCount: Number(subjectBindings?.count ?? 0),
    });
  });

  app.post("/api/admin/passid/connections/:id/request-reverification", async (c) => {
    const user = await requireUser(c, ["admin"]);
    if (user instanceof Response) return user;
    const csrf = await requireCsrf(c);
    if (csrf) return csrf;
    const row = db.prepare("SELECT * FROM passid_connections WHERE id=?").get(c.req.param("id")) as any;
    if (!row) return c.json({ error: "not_found" }, 404);
    if (row.consent_status === "revoked") return c.json({ ok: true, status: "revoked", already_revoked: true });
    let reason: string | undefined;
    try {
      const body = await c.req.json();
      reason = typeof body?.reason === "string" ? body.reason.slice(0, 500) : undefined;
    } catch {}
    try {
      if (row.connection_id) await passid.revokeConnection(row.connection_id);
    } catch {
      return c.json({ error: "passid_revoke_failed" }, 502);
    }
    db.prepare("UPDATE passid_connections SET status='revoked', consent_status='revoked', updated_at=? WHERE id=?").run(now(), row.id);
    db.prepare("UPDATE verification_results SET result_json=?, updated_at=? WHERE application_id=?")
      .run(JSON.stringify({ status: "revoked", consent_status: "revoked", reason: "admin_requested_reverification", updated_at: new Date().toISOString() }), now(), row.application_id);
    db.prepare("UPDATE applications SET status='verification_required', updated_at=? WHERE id=?").run(now(), row.application_id);
    audit(db, user.id, "passid.connection.admin_reverification_request", "passid_connection", row.id, reason ? { reason } : {});
    return c.json({ ok: true, status: "revoked" });
  });

  app.get("/api/admin/passid/readiness", async (c) => {
    const user = await requireUser(c, ["admin"]);
    if (user instanceof Response) return user;
    try {
      const result = await passid.checkConnection();
      return c.json({ ok: result.active, environment: result.environment ?? env.PASSID_ENVIRONMENT, request_id: result.request_id ?? null });
    } catch (error) {
      return c.json({
        ok: false,
        environment: env.PASSID_ENVIRONMENT,
        error: (error as any)?.status === 401 ? "invalid_or_inactive_connect_key" : "passid_unreachable",
        request_id: (error as any)?.requestId ?? null,
      }, 502);
    }
  });

  app.get("*", serveCareerBridgeWeb);

  return { app, db, close: () => ownedDb?.close() };
}
