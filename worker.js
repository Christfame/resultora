// ============================================================
// Resultora — Cloudflare Worker + D1 (free plan)
// Step 2 (accounts): serves the static app in ./public and a
// JSON API backed by the D1 database bound as env.DB.
//
// Safety rules are enforced HERE, on the server, on every
// request — never only on screen:
// - First account = owner + approved. Later sign-ups are
//   pending and can read only their own profile.
// - Maximum 9 people. Only the owner approves/rejects/removes
//   people and changes Real sending / Pause everyone.
// - The owner cannot be removed or demoted; nobody can promote
//   themselves (role/status are never taken from the client).
// - Each member's Gmail list is strictly their own rows, max
//   10, no passwords/tokens stored.
// - The do-not-contact list is permanent: read + add only.
// - Real sending starts OFF. Nothing here can email anyone.
//
// Passwords: PBKDF2 (WebCrypto) with a per-user salt.
// Sessions: random token in an HttpOnly cookie; only its
// SHA-256 hash is stored in D1.
// ============================================================

const SECURITY_HEADERS = {
  "Content-Security-Policy": [
    "default-src 'self'",
    "script-src 'self'",
    "connect-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join("; "),
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

const MAX_PEOPLE = 9;
const MAX_GMAILS = 10;
const PBKDF2_ITERATIONS = 100000; // Cloudflare WebCrypto maximum
const SESSION_DAYS = 30;
const SESSION_COOKIE = "resultora_session";
const AUTH_LIMIT = 20; // attempts per window, per IP+email
const AUTH_WINDOW_MS = 15 * 60 * 1000;

const SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS users (
     id TEXT PRIMARY KEY,
     name TEXT NOT NULL DEFAULT '',
     email TEXT NOT NULL,
     password_hash TEXT NOT NULL,
     password_salt TEXT NOT NULL,
     password_iterations INTEGER NOT NULL,
     role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner','member')),
     status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
     created_at TEXT NOT NULL,
     updated_at TEXT NOT NULL
   )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS users_email_idx ON users (lower(email))`,
  `CREATE UNIQUE INDEX IF NOT EXISTS users_one_owner_idx ON users (role) WHERE role = 'owner'`,
  `CREATE TABLE IF NOT EXISTS sessions (
     token_hash TEXT PRIMARY KEY,
     user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
     created_at TEXT NOT NULL,
     expires_at TEXT NOT NULL
   )`,
  `CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions (user_id)`,
  `CREATE TABLE IF NOT EXISTS team_settings (
     id INTEGER PRIMARY KEY CHECK (id = 1),
     real_sending INTEGER NOT NULL DEFAULT 0,
     paused INTEGER NOT NULL DEFAULT 0,
     business_name TEXT NOT NULL DEFAULT 'Resultora',
     business_address TEXT NOT NULL DEFAULT '',
     updated_by TEXT,
     created_at TEXT NOT NULL,
     updated_at TEXT NOT NULL
   )`,
  `CREATE TABLE IF NOT EXISTS gmail_accounts (
     id TEXT PRIMARY KEY,
     owner_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
     email TEXT NOT NULL,
     daily_limit INTEGER NOT NULL DEFAULT 100 CHECK (daily_limit >= 1 AND daily_limit <= 100),
     warmup_enabled INTEGER NOT NULL DEFAULT 0,
     warmup_day INTEGER NOT NULL DEFAULT 0 CHECK (warmup_day >= 0 AND warmup_day <= 21),
     status TEXT NOT NULL DEFAULT 'not_connected'
       CHECK (status IN ('not_connected','connected','paused','disconnected')),
     created_at TEXT NOT NULL,
     updated_at TEXT NOT NULL,
     UNIQUE (owner_id, email)
   )`,
  `CREATE TABLE IF NOT EXISTS do_not_contact (
     id TEXT PRIMARY KEY,
     business_key TEXT NOT NULL DEFAULT '',
     email TEXT NOT NULL DEFAULT '',
     domain TEXT NOT NULL DEFAULT '',
     reason TEXT NOT NULL DEFAULT '',
     created_by TEXT REFERENCES users (id) ON DELETE SET NULL,
     created_at TEXT NOT NULL,
     CHECK (business_key <> '' OR email <> '' OR domain <> '')
   )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS do_not_contact_email_idx ON do_not_contact (lower(email)) WHERE email <> ''`,
  `CREATE UNIQUE INDEX IF NOT EXISTS do_not_contact_domain_idx ON do_not_contact (lower(domain)) WHERE domain <> ''`,
  `CREATE UNIQUE INDEX IF NOT EXISTS do_not_contact_business_key_idx ON do_not_contact (lower(business_key)) WHERE business_key <> ''`,
  `CREATE TABLE IF NOT EXISTS auth_attempts (
     key_hash TEXT PRIMARY KEY,
     count INTEGER NOT NULL DEFAULT 0,
     window_start TEXT NOT NULL
   )`,
];

// Create tables on first API use so deploy is one step.
const schemaReady = new WeakMap();
function ensureSchema(db) {
  if (!schemaReady.has(db)) {
    const now = new Date().toISOString();
    schemaReady.set(db, (async () => {
      await db.batch(SCHEMA_STATEMENTS.map((sql) => db.prepare(sql)));
      await db.prepare(
        `INSERT OR IGNORE INTO team_settings
           (id, real_sending, paused, business_name, business_address, created_at, updated_at)
         VALUES (1, 0, 0, 'Resultora', '', ?, ?)`
      ).bind(now, now).run();
    })().catch((err) => { schemaReady.delete(db); throw err; }));
  }
  return schemaReady.get(db);
}

// ------------------------------------------------------------
// Small helpers
// ------------------------------------------------------------

function withHeaders(response) {
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    headers.set(name, value);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function json(body, status = 200, extraHeaders = {}) {
  return withHeaders(new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...extraHeaders },
  }));
}

function fail(status, error) {
  return json({ ok: false, error }, status);
}

const nowIso = () => new Date().toISOString();
const cleanEmail = (v) => String(v ?? "").trim().toLowerCase();
const validEmail = (v) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v) && v.length <= 254;
const cleanText = (v, max) => String(v ?? "").trim().slice(0, max);

function bytesToBase64(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
function base64ToBytes(b64) {
  const s = atob(b64);
  const bytes = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i);
  return bytes;
}
function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function hashPassword(password, saltBytes, iterations) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations }, key, 256);
  return new Uint8Array(bits);
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function verifyPassword(password, user) {
  const candidate = await hashPassword(
    password, base64ToBytes(user.password_salt), user.password_iterations);
  return timingSafeEqual(candidate, base64ToBytes(user.password_hash));
}

function publicProfile(row) {
  if (!row) return null;
  return {
    id: row.id, name: row.name, email: row.email,
    role: row.role, status: row.status, created_at: row.created_at,
  };
}

function publicSettings(row) {
  if (!row) return null;
  return {
    real_sending: !!row.real_sending,
    paused: !!row.paused,
    business_name: row.business_name,
    business_address: row.business_address,
    updated_at: row.updated_at,
  };
}

function publicGmail(row) {
  return {
    id: row.id, email: row.email, daily_limit: row.daily_limit,
    warmup_enabled: !!row.warmup_enabled, warmup_day: row.warmup_day,
    status: row.status, created_at: row.created_at,
  };
}

async function readBody(request) {
  try {
    const body = await request.json();
    return body && typeof body === "object" ? body : {};
  } catch {
    return null;
  }
}

// Basic rate limiting for sign-up / log-in, keyed by hashed IP+email.
async function authRateLimited(db, request, email) {
  const ip = request.headers.get("CF-Connecting-IP") || "local";
  const key = await sha256Hex(ip + "|" + email);
  const row = await db.prepare(
    "SELECT count, window_start FROM auth_attempts WHERE key_hash = ?"
  ).bind(key).first();
  const now = Date.now();
  if (!row || now - Date.parse(row.window_start) > AUTH_WINDOW_MS) {
    await db.prepare(
      `INSERT INTO auth_attempts (key_hash, count, window_start) VALUES (?, 1, ?)
       ON CONFLICT(key_hash) DO UPDATE SET count = 1, window_start = excluded.window_start`
    ).bind(key, new Date(now).toISOString()).run();
    return false;
  }
  if (row.count >= AUTH_LIMIT) return true;
  await db.prepare(
    "UPDATE auth_attempts SET count = count + 1 WHERE key_hash = ?"
  ).bind(key).run();
  return false;
}

async function clearAuthAttempts(db, request, email) {
  const ip = request.headers.get("CF-Connecting-IP") || "local";
  const key = await sha256Hex(ip + "|" + email);
  await db.prepare("DELETE FROM auth_attempts WHERE key_hash = ?").bind(key).run();
}

// ------------------------------------------------------------
// Sessions
// ------------------------------------------------------------

function sessionCookie(token, maxAge) {
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}

async function createSession(db, userId) {
  const token = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const tokenHash = await sha256Hex(token);
  const now = new Date();
  const expires = new Date(now.getTime() + SESSION_DAYS * 24 * 60 * 60 * 1000);
  await db.prepare(
    "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)"
  ).bind(tokenHash, userId, now.toISOString(), expires.toISOString()).run();
  return token;
}

function readSessionToken(request) {
  const cookie = request.headers.get("Cookie") || "";
  for (const part of cookie.split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === SESSION_COOKIE) return rest.join("=");
  }
  return null;
}

async function currentUser(db, request) {
  const token = readSessionToken(request);
  if (!token) return null;
  const tokenHash = await sha256Hex(token);
  const row = await db.prepare(
    `SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > ?`
  ).bind(tokenHash, nowIso()).first();
  return row || null;
}

const isApproved = (u) => u && u.status === "approved";
const isOwner = (u) => isApproved(u) && u.role === "owner";

async function getSettings(db) {
  return db.prepare("SELECT * FROM team_settings WHERE id = 1").first();
}

// ------------------------------------------------------------
// API routes
// ------------------------------------------------------------

async function handleSignup(db, request) {
  const body = await readBody(request);
  if (!body) return fail(400, "Please send valid details.");
  const name = cleanText(body.name, 80);
  const email = cleanEmail(body.email);
  const password = String(body.password ?? "");
  if (!name) return fail(400, "Please write your name.");
  if (!validEmail(email)) return fail(400, "Please write a valid email address.");
  if (password.length < 8 || password.length > 200) {
    return fail(400, "Please use a password with at least 8 characters.");
  }
  if (await authRateLimited(db, request, email)) {
    return fail(429, "Too many tries. Please wait a few minutes and try again.");
  }

  const countRow = await db.prepare("SELECT COUNT(*) AS n FROM users").first();
  if (countRow.n >= MAX_PEOPLE) {
    return fail(403, "The Resultora team is full: 9 people maximum. Please ask the owner.");
  }
  const existing = await db.prepare(
    "SELECT id FROM users WHERE lower(email) = ?").bind(email).first();
  if (existing) {
    return fail(409, "An account with this email already exists. Please log in instead.");
  }

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPassword(password, salt, PBKDF2_ITERATIONS);
  const id = crypto.randomUUID();
  const now = nowIso();

  // Role/status are decided by the server in the same statement:
  // the very first account becomes owner+approved, everyone else
  // member+pending. The 9-person cap and one-owner index back this up.
  const insert = (role, status) => db.prepare(
    `INSERT INTO users
       (id, name, email, password_hash, password_salt, password_iterations,
        role, status, created_at, updated_at)
     SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
     WHERE (SELECT COUNT(*) FROM users) < ?`
  ).bind(id, name, email, bytesToBase64(hash), bytesToBase64(salt),
         PBKDF2_ITERATIONS, role, status, now, now, MAX_PEOPLE).run();

  try {
    const first = countRow.n === 0;
    const result = await insert(first ? "owner" : "member", first ? "approved" : "pending");
    if (!result.meta || result.meta.changes === 0) {
      return fail(403, "The Resultora team is full: 9 people maximum. Please ask the owner.");
    }
  } catch (err) {
    // Lost a race for the owner seat: retry once as a pending member.
    if (/unique|constraint/i.test(String(err && err.message)) && countRow.n === 0) {
      try {
        const retry = await insert("member", "pending");
        if (!retry.meta || retry.meta.changes === 0) {
          return fail(403, "The Resultora team is full: 9 people maximum. Please ask the owner.");
        }
      } catch {
        return fail(409, "An account with this email already exists. Please log in instead.");
      }
    } else if (/unique|constraint/i.test(String(err && err.message))) {
      return fail(409, "An account with this email already exists. Please log in instead.");
    } else {
      throw err;
    }
  }

  const user = await db.prepare("SELECT * FROM users WHERE id = ?").bind(id).first();
  const token = await createSession(db, id);
  return json(
    { ok: true, profile: publicProfile(user),
      settings: isApproved(user) ? publicSettings(await getSettings(db)) : null },
    201,
    { "Set-Cookie": sessionCookie(token, SESSION_DAYS * 24 * 60 * 60) });
}

async function handleLogin(db, request) {
  const body = await readBody(request);
  if (!body) return fail(400, "Please send valid details.");
  const email = cleanEmail(body.email);
  const password = String(body.password ?? "");
  if (!validEmail(email) || !password) {
    return fail(401, "That email and password do not match. Please check and try again.");
  }
  if (await authRateLimited(db, request, email)) {
    return fail(429, "Too many tries. Please wait a few minutes and try again.");
  }
  const user = await db.prepare(
    "SELECT * FROM users WHERE lower(email) = ?").bind(email).first();
  let ok = false;
  if (user) {
    ok = await verifyPassword(password, user);
  } else {
    // Hash anyway so timing does not reveal whether the email exists.
    await hashPassword(password, new Uint8Array(16), PBKDF2_ITERATIONS);
  }
  if (!ok) {
    return fail(401, "That email and password do not match. Please check and try again.");
  }
  await clearAuthAttempts(db, request, email);
  const token = await createSession(db, user.id);
  return json(
    { ok: true, profile: publicProfile(user),
      settings: isApproved(user) ? publicSettings(await getSettings(db)) : null },
    200,
    { "Set-Cookie": sessionCookie(token, SESSION_DAYS * 24 * 60 * 60) });
}

async function handleLogout(db, request) {
  const token = readSessionToken(request);
  if (token) {
    await db.prepare("DELETE FROM sessions WHERE token_hash = ?")
      .bind(await sha256Hex(token)).run();
  }
  return json({ ok: true }, 200, { "Set-Cookie": sessionCookie("", 0) });
}

async function handleApi(request, env, url) {
  if (url.pathname === "/api/health") {
    return json({ ok: true, app: "resultora", step: "2-accounts", realSendingDefault: false });
  }
  if (!env.DB) {
    return fail(503, "Resultora's database is not connected yet. Owner: deploy with the D1 database bound as DB.");
  }
  const db = env.DB;
  await ensureSchema(db);

  // Same-origin check for changes (on top of SameSite=Lax cookie).
  if (request.method !== "GET") {
    const origin = request.headers.get("Origin");
    if (origin && new URL(origin).host !== url.host) {
      return fail(403, "This request did not come from Resultora.");
    }
  }

  const path = url.pathname;
  const method = request.method;

  if (path === "/api/signup" && method === "POST") return handleSignup(db, request);
  if (path === "/api/login" && method === "POST") return handleLogin(db, request);
  if (path === "/api/logout" && method === "POST") return handleLogout(db, request);

  const knownPath =
    ["/api/me", "/api/team", "/api/gmail-accounts", "/api/do-not-contact", "/api/settings"]
      .includes(path) ||
    /^\/api\/team\/[^/]+\/(approve|reject|remove)$/.test(path) ||
    /^\/api\/gmail-accounts\/[^/]+$/.test(path);
  if (!knownPath) return fail(404, "Not built yet.");

  const user = await currentUser(db, request);
  if (!user) return fail(401, "Please log in first.");

  if (path === "/api/me" && method === "GET") {
    return json({ ok: true, profile: publicProfile(user),
      settings: isApproved(user) ? publicSettings(await getSettings(db)) : null });
  }
  if (path === "/api/me" && method === "PATCH") {
    if (!isApproved(user)) return fail(403, "The owner must approve you first.");
    const body = await readBody(request);
    const name = body ? cleanText(body.name, 80) : "";
    if (!name) return fail(400, "Please write your name.");
    await db.prepare("UPDATE users SET name = ?, updated_at = ? WHERE id = ?")
      .bind(name, nowIso(), user.id).run();
    const fresh = await db.prepare("SELECT * FROM users WHERE id = ?").bind(user.id).first();
    return json({ ok: true, profile: publicProfile(fresh) });
  }

  if (path === "/api/team" && method === "GET") {
    if (!isApproved(user)) {
      // Pending/rejected people get only their own profile.
      return json({ ok: true, team: [publicProfile(user)] });
    }
    const { results } = await db.prepare(
      "SELECT id, name, email, role, status, created_at FROM users ORDER BY created_at ASC"
    ).all();
    return json({ ok: true, team: results.map(publicProfile) });
  }

  const teamAction = path.match(/^\/api\/team\/([^/]+)\/(approve|reject|remove)$/);
  if (teamAction && method === "POST") {
    if (!isOwner(user)) return fail(403, "Only the owner can do that.");
    const targetId = decodeURIComponent(teamAction[1]);
    const action = teamAction[2];
    const target = await db.prepare("SELECT * FROM users WHERE id = ?").bind(targetId).first();
    if (!target) return fail(404, "That person was not found.");
    if (target.role === "owner" && action !== "approve") {
      return fail(403, "The owner cannot be removed or rejected.");
    }
    if (action === "remove") {
      await db.prepare("DELETE FROM users WHERE id = ? AND role <> 'owner'")
        .bind(targetId).run();
    } else {
      await db.prepare("UPDATE users SET status = ?, updated_at = ? WHERE id = ?")
        .bind(action === "approve" ? "approved" : "rejected", nowIso(), targetId).run();
    }
    const { results } = await db.prepare(
      "SELECT id, name, email, role, status, created_at FROM users ORDER BY created_at ASC"
    ).all();
    return json({ ok: true, team: results.map(publicProfile) });
  }

  if (path === "/api/gmail-accounts" && method === "GET") {
    if (!isApproved(user)) return fail(403, "The owner must approve you first.");
    const { results } = await db.prepare(
      "SELECT * FROM gmail_accounts WHERE owner_id = ? ORDER BY created_at ASC"
    ).bind(user.id).all();
    return json({ ok: true, gmail_accounts: results.map(publicGmail) });
  }

  if (path === "/api/gmail-accounts" && method === "POST") {
    if (!isApproved(user)) return fail(403, "The owner must approve you first.");
    const body = await readBody(request);
    if (!body) return fail(400, "Please send valid details.");
    const email = cleanEmail(body.email);
    if (!validEmail(email)) return fail(400, "Please write a valid Gmail address.");
    const dailyLimit = body.daily_limit === undefined ? 100 : Number(body.daily_limit);
    if (!Number.isInteger(dailyLimit) || dailyLimit < 1 || dailyLimit > 100) {
      return fail(400, "Daily limit must be a whole number from 1 to 100.");
    }
    const warmupDay = body.warmup_day === undefined ? 0 : Number(body.warmup_day);
    if (!Number.isInteger(warmupDay) || warmupDay < 0 || warmupDay > 21) {
      return fail(400, "Warm-up day must be from 0 to 21.");
    }
    // Nobody can fake a connected Gmail through the API; connecting
    // happens on Google's page in a later step.
    const status = body.status === undefined ? "not_connected" : String(body.status);
    if (!["not_connected", "paused", "disconnected"].includes(status)) {
      return fail(400, "A Gmail can only become connected by signing in on Google's page.");
    }
    const id = crypto.randomUUID();
    const now = nowIso();
    let result;
    try {
      result = await db.prepare(
        `INSERT INTO gmail_accounts
           (id, owner_id, email, daily_limit, warmup_enabled, warmup_day, status, created_at, updated_at)
         SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?
         WHERE (SELECT COUNT(*) FROM gmail_accounts WHERE owner_id = ?) < ?`
      ).bind(id, user.id, email, dailyLimit, body.warmup_enabled ? 1 : 0,
             warmupDay, status, now, now, user.id, MAX_GMAILS).run();
    } catch (err) {
      if (/unique|constraint/i.test(String(err && err.message))) {
        return fail(409, "That Gmail is already on your list.");
      }
      throw err;
    }
    if (!result.meta || result.meta.changes === 0) {
      return fail(403, "Maximum 10 Gmails per member.");
    }
    const row = await db.prepare("SELECT * FROM gmail_accounts WHERE id = ?").bind(id).first();
    return json({ ok: true, gmail_account: publicGmail(row) }, 201);
  }

  const gmailPatch = path.match(/^\/api\/gmail-accounts\/([^/]+)$/);
  if ((gmailPatch || path === "/api/gmail-accounts") && method === "PATCH") {
    if (!isApproved(user)) return fail(403, "The owner must approve you first.");
    const body = await readBody(request);
    if (!body) return fail(400, "Please send valid details.");
    const id = gmailPatch ? decodeURIComponent(gmailPatch[1]) : String(body.id ?? "");
    // Own rows only — another member's Gmail looks like it does not exist.
    const row = await db.prepare(
      "SELECT * FROM gmail_accounts WHERE id = ? AND owner_id = ?"
    ).bind(id, user.id).first();
    if (!row) return fail(404, "That Gmail was not found on your list.");

    const sets = [];
    const values = [];
    if (body.daily_limit !== undefined) {
      const n = Number(body.daily_limit);
      if (!Number.isInteger(n) || n < 1 || n > 100) {
        return fail(400, "Daily limit must be a whole number from 1 to 100.");
      }
      sets.push("daily_limit = ?"); values.push(n);
    }
    if (body.warmup_enabled !== undefined) {
      sets.push("warmup_enabled = ?"); values.push(body.warmup_enabled ? 1 : 0);
    }
    if (body.warmup_day !== undefined) {
      const n = Number(body.warmup_day);
      if (!Number.isInteger(n) || n < 0 || n > 21) {
        return fail(400, "Warm-up day must be from 0 to 21.");
      }
      sets.push("warmup_day = ?"); values.push(n);
    }
    if (body.status !== undefined) {
      const status = String(body.status);
      if (!["not_connected", "paused", "disconnected"].includes(status)) {
        return fail(400, "A Gmail can only become connected by signing in on Google's page.");
      }
      sets.push("status = ?"); values.push(status);
    }
    if (!sets.length) return fail(400, "Nothing to change.");
    sets.push("updated_at = ?"); values.push(nowIso(), id, user.id);
    await db.prepare(
      `UPDATE gmail_accounts SET ${sets.join(", ")} WHERE id = ? AND owner_id = ?`
    ).bind(...values).run();
    const fresh = await db.prepare("SELECT * FROM gmail_accounts WHERE id = ?").bind(id).first();
    return json({ ok: true, gmail_account: publicGmail(fresh) });
  }

  if (path === "/api/do-not-contact" && method === "GET") {
    if (!isApproved(user)) return fail(403, "The owner must approve you first.");
    const { results } = await db.prepare(
      `SELECT id, business_key, email, domain, reason, created_at
       FROM do_not_contact ORDER BY created_at ASC`
    ).all();
    return json({ ok: true, do_not_contact: results });
  }

  if (path === "/api/do-not-contact" && method === "POST") {
    if (!isApproved(user)) return fail(403, "The owner must approve you first.");
    const body = await readBody(request);
    if (!body) return fail(400, "Please send valid details.");
    const businessKey = cleanText(body.business_key, 200);
    const email = cleanEmail(body.email);
    const domain = cleanText(body.domain, 200).toLowerCase();
    const reason = cleanText(body.reason, 500);
    if (!businessKey && !email && !domain) {
      return fail(400, "Please give the business, its email, or its domain.");
    }
    if (email && !validEmail(email)) return fail(400, "Please write a valid email address.");
    const id = crypto.randomUUID();
    try {
      await db.prepare(
        `INSERT INTO do_not_contact (id, business_key, email, domain, reason, created_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      ).bind(id, businessKey, email, domain, reason, user.id, nowIso()).run();
    } catch (err) {
      if (/unique|constraint/i.test(String(err && err.message))) {
        return fail(409, "That business is already on the do-not-contact list. It stays blocked.");
      }
      throw err;
    }
    return json({ ok: true, id }, 201);
  }
  // No PATCH/DELETE for do-not-contact: a stop is permanent.

  if (path === "/api/settings" && method === "PATCH") {
    if (!isOwner(user)) return fail(403, "Only the owner can change these settings.");
    const body = await readBody(request);
    if (!body) return fail(400, "Please send valid details.");
    const sets = [];
    const values = [];
    if (body.real_sending !== undefined) {
      if (typeof body.real_sending !== "boolean") return fail(400, "Real sending must be on or off.");
      sets.push("real_sending = ?"); values.push(body.real_sending ? 1 : 0);
    }
    if (body.paused !== undefined) {
      if (typeof body.paused !== "boolean") return fail(400, "Pause must be on or off.");
      sets.push("paused = ?"); values.push(body.paused ? 1 : 0);
    }
    if (body.business_name !== undefined) {
      const name = cleanText(body.business_name, 120);
      if (!name) return fail(400, "Please write the business name.");
      sets.push("business_name = ?"); values.push(name);
    }
    if (body.business_address !== undefined) {
      sets.push("business_address = ?"); values.push(cleanText(body.business_address, 300));
    }
    if (!sets.length) return fail(400, "Nothing to change.");
    sets.push("updated_by = ?", "updated_at = ?");
    values.push(user.id, nowIso());
    await db.prepare(`UPDATE team_settings SET ${sets.join(", ")} WHERE id = 1`)
      .bind(...values).run();
    return json({ ok: true, settings: publicSettings(await getSettings(db)) });
  }

  if (path.startsWith("/api/")) {
    const known = ["/api/signup", "/api/login", "/api/logout", "/api/me", "/api/team",
      "/api/gmail-accounts", "/api/do-not-contact", "/api/settings"];
    if (known.includes(path) || teamAction || gmailPatch) {
      return fail(405, "That action is not allowed.");
    }
    return fail(404, "Not built yet.");
  }
  return null;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname.startsWith("/api/")) {
        return await handleApi(request, env, url);
      }
    } catch (err) {
      console.error("Resultora API error:", err && err.message);
      return fail(500, "Something went wrong. Please try again.");
    }
    // Everything else is the static app (public/). The assets
    // config in wrangler.toml falls back to index.html so the
    // team link works as a single-page app.
    const assetResponse = await env.ASSETS.fetch(request);
    return withHeaders(assetResponse);
  },
};
