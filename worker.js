// ============================================================
// Resultora — Cloudflare Worker + D1 (free plan)
// Step 3 (accounts + Gmail connect): serves the static app in
// ./public and a JSON API backed by the D1 database bound as
// env.DB. Members connect their own Gmails with Google OAuth;
// sign-in happens on Google's page, so the app never sees a
// Gmail password. Google refresh tokens are stored only
// AES-GCM-encrypted (Worker secret TOKEN_ENCRYPTION_KEY).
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
//   10. The same Gmail cannot be connected by two members.
// - The do-not-contact list is permanent: read + add only.
// - Real sending starts OFF. The only email this step can send
//   is a test email from a member's Gmail to that same Gmail,
//   and Pause everyone blocks even that.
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
const OAUTH_STATE_MS = 10 * 60 * 1000; // Google sign-in link life
const TEST_LIMIT = 5; // test emails per Gmail per hour
const TEST_WINDOW_MS = 60 * 60 * 1000;
// NOTE: gmail.readonly is deliberately NOT requested yet.
// Reply-reading is not built, and readonly is a Google
// "restricted" scope that can trigger a paid security
// assessment during verification. Re-adding it later (for
// reading replies) requires Google verification first.
const GOOGLE_SCOPES = [
  "openid",
  "email",
  "https://www.googleapis.com/auth/gmail.send",
].join(" ");
const GMAIL_NOT_SETUP =
  "Gmail connect is not set up yet. Owner: add the Google secrets " +
  "(GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, TOKEN_ENCRYPTION_KEY) to the Worker first.";

// Public privacy policy (no login needed). This is the URL given
// to Google on the OAuth consent screen:
// https://resultora.christfame.workers.dev/privacy
const PRIVACY_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Resultora — Privacy Policy</title>
<meta name="description" content="Resultora helps a small team find real businesses, spot one thing each may be missing, and start a friendly, honest conversation by email. This page explains what data Resultora collects and why.">
<link rel="stylesheet" href="/styles.css">
</head>
<body>
<main class="main">
  <div class="brand"><span class="brand-mark">R</span><span>Resultora</span></div>
  <h1>Privacy Policy</h1>
  <p class="muted">Last updated: 25 December 2026</p>

  <section class="card">
    <h2>What Resultora is</h2>
    <p>Resultora is a small team tool. It helps a team find real
    businesses, research one real problem each business may have, and
    start a friendly, honest conversation by email. A person reads and
    approves every email before it is sent. Resultora is used only by
    the team the owner approves — it is not open to the public.</p>
  </section>

  <section class="card">
    <h2>What we collect</h2>
    <ul>
      <li><strong>Your Resultora account:</strong> your name and email
      address, and a securely hashed password (we never store your
      password itself).</li>
      <li><strong>Connected Gmail accounts:</strong> the Gmail address
      you choose to connect, and the Google sign-in token that lets
      Resultora send email from that Gmail. Sign-in happens on
      Google\'s own page — Resultora never sees your Gmail
      password.</li>
      <li><strong>Outreach records:</strong> the businesses the team
      researches, the messages a person approved and sent, replies to
      those emails, and the team\'s do-not-contact list.</li>
    </ul>
  </section>

  <section class="card">
    <h2>Why we collect it</h2>
    <ul>
      <li>To let approved team members log in and use Resultora.</li>
      <li>To send only the emails a person has read and approved,
      from the Gmail that person chose.</li>
      <li>Later, to show replies to emails Resultora sent, so a
      person can read, edit, and approve an answer. Resultora does
      not read any other email in your inbox.</li>
      <li>To respect stop requests: a business that says no is never
      emailed again by the team.</li>
    </ul>
  </section>

  <section class="card">
    <h2>How we protect it</h2>
    <ul>
      <li>Google sign-in tokens are stored <strong>encrypted</strong>
      (AES-GCM) on the server. They are never shown in the app and
      never shared with other team members — not even the owner can
      see or use another member\'s connected Gmails.</li>
      <li>We <strong>never sell</strong> your data, and we do not use
      it for advertising.</li>
      <li>When you tap <strong>Disconnect</strong> for a Gmail,
      Resultora deletes its stored token for that Gmail and asks
      Google to revoke access. You can also remove Resultora\'s
      access at any time in your Google Account security settings.</li>
    </ul>
  </section>

  <section class="card">
    <h2>Google user data</h2>
    <p>Resultora\'s use and transfer of information received from
    Google APIs adheres to the
    <a href="https://developers.google.com/terms/api-services-user-data-policy">Google
    API Services User Data Policy</a>, including the Limited Use
    requirements. Google user data is used only to provide the
    features described above, is never sold, and is never used for
    advertising or to train general-purpose AI models.</p>
  </section>

  <section class="card">
    <h2>Questions</h2>
    <p>For privacy questions, or to ask for your account and data to
    be deleted, contact the team owner who invited you to
    Resultora.</p>
    <p><a href="/">Back to Resultora</a></p>
  </section>
</main>
</body>
</html>`;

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
     refresh_token_encrypted TEXT,
     token_iv TEXT,
     connected_at TEXT,
     last_test_at TEXT,
     sent_today INTEGER NOT NULL DEFAULT 0,
     sent_date TEXT NOT NULL DEFAULT '',
     created_at TEXT NOT NULL,
     updated_at TEXT NOT NULL,
     UNIQUE (owner_id, email)
   )`,
  `CREATE TABLE IF NOT EXISTS oauth_states (
     state_hash TEXT PRIMARY KEY,
     user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
     created_at TEXT NOT NULL,
     expires_at TEXT NOT NULL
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

// Additive migrations for the live D1, which already has the
// Step 2 tables. Each statement is idempotent; "duplicate
// column" / "already exists" errors are expected and ignored.
const MIGRATION_STATEMENTS = [
  "ALTER TABLE gmail_accounts ADD COLUMN refresh_token_encrypted TEXT",
  "ALTER TABLE gmail_accounts ADD COLUMN token_iv TEXT",
  "ALTER TABLE gmail_accounts ADD COLUMN connected_at TEXT",
  "ALTER TABLE gmail_accounts ADD COLUMN last_test_at TEXT",
  "ALTER TABLE gmail_accounts ADD COLUMN sent_today INTEGER NOT NULL DEFAULT 0",
  "ALTER TABLE gmail_accounts ADD COLUMN sent_date TEXT NOT NULL DEFAULT ''",
  // One connected Gmail belongs to one member only, team-wide.
  `CREATE UNIQUE INDEX IF NOT EXISTS gmail_connected_email_idx
     ON gmail_accounts (lower(email)) WHERE status = 'connected'`,
];

// Create tables on first API use so deploy is one step.
const schemaReady = new WeakMap();
function ensureSchema(db) {
  if (!schemaReady.has(db)) {
    const now = new Date().toISOString();
    schemaReady.set(db, (async () => {
      await db.batch(SCHEMA_STATEMENTS.map((sql) => db.prepare(sql)));
      for (const sql of MIGRATION_STATEMENTS) {
        try { await db.prepare(sql).run(); } catch { /* already applied */ }
      }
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

// "Today" for sent counts is the Africa/Lagos calendar day.
function lagosDate(date = new Date()) {
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: "Africa/Lagos", year: "numeric", month: "2-digit", day: "2-digit",
  }).format(date);
}

// Never includes the stored (encrypted) token.
function publicGmail(row) {
  return {
    id: row.id, email: row.email, daily_limit: row.daily_limit,
    warmup_enabled: !!row.warmup_enabled, warmup_day: row.warmup_day,
    status: row.status, created_at: row.created_at,
    connected_at: row.connected_at || null,
    last_test_at: row.last_test_at || null,
    sent_today: row.sent_date === lagosDate() ? (row.sent_today || 0) : 0,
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
// Google OAuth / Gmail helpers
// Secrets come from Worker env only; names are in the README.
// Tokens are never logged and never returned to the browser.
// ------------------------------------------------------------

function googleConfig(env) {
  const clientId = String(env.GOOGLE_CLIENT_ID ?? "").trim();
  const clientSecret = String(env.GOOGLE_CLIENT_SECRET ?? "").trim();
  const keyB64 = String(env.TOKEN_ENCRYPTION_KEY ?? "").trim();
  if (!clientId || !clientSecret || !keyB64) return null;
  let keyBytes;
  try { keyBytes = base64ToBytes(keyB64); } catch { return null; }
  if (keyBytes.length !== 32) return null; // AES-256 needs 32 bytes
  return { clientId, clientSecret, keyBytes };
}

async function encryptionKey(config) {
  return crypto.subtle.importKey(
    "raw", config.keyBytes, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function encryptToken(config, plain) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv }, await encryptionKey(config),
    new TextEncoder().encode(plain));
  return {
    refresh_token_encrypted: bytesToBase64(new Uint8Array(cipher)),
    token_iv: bytesToBase64(iv),
  };
}

async function decryptToken(config, row) {
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: base64ToBytes(row.token_iv) },
    await encryptionKey(config),
    base64ToBytes(row.refresh_token_encrypted));
  return new TextDecoder().decode(plain);
}

function redirect(location) {
  return withHeaders(new Response(null, {
    status: 302, headers: { Location: location, "Cache-Control": "no-store" },
  }));
}

const gmailRedirect = (url, params) =>
  redirect(url.origin + "/#gmail?" + new URLSearchParams(params).toString());

async function googleTokenRequest(config, fields) {
  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: config.clientId,
      client_secret: config.clientSecret,
      ...fields,
    }).toString(),
  });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data };
}

// Fresh access token for a connected Gmail, or null. If Google
// says the grant is gone (invalid_grant), mark the row
// disconnected and wipe the stored token.
async function freshAccessToken(db, config, row) {
  let refreshToken;
  try {
    refreshToken = await decryptToken(config, row);
  } catch {
    return null;
  }
  const { ok, data } = await googleTokenRequest(config, {
    grant_type: "refresh_token", refresh_token: refreshToken,
  });
  if (!ok || !data.access_token) {
    if (data.error === "invalid_grant") {
      await db.prepare(
        `UPDATE gmail_accounts
         SET status = 'disconnected', refresh_token_encrypted = NULL,
             token_iv = NULL, connected_at = NULL, updated_at = ?
         WHERE id = ?`
      ).bind(nowIso(), row.id).run();
    }
    return null;
  }
  return data.access_token;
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

// GET /api/gmail/connect — start Google sign-in for this member.
async function handleGmailConnect(db, env, url, user) {
  const config = googleConfig(env);
  if (!config) return fail(503, GMAIL_NOT_SETUP);
  await db.prepare("DELETE FROM oauth_states WHERE expires_at <= ?")
    .bind(nowIso()).run();
  const state = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const now = new Date();
  await db.prepare(
    "INSERT INTO oauth_states (state_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)"
  ).bind(await sha256Hex(state), user.id, now.toISOString(),
         new Date(now.getTime() + OAUTH_STATE_MS).toISOString()).run();
  const params = new URLSearchParams({
    client_id: config.clientId,
    redirect_uri: url.origin + "/api/gmail/callback",
    response_type: "code",
    scope: GOOGLE_SCOPES,
    access_type: "offline",
    prompt: "consent select_account",
    state,
  });
  return redirect("https://accounts.google.com/o/oauth2/v2/auth?" + params.toString());
}

// GET /api/gmail/callback — Google sends the member back here.
async function handleGmailCallback(db, env, url, user) {
  const config = googleConfig(env);
  if (!config) return fail(503, GMAIL_NOT_SETUP);
  const code = url.searchParams.get("code") || "";
  const state = url.searchParams.get("state") || "";
  if (url.searchParams.get("error") || !code || !state) {
    return gmailRedirect(url, { error: "cancelled" });
  }
  // State is single-use: delete it whatever happens next.
  const stateHash = await sha256Hex(state);
  const stateRow = await db.prepare(
    "SELECT * FROM oauth_states WHERE state_hash = ?").bind(stateHash).first();
  await db.prepare("DELETE FROM oauth_states WHERE state_hash = ?")
    .bind(stateHash).run();
  if (!stateRow || stateRow.user_id !== user.id ||
      Date.parse(stateRow.expires_at) <= Date.now()) {
    return gmailRedirect(url, { error: "state" });
  }

  const token = await googleTokenRequest(config, {
    grant_type: "authorization_code",
    code,
    redirect_uri: url.origin + "/api/gmail/callback",
  });
  if (!token.ok || !token.data.access_token) {
    return gmailRedirect(url, { error: "google" });
  }
  if (!token.data.refresh_token) {
    // Google only gives a refresh token on a fresh consent.
    return gmailRedirect(url, { error: "no_refresh" });
  }
  const infoRes = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
    headers: { Authorization: "Bearer " + token.data.access_token },
  });
  const info = await infoRes.json().catch(() => ({}));
  const email = cleanEmail(info.email);
  if (!infoRes.ok || !validEmail(email)) {
    return gmailRedirect(url, { error: "google" });
  }

  // The same Gmail cannot be connected by two different members.
  // (The partial unique index backs this up against races; the
  // error never says who has it.)
  const other = await db.prepare(
    `SELECT id FROM gmail_accounts
     WHERE lower(email) = ? AND owner_id <> ? AND status = 'connected'`
  ).bind(email, user.id).first();
  if (other) return gmailRedirect(url, { error: "in_use" });

  const mine = await db.prepare(
    "SELECT * FROM gmail_accounts WHERE owner_id = ? AND lower(email) = ?"
  ).bind(user.id, email).first();
  if (!mine) {
    const countRow = await db.prepare(
      "SELECT COUNT(*) AS n FROM gmail_accounts WHERE owner_id = ?"
    ).bind(user.id).first();
    if (countRow.n >= MAX_GMAILS) return gmailRedirect(url, { error: "full" });
  }

  const encrypted = await encryptToken(config, token.data.refresh_token);
  const now = nowIso();
  try {
    if (mine) {
      await db.prepare(
        `UPDATE gmail_accounts
         SET status = 'connected', refresh_token_encrypted = ?, token_iv = ?,
             connected_at = ?, updated_at = ?
         WHERE id = ? AND owner_id = ?`
      ).bind(encrypted.refresh_token_encrypted, encrypted.token_iv,
             now, now, mine.id, user.id).run();
    } else {
      await db.prepare(
        `INSERT INTO gmail_accounts
           (id, owner_id, email, status, refresh_token_encrypted, token_iv,
            connected_at, created_at, updated_at)
         VALUES (?, ?, ?, 'connected', ?, ?, ?, ?, ?)`
      ).bind(crypto.randomUUID(), user.id, email,
             encrypted.refresh_token_encrypted, encrypted.token_iv,
             now, now, now).run();
    }
  } catch (err) {
    if (/unique|constraint/i.test(String(err && err.message))) {
      return gmailRedirect(url, { error: "in_use" });
    }
    throw err;
  }
  return gmailRedirect(url, { connected: email });
}

// POST /api/gmail-accounts/:id/disconnect — own rows only.
async function handleGmailDisconnect(db, env, user, id) {
  const row = await db.prepare(
    "SELECT * FROM gmail_accounts WHERE id = ? AND owner_id = ?"
  ).bind(id, user.id).first();
  if (!row) return fail(404, "That Gmail was not found on your list.");
  const config = googleConfig(env);
  if (config && row.refresh_token_encrypted && row.token_iv) {
    try {
      const refreshToken = await decryptToken(config, row);
      await fetch("https://oauth2.googleapis.com/revoke", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ token: refreshToken }).toString(),
      });
    } catch { /* best effort: still wipe our copy below */ }
  }
  await db.prepare(
    `UPDATE gmail_accounts
     SET status = 'not_connected', refresh_token_encrypted = NULL,
         token_iv = NULL, connected_at = NULL, updated_at = ?
     WHERE id = ? AND owner_id = ?`
  ).bind(nowIso(), id, user.id).run();
  const fresh = await db.prepare(
    "SELECT * FROM gmail_accounts WHERE id = ?").bind(id).first();
  return json({ ok: true, gmail_account: publicGmail(fresh) });
}

// POST /api/gmail-accounts/:id/test — send a test email from
// this Gmail to that same Gmail only. Works while Real sending
// is Off (nobody else can receive it); Pause everyone blocks it.
async function handleGmailTest(db, env, user, id) {
  const config = googleConfig(env);
  if (!config) return fail(503, GMAIL_NOT_SETUP);
  const row = await db.prepare(
    "SELECT * FROM gmail_accounts WHERE id = ? AND owner_id = ?"
  ).bind(id, user.id).first();
  if (!row) return fail(404, "That Gmail was not found on your list.");
  if (row.status !== "connected" || !row.refresh_token_encrypted) {
    return fail(400, "Connect this Gmail first, then send the test.");
  }
  const settings = await getSettings(db);
  if (settings && settings.paused) {
    return fail(403,
      "Paused for everyone: the owner has paused all sending, so even test emails wait. " +
      "Ask the owner to lift the pause.");
  }
  // Rate limit: a few tests an hour per Gmail is plenty.
  const key = await sha256Hex("gmail-test|" + row.id);
  const attempt = await db.prepare(
    "SELECT count, window_start FROM auth_attempts WHERE key_hash = ?"
  ).bind(key).first();
  const nowMs = Date.now();
  if (!attempt || nowMs - Date.parse(attempt.window_start) > TEST_WINDOW_MS) {
    await db.prepare(
      `INSERT INTO auth_attempts (key_hash, count, window_start) VALUES (?, 1, ?)
       ON CONFLICT(key_hash) DO UPDATE SET count = 1, window_start = excluded.window_start`
    ).bind(key, new Date(nowMs).toISOString()).run();
  } else if (attempt.count >= TEST_LIMIT) {
    return fail(429, "That is enough test emails for now. Please wait an hour and try again.");
  } else {
    await db.prepare(
      "UPDATE auth_attempts SET count = count + 1 WHERE key_hash = ?"
    ).bind(key).run();
  }

  const accessToken = await freshAccessToken(db, config, row);
  if (!accessToken) {
    return fail(502,
      "Google did not accept this Gmail's connection any more. Please disconnect it and connect it again.");
  }
  const message = [
    "From: " + row.email,
    "To: " + row.email,
    "Subject: Resultora test",
    "Content-Type: text/plain; charset=utf-8",
    "",
    "Hello, this is a test email from Resultora.",
    "It was sent from your Gmail to this same Gmail, so you can see the connection works.",
    "No business received anything.",
  ].join("\r\n");
  const sendRes = await fetch(
    "https://gmail.googleapis.com/gmail/v1/users/me/messages/send", {
      method: "POST",
      headers: {
        Authorization: "Bearer " + accessToken,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        raw: bytesToBase64Url(new TextEncoder().encode(message)),
      }),
    });
  if (!sendRes.ok) {
    return fail(502, "Google could not send the test email. Please try again in a few minutes.");
  }
  const today = lagosDate();
  await db.prepare(
    `UPDATE gmail_accounts
     SET last_test_at = ?,
         sent_today = CASE WHEN sent_date = ? THEN sent_today + 1 ELSE 1 END,
         sent_date = ?, updated_at = ?
     WHERE id = ? AND owner_id = ?`
  ).bind(nowIso(), today, today, nowIso(), id, user.id).run();
  const fresh = await db.prepare(
    "SELECT * FROM gmail_accounts WHERE id = ?").bind(id).first();
  return json({ ok: true, gmail_account: publicGmail(fresh),
    message: "Test email sent to " + row.email + ". Check that inbox." });
}

async function handleApi(request, env, url) {
  if (url.pathname === "/api/health") {
    return json({ ok: true, app: "resultora", step: "3-gmail-connect",
      realSendingDefault: false, gmailSetup: !!googleConfig(env) });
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
    ["/api/me", "/api/team", "/api/gmail-accounts", "/api/do-not-contact", "/api/settings",
     "/api/gmail/connect", "/api/gmail/callback"]
      .includes(path) ||
    /^\/api\/team\/[^/]+\/(approve|reject|remove)$/.test(path) ||
    /^\/api\/gmail-accounts\/[^/]+$/.test(path) ||
    /^\/api\/gmail-accounts\/[^/]+\/(disconnect|test)$/.test(path);
  if (!knownPath) return fail(404, "Not built yet.");

  const user = await currentUser(db, request);
  if (!user) return fail(401, "Please log in first.");

  // Gmail connect: approved members only, strictly their own Gmails.
  if (path === "/api/gmail/connect" || path === "/api/gmail/callback" ||
      /^\/api\/gmail-accounts\/[^/]+\/(disconnect|test)$/.test(path)) {
    if (!isApproved(user)) return fail(403, "The owner must approve you first.");
    if (path === "/api/gmail/connect" && method === "GET") {
      return handleGmailConnect(db, env, url, user);
    }
    if (path === "/api/gmail/callback" && method === "GET") {
      return handleGmailCallback(db, env, url, user);
    }
    const action = path.match(/^\/api\/gmail-accounts\/([^/]+)\/(disconnect|test)$/);
    if (action && method === "POST") {
      const id = decodeURIComponent(action[1]);
      return action[2] === "disconnect"
        ? handleGmailDisconnect(db, env, user, id)
        : handleGmailTest(db, env, user, id);
    }
    return fail(405, "That action is not allowed.");
  }

  if (path === "/api/me" && method === "GET") {
    return json({ ok: true, profile: publicProfile(user),
      gmail_setup: !!googleConfig(env),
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
    return json({ ok: true, gmail_setup: !!googleConfig(env),
      gmail_accounts: results.map(publicGmail) });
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
      // Leaving "connected" by any route wipes the stored token.
      sets.push("refresh_token_encrypted = NULL", "token_iv = NULL",
                "connected_at = NULL");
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
      "/api/gmail-accounts", "/api/do-not-contact", "/api/settings",
      "/api/gmail/connect", "/api/gmail/callback"];
    if (known.includes(path) || teamAction || gmailPatch ||
        /^\/api\/gmail-accounts\/[^/]+\/(disconnect|test)$/.test(path)) {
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
    // Public privacy policy for the Google consent screen.
    if (url.pathname === "/privacy" || url.pathname === "/privacy/") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return fail(405, "That action is not allowed.");
      }
      return withHeaders(new Response(
        request.method === "HEAD" ? null : PRIVACY_HTML,
        { headers: { "Content-Type": "text/html; charset=utf-8",
                     "Cache-Control": "public, max-age=3600" } }));
    }
    // Everything else is the static app (public/). The assets
    // config in wrangler.toml falls back to index.html so the
    // team link works as a single-page app.
    const assetResponse = await env.ASSETS.fetch(request);
    return withHeaders(assetResponse);
  },
};
