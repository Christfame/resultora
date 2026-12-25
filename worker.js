// ============================================================
// Resultora — Cloudflare Worker + D1 (free plan)
// Step 4 (accounts + Gmail connect + business research): serves
// the static app in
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
// - Real sending starts OFF. The only email this app can send
//   is a test email from a member's Gmail to that same Gmail,
//   and Pause everyone blocks even that. Step 4 research only
//   finds businesses and drafts messages for approval — it
//   never sends anything to a business.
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
  `CREATE TABLE IF NOT EXISTS research_runs (
     id TEXT PRIMARY KEY,
     created_by TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
     niche TEXT NOT NULL,
     own_niche TEXT NOT NULL DEFAULT '',
     city TEXT NOT NULL,
     country TEXT NOT NULL DEFAULT '',
     requested_count INTEGER NOT NULL,
     processed_count INTEGER NOT NULL DEFAULT 0,
     need_filter TEXT NOT NULL DEFAULT 'any',
     source TEXT NOT NULL DEFAULT 'OpenStreetMap',
     status TEXT NOT NULL DEFAULT 'running'
       CHECK (status IN ('running','done','failed')),
     found_count INTEGER NOT NULL DEFAULT 0,
     kept_count INTEGER NOT NULL DEFAULT 0,
     excluded_count INTEGER NOT NULL DEFAULT 0,
     excluded_reasons TEXT NOT NULL DEFAULT '{}',
     error TEXT NOT NULL DEFAULT '',
     created_at TEXT NOT NULL,
     completed_at TEXT
   )`,
  `CREATE TABLE IF NOT EXISTS businesses (
     id TEXT PRIMARY KEY,
     run_id TEXT REFERENCES research_runs (id) ON DELETE SET NULL,
     created_by TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
     business_key TEXT NOT NULL,
     niche TEXT NOT NULL,
     name TEXT NOT NULL,
     city TEXT NOT NULL DEFAULT '',
     country TEXT NOT NULL DEFAULT '',
     address TEXT NOT NULL DEFAULT '',
     phone TEXT NOT NULL DEFAULT '',
     website TEXT NOT NULL DEFAULT '',
     domain TEXT NOT NULL DEFAULT '',
     email TEXT NOT NULL DEFAULT '',
     email_source TEXT NOT NULL DEFAULT '',
     email_proof_page TEXT NOT NULL DEFAULT '',
     email_proof_snippet TEXT NOT NULL DEFAULT '',
     source TEXT NOT NULL DEFAULT 'OpenStreetMap',
     source_id TEXT NOT NULL DEFAULT '',
     label TEXT NOT NULL DEFAULT 'General'
       CHECK (label IN ('True detail','General')),
     problem_id TEXT NOT NULL DEFAULT 'general',
     problem_title TEXT NOT NULL DEFAULT '',
     problem_proof TEXT NOT NULL DEFAULT '',
     proof_page TEXT NOT NULL DEFAULT '',
     checked_at TEXT NOT NULL,
     score INTEGER NOT NULL DEFAULT 0,
     score_reasons TEXT NOT NULL DEFAULT '[]',
     confidence TEXT NOT NULL DEFAULT 'medium',
     check_first INTEGER NOT NULL DEFAULT 0,
     check_first_reason TEXT NOT NULL DEFAULT '',
     checks TEXT NOT NULL DEFAULT '{}',
     website_title TEXT NOT NULL DEFAULT '',
     website_description TEXT NOT NULL DEFAULT '',
     status TEXT NOT NULL DEFAULT 'new',
     created_at TEXT NOT NULL,
     updated_at TEXT NOT NULL
   )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS businesses_key_idx
     ON businesses (lower(business_key))`,
  `CREATE TABLE IF NOT EXISTS drafts (
     id TEXT PRIMARY KEY,
     business_id TEXT NOT NULL UNIQUE REFERENCES businesses (id) ON DELETE CASCADE,
     created_by TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
     subject TEXT NOT NULL DEFAULT '',
     body TEXT NOT NULL DEFAULT '',
     status TEXT NOT NULL DEFAULT 'draft'
       CHECK (status IN ('draft','approved','rejected')),
     still_open INTEGER NOT NULL DEFAULT 0,
     independent INTEGER NOT NULL DEFAULT 0,
     right_person INTEGER NOT NULL DEFAULT 0,
     approved_at TEXT,
     created_at TEXT NOT NULL,
     updated_at TEXT NOT NULL
   )`,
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

// ------------------------------------------------------------
// Step 4: business research + unique draft + approval queue
//
// Source decision (honest): Overture Maps places are published
// as large GeoParquet files on S3/Azure and are normally queried
// with DuckDB/Athena — there is no free live query API, and
// DuckDB (native/WASM + big range reads) does not fit inside a
// Cloudflare Worker request. So this step queries OpenStreetMap
// (free open data) through Nominatim geocoding + one Overpass
// request per run, behind a small source adapter. Overture is
// the next pipeline step (offline extract -> D1). Lists are
// never copied from Google Maps, Yelp, LinkedIn or Facebook.
//
// Research never sends email. Approved drafts wait for the
// sending step.
// ------------------------------------------------------------

const RESEARCH_MAX_PER_RUN = 50; // Worker time limits: batch larger asks
const RESEARCH_COUNTS = [5, 10, 20, 50, 100, 500, 1000];
const RESEARCH_NEEDS = ["any", "no_website", "not_phone_friendly",
  "outdated", "no_social"];
const SOURCE_NAME = "OpenStreetMap";
const SOURCE_UA = "Resultora/1.0 (team outreach research; contact: the team owner)";

// All 53 niches, grouped, each mapped to OpenStreetMap tags.
// A selector is one tag object; several selectors are OR-ed.
const NICHES = [
  // Food and hospitality
  ["Food and hospitality", "Restaurants", [{ amenity: "restaurant" }], true],
  ["Food and hospitality", "Cafés", [{ amenity: "cafe" }], false],
  ["Food and hospitality", "Bakeries", [{ shop: "bakery" }], true],
  ["Food and hospitality", "Caterers", [{ craft: "caterer" }, { shop: "caterer" }], true],
  ["Food and hospitality", "Hotels", [{ tourism: "hotel" }], true],
  ["Food and hospitality", "Short-term rentals",
    [{ tourism: "guest_house" }, { tourism: "apartment" }, { tourism: "chalet" }], true],
  // Property and home
  ["Property and home", "Real estate", [{ office: "estate_agent" }], true],
  ["Property and home", "Property managers",
    [{ office: "property_management" }, { office: "estate_agent" }], false],
  ["Property and home", "Builders",
    [{ craft: "builder" }, { office: "construction_company" }], false],
  ["Property and home", "Roofers", [{ craft: "roofer" }], false],
  ["Property and home", "Plumbers", [{ craft: "plumber" }], true],
  ["Property and home", "Electricians", [{ craft: "electrician" }], true],
  ["Property and home", "Cleaners",
    [{ shop: "laundry" }, { shop: "dry_cleaning" }, { office: "cleaning" }, { craft: "cleaner" }], true],
  ["Property and home", "Landscapers",
    [{ craft: "gardener" }, { craft: "landscaper" }, { shop: "garden_centre" }], false],
  ["Property and home", "Interior designers",
    [{ craft: "interior_designer" }, { office: "interior_design" }, { shop: "interior_decoration" }], false],
  // Health
  ["Health", "Doctors", [{ amenity: "doctors" }, { healthcare: "doctor" }], true],
  ["Health", "Dentists", [{ amenity: "dentist" }, { healthcare: "dentist" }], true],
  ["Health", "Private clinics", [{ amenity: "clinic" }, { healthcare: "clinic" }], true],
  ["Health", "Hospitals", [{ amenity: "hospital" }, { healthcare: "hospital" }], true],
  ["Health", "Physiotherapists", [{ healthcare: "physiotherapist" }], true],
  ["Health", "Vets", [{ amenity: "veterinary" }], true],
  ["Health", "Pharmacies", [{ amenity: "pharmacy" }, { healthcare: "pharmacy" }], false],
  ["Health", "Home care agencies",
    [{ healthcare: "home_care" }, { office: "home_care" }, { social_facility: "home_care" }], false],
  // Beauty and fitness
  ["Beauty and fitness", "Salons", [{ shop: "beauty" }, { shop: "hairdresser" }], true],
  ["Beauty and fitness", "Barbers", [{ shop: "hairdresser" }], true],
  ["Beauty and fitness", "Spas",
    [{ leisure: "spa" }, { amenity: "spa" }, { shop: "massage" }], true],
  ["Beauty and fitness", "Gyms",
    [{ leisure: "fitness_centre" }, { leisure: "sports_centre" }], true],
  // Professional
  ["Professional", "Lawyers", [{ office: "lawyer" }], true],
  ["Professional", "Accountants",
    [{ office: "accountant" }, { office: "tax_advisor" }], true],
  ["Professional", "Insurance agents", [{ office: "insurance" }], false],
  ["Professional", "Consultants", [{ office: "consulting" }], true],
  ["Professional", "Recruiters", [{ office: "employment_agency" }], false],
  // Education
  ["Education", "Schools", [{ amenity: "school" }], false],
  ["Education", "Daycares", [{ amenity: "kindergarten" }, { amenity: "childcare" }], false],
  ["Education", "Tutors",
    [{ office: "tutoring" }, { amenity: "training" }, { office: "educational_institution" }], true],
  ["Education", "Training centres",
    [{ amenity: "training" }, { office: "training" }, { amenity: "college" }], true],
  // Creative
  ["Creative", "Authors", [{ office: "writer" }, { craft: "writer" }], false],
  ["Creative", "Photographers", [{ craft: "photographer" }, { shop: "photo" }], true],
  ["Creative", "Musicians", [{ craft: "musician" }, { shop: "musical_instrument" }], true],
  ["Creative", "Event planners",
    [{ office: "event_management" }, { craft: "event_planner" }], true],
  // Shops and auto
  ["Shops and auto", "Boutiques", [{ shop: "boutique" }, { shop: "clothes" }], false],
  ["Shops and auto", "Jewellers", [{ shop: "jewelry" }], false],
  ["Shops and auto", "Furniture shops", [{ shop: "furniture" }], false],
  ["Shops and auto", "Online stores", [{ shop: "e-commerce" }, { office: "e-commerce" }], false],
  ["Shops and auto", "Car dealers", [{ shop: "car" }], true],
  ["Shops and auto", "Mechanics", [{ shop: "car_repair" }], true],
  // Community
  ["Community", "Churches",
    [{ amenity: "place_of_worship", religion: "christian" }], false],
  ["Community", "Charities",
    [{ office: "charity" }, { amenity: "social_facility" }], false],
  // Commercial services
  ["Commercial services", "Fire protection companies",
    [{ craft: "fire_protection" }, { office: "fire_protection" }], false],
  ["Commercial services", "Commercial HVAC companies", [{ craft: "hvac" }], true],
  ["Commercial services", "Commercial plumbing companies", [{ craft: "plumber" }], true],
  ["Commercial services", "Commercial refrigeration companies",
    [{ craft: "refrigeration" }, { office: "refrigeration" }], true],
  ["Commercial services", "Backflow testing companies",
    [{ craft: "backflow_testing" }, { office: "backflow_testing" }], false],
].map(([group, name, selectors, booking]) =>
  ({ group, name, selectors, booking: !!booking }));

const nicheByName = (name) =>
  NICHES.find((n) => n.name.toLowerCase() === String(name || "").toLowerCase());

// The ideas library: sign to look for, what it may cost them,
// the service that helps, and one first question. All ideas are
// "Still testing" until about 300 real emails prove what works.
const IDEAS = [
  { id: "no_website", title: "No website listed", niches: "all", weight: 25,
    sign: "The open-data listing has no website for this business.",
    cost: "People who search online may not find them, or may pick a competitor they can check first.",
    service: "New website",
    question: "When someone searches for you online, where do they land today?",
    detail: (b) => `I looked for ${b.name} online and could not find a website for the business in ${b.city}.` },
  { id: "website_down", title: "Website does not open", niches: "all", weight: 25,
    sign: "The listed website did not open when Resultora checked it.",
    cost: "Every visitor who hits a dead page may leave and not come back.",
    service: "Website repair",
    question: "Did you know your website was not opening when I checked?",
    detail: (b) => `I tried to open the website listed for ${b.name} and it did not load.` },
  { id: "not_phone_friendly", title: "Website hard to use on a phone", niches: "all", weight: 18,
    sign: "The homepage has no mobile viewport setting, so phones must zoom and scroll sideways.",
    cost: "Most visitors come by phone, and a hard-to-read page may send them away in seconds.",
    service: "Website redesign",
    question: "Do most of your customers find you on their phones?",
    detail: (b) => `I opened the ${b.name} website on a phone-sized screen and it is not set up for phones, so the text stays tiny and hard to read.` },
  { id: "no_contact_way", title: "No easy way to contact them online", niches: "all", weight: 15,
    sign: "No contact form and no public email were found on the homepage or contact page.",
    cost: "A ready customer with one quick question may give up instead of calling.",
    service: "Enquiry forms and follow-up",
    question: "If someone wants to ask you something after hours, what is the best way for them to reach you?",
    detail: (b) => `I checked the ${b.name} website and could not find a contact form or an email address for a quick question.` },
  { id: "no_booking", title: "No online booking or ordering", niches: "booking", weight: 12,
    sign: "No booking, reservation, appointment or order link was found on the pages checked.",
    cost: "People who want to book at night or on weekends may book with someone else instead.",
    service: "Online booking",
    question: "Can your customers book or order online today, or only by phone?",
    detail: (b) => `I looked on the ${b.name} website for a way to book or order online and could not find one.` },
  { id: "outdated", title: "Website looks outdated", niches: "all", weight: 10,
    sign: "The newest copyright year on the site is several years old.",
    cost: "An old-looking site may make people wonder if the business is still open.",
    service: "Website updates",
    question: "When was your website last updated?",
    detail: (b) => `The ${b.name} website still shows an old copyright year (${b.copyrightYear || "years ago"}), which can make visitors wonder if you are still open.` },
  { id: "no_social", title: "No social media links on the website", niches: "all", weight: 6,
    sign: "No links to Facebook, Instagram, TikTok, X, YouTube or LinkedIn were found on the pages checked.",
    cost: "Happy customers may have no easy way to follow, share or review the business.",
    service: "Social media",
    question: "Where do your customers follow you online today?",
    detail: (b) => `I checked the ${b.name} website and could not find links to any social media pages.` },
  { id: "general", title: "General first question", niches: "all", weight: 0,
    sign: "Nothing strong was proven, so the message only asks one honest question.",
    cost: "Unknown — that is why we ask instead of claiming.",
    service: "Depends on their answer",
    question: "What is the one thing about getting customers online that you wish worked better?",
    detail: () => "" },
];
const ideaById = (id) => IDEAS.find((i) => i.id === id) || IDEAS[IDEAS.length - 1];

// ---------- small text / URL helpers ----------

const normKey = (v) => String(v || "").toLowerCase()
  .normalize("NFKD").replace(/[̀-ͯ]/g, "")
  .replace(/[^a-z0-9]+/g, " ").trim();

function domainOf(urlText) {
  try {
    return new URL(urlText).hostname.toLowerCase().replace(/^www\./, "");
  } catch { return ""; }
}

function businessKeyOf(name, city, website) {
  const domain = domainOf(website);
  if (domain) return "domain:" + domain;
  return "name:" + normKey(name) + "|" + normKey(city);
}

// SSRF guard: only public http/https sites may be fetched.
function isPublicHttpUrl(urlText) {
  let u;
  try { u = new URL(urlText); } catch { return false; }
  if (u.protocol !== "http:" && u.protocol !== "https:") return false;
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || host === "localhost" || host.endsWith(".localhost") ||
      host.endsWith(".local") || host.endsWith(".internal") ||
      host === "metadata.google.internal") return false;
  if (host.includes(":")) { // IPv6 literal
    return !(host === "::1" || host.startsWith("fe80:") ||
             host.startsWith("fc") || host.startsWith("fd") || host === "::");
  }
  const v4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if (a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) || (a === 169 && b === 254) ||
        (a === 100 && b >= 64 && b <= 127)) return false;
  }
  return true;
}

async function fetchWithTimeout(url, options = {}, ms = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

// Fetch a business web page safely: validate every redirect hop,
// cap the body, only accept html/text.
async function fetchPublicPage(urlText) {
  let current = urlText;
  for (let hop = 0; hop <= 3; hop++) {
    if (!isPublicHttpUrl(current)) return { ok: false, blocked: true, url: current };
    let res;
    try {
      res = await fetchWithTimeout(current, {
        redirect: "manual",
        headers: { "User-Agent": SOURCE_UA, Accept: "text/html,application/xhtml+xml" },
      }, 6000);
    } catch {
      return { ok: false, url: current };
    }
    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get("Location");
      if (!location) return { ok: false, url: current, status: res.status };
      current = new URL(location, current).toString();
      continue;
    }
    if (!res.ok) return { ok: false, url: current, status: res.status };
    const type = (res.headers.get("Content-Type") || "").toLowerCase();
    if (type && !type.includes("html") && !type.includes("text")) {
      return { ok: false, url: current, status: res.status };
    }
    let html = "";
    try {
      const reader = res.body && res.body.getReader ? res.body.getReader() : null;
      if (reader) {
        const decoder = new TextDecoder();
        let total = 0;
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          total += value.length;
          html += decoder.decode(value, { stream: true });
          if (total > 300000) { try { await reader.cancel(); } catch {} break; }
        }
        html += decoder.decode();
      } else {
        html = (await res.text()).slice(0, 300000);
      }
    } catch {
      return { ok: false, url: current };
    }
    return { ok: true, url: current, html };
  }
  return { ok: false, url: current };
}

const stripTags = (html) => String(html || "")
  .replace(/<script[\s\S]*?<\/script>/gi, " ")
  .replace(/<style[\s\S]*?<\/style>/gi, " ")
  .replace(/<[^>]+>/g, " ")
  .replace(/&nbsp;/gi, " ").replace(/&amp;/gi, "&")
  .replace(/&lt;/gi, "<").replace(/&gt;/gi, ">")
  .replace(/&#39;|&apos;/gi, "'").replace(/&quot;/gi, '"')
  .replace(/\s+/g, " ").trim();

function pageTitle(html) {
  const m = String(html).match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  return m ? stripTags(m[1]).slice(0, 160) : "";
}
function pageDescription(html) {
  const m = String(html).match(
    /<meta[^>]+(?:name|property)=["'](?:description|og:description)["'][^>]*content=["']([^"']*)["']/i) ||
    String(html).match(
    /<meta[^>]+content=["']([^"']*)["'][^>]*(?:name|property)=["'](?:description|og:description)["']/i);
  return m ? stripTags(m[1]).slice(0, 300) : "";
}

// Public email ONLY from the page itself, with proof. Never guessed.
function extractEmail(html, pageUrl) {
  const text = stripTags(html);
  const candidates = [];
  for (const m of String(html).matchAll(/mailto:([^"'?\s>]+)/gi)) {
    candidates.push(decodeURIComponent(m[1]));
  }
  for (const m of text.matchAll(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g)) {
    candidates.push(m[0]);
  }
  for (const raw of candidates) {
    const email = cleanEmail(raw.replace(/[.,;:]+$/, ""));
    if (!validEmail(email)) continue;
    if (/\.(png|jpe?g|gif|svg|webp)$/i.test(email)) continue;
    if (/(example\.|sentry|wixpress|@2x|your-?email|domain\.com)/i.test(email)) continue;
    const at = text.toLowerCase().indexOf(email);
    const snippet = at >= 0
      ? text.slice(Math.max(0, at - 70), at + email.length + 70).trim()
      : "Shown as a mailto link on the page.";
    return { email, page: pageUrl, snippet: snippet.slice(0, 220) };
  }
  return null;
}

// ---------- source adapter: OpenStreetMap ----------

async function geocodeCity(city, country) {
  const q = encodeURIComponent(country ? `${city}, ${country}` : city);
  const res = await fetchWithTimeout(
    `https://nominatim.openstreetmap.org/search?format=jsonv2&limit=1&q=${q}`,
    { headers: { "User-Agent": SOURCE_UA, Accept: "application/json" } }, 8000);
  if (!res.ok) throw new Error("geocode_failed");
  const rows = await res.json().catch(() => []);
  if (!Array.isArray(rows) || !rows.length) throw new Error("city_not_found");
  const row = rows[0];
  const bb = (row.boundingbox || []).map(Number); // [south, north, west, east]
  if (bb.length !== 4 || bb.some((n) => !Number.isFinite(n))) {
    const lat = Number(row.lat), lon = Number(row.lon);
    if (!Number.isFinite(lat) || !Number.isFinite(lon)) throw new Error("city_not_found");
    return { south: lat - 0.15, north: lat + 0.15, west: lon - 0.15, east: lon + 0.15 };
  }
  // Keep the box city-sized so one Overpass request stays light.
  const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));
  const lat = Number(row.lat), lon = Number(row.lon);
  return {
    south: clamp(bb[0], lat - 0.35, lat), north: clamp(bb[1], lat, lat + 0.35),
    west: clamp(bb[2], lon - 0.35, lon), east: clamp(bb[3], lon, lon + 0.35),
  };
}

function overpassQuery(selectors, bbox, limit) {
  const box = `${bbox.south},${bbox.west},${bbox.north},${bbox.east}`;
  const parts = selectors.map((sel) => {
    const tags = Object.entries(sel)
      .map(([k, v]) => `["${k}"="${String(v).replace(/"/g, "")}"]`).join("");
    return `nwr${tags}(${box});`;
  });
  return `[out:json][timeout:25];(${parts.join("")});out center tags ${limit};`;
}

async function fetchBusinessesFromSource({ niche, ownNiche, city, country, limit }) {
  const bbox = await geocodeCity(city, country);
  let query;
  if (ownNiche) {
    const box = `${bbox.south},${bbox.west},${bbox.north},${bbox.east}`;
    const term = normKey(ownNiche).replace(/ /g, ".*").replace(/[^a-z0-9.*]/g, "");
    query = `[out:json][timeout:25];(` +
      `nwr["name"~"${term}",i](${box});` +
      `nwr["craft"~"${term}",i](${box});` +
      `nwr["shop"~"${term}",i](${box});` +
      `nwr["office"~"${term}",i](${box});` +
      `nwr["amenity"~"${term}",i](${box});` +
      `);out center tags ${limit};`;
  } else {
    query = overpassQuery(niche.selectors, bbox, limit);
  }
  const res = await fetchWithTimeout("https://overpass-api.de/api/interpreter", {
    method: "POST",
    headers: {
      "User-Agent": SOURCE_UA,
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    },
    body: "data=" + encodeURIComponent(query),
  }, 30000);
  if (!res.ok) throw new Error("source_failed");
  const data = await res.json().catch(() => null);
  if (!data || !Array.isArray(data.elements)) throw new Error("source_failed");
  return data.elements.map((el) => {
    const t = el.tags || {};
    const website = cleanText(t.website || t["contact:website"] || t.url || "", 300);
    const email = cleanEmail(t.email || t["contact:email"] || "");
    const address = [
      [t["addr:housenumber"], t["addr:street"]].filter(Boolean).join(" "),
      t["addr:city"] || city, t["addr:postcode"],
    ].filter(Boolean).join(", ");
    return {
      sourceId: `${el.type}/${el.id}`,
      name: cleanText(t.name || t["name:en"] || "", 160),
      website: website && !/^https?:\/\//i.test(website) ? "https://" + website : website,
      email: validEmail(email) ? email : "",
      phone: cleanText(t.phone || t["contact:phone"] || "", 60),
      address: cleanText(address, 250),
      city: cleanText(t["addr:city"] || city, 120),
      brand: cleanText(t.brand || t.operator || "", 120),
      openingHours: cleanText(t.opening_hours || "", 120),
    };
  });
}

// ---------- website research ----------

const SOCIAL_HOSTS = ["facebook.com", "instagram.com", "tiktok.com",
  "twitter.com", "x.com", "youtube.com", "linkedin.com"];
const BOOKING_WORDS = /(book|booking|reserve|reservation|appointment|order online|order now|schedule)/i;
const KNOWN_CHAINS = ["mcdonald", "kfc", "burger king", "subway", "starbucks",
  "domino", "pizza hut", "hilton", "marriott", "holiday inn", "ibis",
  "premier inn", "tesco", "aldi", "lidl", "spar", "shell", "bp "];

async function researchWebsite(candidate) {
  const checks = {
    hasWebsite: !!candidate.website, websiteOpens: false,
    websiteBlocked: false, phoneFriendly: null, hasContactForm: false,
    hasSocial: false, hasBooking: false, copyrightYear: null,
    title: "", description: "", emailFound: null, pagesChecked: [],
  };
  if (!candidate.website) return checks;
  const home = await fetchPublicPage(candidate.website);
  checks.pagesChecked.push(candidate.website);
  if (!home.ok) {
    checks.websiteBlocked = !!home.blocked;
    return checks;
  }
  checks.websiteOpens = true;
  const pages = [home];
  // One contact page if the homepage links to it (same site only).
  const contactHref = [...home.html.matchAll(/href=["']([^"']+)["']/gi)]
    .map((m) => m[1])
    .find((href) => /contact/i.test(href));
  if (contactHref) {
    try {
      const contactUrl = new URL(contactHref, home.url).toString();
      if (domainOf(contactUrl) === domainOf(home.url) &&
          contactUrl !== home.url) {
        const contact = await fetchPublicPage(contactUrl);
        checks.pagesChecked.push(contactUrl);
        if (contact.ok) pages.push(contact);
      }
    } catch { /* ignore a bad link */ }
  }
  const allHtml = pages.map((p) => p.html).join("\n");
  checks.title = pageTitle(home.html);
  checks.description = pageDescription(home.html);
  checks.phoneFriendly =
    /<meta[^>]+name=["']viewport["']/i.test(home.html);
  checks.hasContactForm = /<form[\s>]/i.test(allHtml);
  checks.hasSocial = SOCIAL_HOSTS.some((h) =>
    allHtml.toLowerCase().includes(h));
  checks.hasBooking = BOOKING_WORDS.test(stripTags(allHtml)) ||
    /(calendly|opentable|resy|booksy|fresha|treatwell|mindbody)/i.test(allHtml);
  const years = [...stripTags(allHtml).matchAll(
    /(?:©|copyright)\s*(?:\d{4}\s*[-–]\s*)?(\d{4})/gi)]
    .map((m) => Number(m[1])).filter((y) => y >= 1990 && y <= 2100);
  checks.copyrightYear = years.length ? Math.max(...years) : null;
  for (const page of pages) {
    const found = extractEmail(page.html, page.url);
    if (found) { checks.emailFound = found; break; }
  }
  return checks;
}

function identityConfidence(candidate, checks, city) {
  if (!checks.websiteOpens) return "low";
  const hay = normKey(checks.title + " " + checks.description);
  const nameTokens = normKey(candidate.name).split(" ")
    .filter((t) => t.length > 2);
  const nameHit = nameTokens.length &&
    nameTokens.filter((t) => hay.includes(t)).length >=
      Math.ceil(nameTokens.length / 2);
  const cityHit = normKey(city) && hay.includes(normKey(city));
  if (nameHit && cityHit) return "high";
  if (nameHit || cityHit) return "medium";
  return "low";
}

function pickProblem(candidate, checks, niche, need) {
  const year = new Date().getFullYear();
  const found = [];
  if (!candidate.website) found.push("no_website");
  else if (!checks.websiteOpens) found.push("website_down");
  else {
    if (checks.phoneFriendly === false) found.push("not_phone_friendly");
    if (!checks.hasContactForm && !checks.emailFound) found.push("no_contact_way");
    if (niche && niche.booking && !checks.hasBooking) found.push("no_booking");
    if (checks.copyrightYear && checks.copyrightYear <= year - 3) found.push("outdated");
    if (!checks.hasSocial) found.push("no_social");
  }
  const needMap = { no_website: "no_website",
    not_phone_friendly: "not_phone_friendly",
    outdated: "outdated", no_social: "no_social" };
  let problemId = "general";
  if (need && need !== "any" && found.includes(needMap[need])) {
    problemId = needMap[need];
  } else if (found.length) {
    problemId = found[0];
  }
  return { problemId, found, matchesNeed:
    !need || need === "any" || found.includes(needMap[need]) };
}

function proofFor(problemId, candidate, checks, checkedAt) {
  const day = checkedAt.slice(0, 10);
  switch (problemId) {
    case "no_website":
      return { proof: `The ${SOURCE_NAME} listing checked on ${day} has no website for this business.`,
               page: "" };
    case "website_down":
      return { proof: checks.websiteBlocked
          ? `The listed website address was not safe to open on ${day}, so Resultora did not open it.`
          : `Resultora tried to open the listed website on ${day} and it did not load.`,
               page: candidate.website };
    case "not_phone_friendly":
      return { proof: `The homepage checked on ${day} has no mobile viewport setting, so phones show it tiny.`,
               page: checks.pagesChecked[0] || candidate.website };
    case "no_contact_way":
      return { proof: `No contact form and no public email were found on the pages checked on ${day}: ${checks.pagesChecked.join(", ")}`,
               page: checks.pagesChecked[0] || candidate.website };
    case "no_booking":
      return { proof: `No booking or order link was found on the pages checked on ${day}: ${checks.pagesChecked.join(", ")}`,
               page: checks.pagesChecked[0] || candidate.website };
    case "outdated":
      return { proof: `The newest copyright year found on ${day} is ${checks.copyrightYear}.`,
               page: checks.pagesChecked[0] || candidate.website };
    case "no_social":
      return { proof: `No social media links were found on the pages checked on ${day}: ${checks.pagesChecked.join(", ")}`,
               page: checks.pagesChecked[0] || candidate.website };
    default:
      return { proof: `Nothing strong was proven on ${day}, so this is a general question only.`,
               page: checks.pagesChecked[0] || candidate.website || "" };
  }
}

function scoreBusiness({ label, problemId, hasEmail, confidence, checkFirst }) {
  const reasons = [];
  let score;
  if (label === "True detail") {
    const idea = ideaById(problemId);
    score = 55 + idea.weight;
    reasons.push(`Proven problem found: ${idea.title} (+${idea.weight}).`);
  } else {
    score = 35;
    reasons.push("No proven problem, so this is General and can never score above 50.");
  }
  if (hasEmail) { score += 10; reasons.push("A public email was found (+10)."); }
  else reasons.push("No public email found yet (+0).");
  if (confidence === "high") { score += 10; reasons.push("Website name and city match the listing (+10)."); }
  else if (confidence === "medium") reasons.push("Website partly matches the listing (+0).");
  else { score -= 15; reasons.push("Could not confirm this website belongs to this business (−15)."); }
  if (checkFirst) { score -= 10; reasons.push("Check first: may be a chain, one of several places, or uncertain (−10)."); }
  if (label === "General") score = Math.min(score, 50);
  return { score: Math.max(0, Math.min(95, score)), reasons };
}

// ---------- draft composer (AI if available, else fallback) ----------

const OPT_OUT = 'Not interested? Reply "no thanks" and I won\'t write again.';

function hashCode(text) {
  let h = 0;
  for (let i = 0; i < text.length; i++) h = (h * 31 + text.charCodeAt(i)) | 0;
  return Math.abs(h);
}

function signOff(user, settings) {
  const first = String(user.name || "").trim().split(/\s+/)[0] || "there";
  const lines = ["Thanks for reading,", first,
    (settings && settings.business_name) || "Resultora"];
  if (settings && settings.business_address) lines.push(settings.business_address);
  lines.push("", OPT_OUT);
  return lines.join("\n");
}

// Deterministic fallback: varies by proven detail, niche, city,
// what the business does, and a per-business variant — never a
// name-swap template.
function composeFallbackDraft(b, user, settings) {
  const idea = ideaById(b.problemId);
  const variant = hashCode(b.businessKey) % 3;
  const what = b.websiteDescription
    ? `I saw on your website that you ${b.websiteDescription
        .replace(/^(we|our team)\s+/i, "").replace(/\.$/, "").toLowerCase()
        .slice(0, 110)}.`
    : "";
  let body;
  if (b.label === "General") {
    const openings = [
      `Hello ${b.name} team, I help small ${b.nicheLabel} businesses in places like ${b.city} get more customers online.`,
      `Hello, I came across ${b.name} while looking at ${b.nicheLabel} businesses in ${b.city}.`,
      `Hello ${b.name} team, I work with local businesses like yours in ${b.city} on getting more enquiries online.`,
    ];
    body = [openings[variant], what,
      "I do not want to guess what you need, so can I ask one quick question?",
      idea.question].filter(Boolean).join("\n\n");
  } else {
    const openings = [
      `Hello ${b.name} team, I was looking at ${b.nicheLabel} businesses in ${b.city} and noticed one thing about yours.`,
      `Hello, I found ${b.name} while researching ${b.nicheLabel} businesses in ${b.city}.`,
      `Hello ${b.name} team, a quick note from someone who helps ${b.nicheLabel} businesses get more customers online.`,
    ];
    const detail = idea.detail({ ...b, copyrightYear: b.copyrightYear });
    const cost = `That may mean ${idea.cost.charAt(0).toLowerCase()}${idea.cost.slice(1)}`;
    body = [openings[variant], what, detail, cost, idea.question]
      .filter(Boolean).join("\n\n");
  }
  return { subject: `A quick question for ${b.name}`,
           body: body + "\n\n" + signOff(user, settings) };
}

async function composeDraft(env, b, user, settings) {
  const fallback = composeFallbackDraft(b, user, settings);
  if (!env.AI || typeof env.AI.run !== "function") return fallback;
  const idea = ideaById(b.problemId);
  const facts = [
    `Business: ${b.name}`, `City: ${b.city}`, `Niche: ${b.nicheLabel}`,
    b.websiteTitle ? `Website title: ${b.websiteTitle}` : "",
    b.websiteDescription ? `Website description: ${b.websiteDescription}` : "",
    b.label === "True detail"
      ? `Proven problem (only claim this): ${idea.title}. Proof: ${b.problemProof}`
      : "No proven problem. Ask one general question only; claim nothing.",
    `First question to end with: ${idea.question}`,
  ].filter(Boolean).join("\n");
  try {
    const model = String(env.AI_MODEL || "@cf/google/gemma-4-26b-a4b-it");
    const result = await Promise.race([
      env.AI.run(model, {
        messages: [
          { role: "system", content:
            "You write short, warm first outreach emails in very simple English. " +
            "Use ONLY the proven facts given. Never invent clients, reviews, results, " +
            "prices or promises. No price, no list of services, no links, no false praise. " +
            "One problem or question, cost framed with 'may', end with the one easy question given. " +
            "Write only the email body, no subject, no sign-off." },
          { role: "user", content: facts },
        ],
        max_tokens: 350,
      }),
      new Promise((_, reject) =>
        setTimeout(() => reject(new Error("ai_timeout")), 12000)),
    ]);
    const text = String(
      (result && (result.response ||
        (result.choices && result.choices[0] &&
         result.choices[0].message && result.choices[0].message.content))) || "")
      .trim();
    // Reject anything unsafe or off-brief; the fallback is honest.
    if (!text || text.length > 2000 || !text.includes("?") ||
        /https?:\/\/|www\.|\$\s?\d|£\s?\d|guarantee|double your/i.test(text)) {
      return fallback;
    }
    return { subject: fallback.subject,
             body: text + "\n\n" + signOff(user, settings) };
  } catch {
    return fallback;
  }
}

// ---------- research run ----------

const EXCLUSION_LABELS = {
  no_name: "no name in the listing",
  duplicate: "already on the team list (duplicate)",
  do_not_contact: "on the do-not-contact stop list",
  no_contact: "no email and no website, so no way to contact",
  does_not_match_need: "does not match the need filter chosen",
};

async function runResearch(db, env, user, input) {
  const niche = input.ownNiche ? null : nicheByName(input.niche);
  const nicheLabel = input.ownNiche || niche.name;
  const batch = Math.min(input.count, RESEARCH_MAX_PER_RUN);
  const runId = crypto.randomUUID();
  const now = nowIso();
  await db.prepare(
    `INSERT INTO research_runs
       (id, created_by, niche, own_niche, city, country, requested_count,
        need_filter, source, status, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'running', ?)`
  ).bind(runId, user.id, nicheLabel, input.ownNiche || "", input.city,
         input.country, input.count, input.need, SOURCE_NAME, now).run();

  const failRun = async (message) => {
    await db.prepare(
      `UPDATE research_runs SET status = 'failed', error = ?, completed_at = ?
       WHERE id = ?`
    ).bind(message, nowIso(), runId).run();
    return { error: message };
  };

  let candidates;
  try {
    candidates = await fetchBusinessesFromSource({
      niche, ownNiche: input.ownNiche, city: input.city,
      country: input.country, limit: Math.min(batch * 4, 200),
    });
  } catch (err) {
    if (err && err.message === "city_not_found") {
      return failRun(`We could not find "${input.city}" on the map. ` +
        "Please check the city name and try again.");
    }
    return failRun("The free business data source did not answer. " +
      "Nothing was saved. Please try again in a few minutes.");
  }

  // Team-wide dedupe + permanent stop list.
  const existing = await db.prepare(
    "SELECT lower(business_key) AS k FROM businesses").all();
  const knownKeys = new Set(existing.results.map((r) => r.k));
  const stops = await db.prepare(
    "SELECT business_key, email, domain FROM do_not_contact").all();
  const stopKeys = new Set(), stopEmails = new Set(), stopDomains = new Set();
  for (const s of stops.results) {
    if (s.business_key) stopKeys.add(s.business_key.toLowerCase());
    if (s.email) stopEmails.add(s.email.toLowerCase());
    if (s.domain) stopDomains.add(s.domain.toLowerCase());
  }
  const settings = await getSettings(db);

  const nameCounts = new Map();
  for (const c of candidates) {
    const k = normKey(c.name);
    if (k) nameCounts.set(k, (nameCounts.get(k) || 0) + 1);
  }

  const excluded = {};
  const exclude = (reason) => { excluded[reason] = (excluded[reason] || 0) + 1; };
  const seenThisRun = new Set();
  const kept = [];
  let processed = 0;

  // Pre-filter, then research websites with capped concurrency.
  const queue = [];
  for (const c of candidates) {
    if (processed + queue.length >= RESEARCH_MAX_PER_RUN) break;
    if (kept.length + queue.length >= batch && input.count <= RESEARCH_MAX_PER_RUN) {
      // Still count cheap exclusions below for an honest summary,
      // but do not research more than asked for.
      if (queue.length >= batch) break;
    }
    if (!c.name) { exclude("no_name"); processed++; continue; }
    const key = businessKeyOf(c.name, c.city || input.city, c.website);
    const domain = domainOf(c.website);
    if (seenThisRun.has(key.toLowerCase()) || knownKeys.has(key.toLowerCase())) {
      exclude("duplicate"); processed++; continue;
    }
    seenThisRun.add(key.toLowerCase());
    if (stopKeys.has(key.toLowerCase()) ||
        (domain && stopDomains.has(domain)) ||
        (c.email && stopEmails.has(c.email))) {
      exclude("do_not_contact"); processed++; continue;
    }
    if (!c.website && !c.email) { exclude("no_contact"); processed++; continue; }
    queue.push({ ...c, businessKey: key, domain });
    if (queue.length >= batch) break;
  }

  const CONCURRENCY = 4;
  for (let i = 0; i < queue.length; i += CONCURRENCY) {
    const slice = queue.slice(i, i + CONCURRENCY);
    const results = await Promise.all(slice.map(async (c) => {
      processed++;
      const checks = await researchWebsite(c);
      return { c, checks };
    }));
    for (const { c, checks } of results) {
      const checkedAt = nowIso();
      const { problemId, matchesNeed } =
        pickProblem(c, checks, niche, input.need);
      if (!matchesNeed) { exclude("does_not_match_need"); continue; }
      // Email: website proof first, else the open-data listing.
      let email = "", emailSource = "", emailPage = "", emailSnippet = "";
      if (checks.emailFound) {
        email = checks.emailFound.email;
        emailSource = "Found on the business website";
        emailPage = checks.emailFound.page;
        emailSnippet = checks.emailFound.snippet;
      } else if (c.email) {
        email = c.email;
        emailSource = `From the ${SOURCE_NAME} open-data listing`;
        emailSnippet = "Listed as the public email in the open-data listing.";
      }
      if (email && stopEmails.has(email)) { exclude("do_not_contact"); continue; }
      const label = problemId === "general" ? "General" : "True detail";
      const confidence = identityConfidence(c, checks, input.city);
      const chainName = KNOWN_CHAINS.some((k) =>
        normKey(c.name).includes(k.trim()));
      const multi = (nameCounts.get(normKey(c.name)) || 0) > 1;
      const checkFirst = !!(c.brand || chainName || multi ||
        confidence === "low" || !email);
      const checkFirstReason = [
        c.brand ? `Listing shows a brand/operator (${c.brand})` : "",
        chainName ? "Name looks like a large chain" : "",
        multi ? "Several places with this name were found" : "",
        confidence === "low" ? "Could not confirm the website belongs to this business" : "",
        !email ? "No public email found yet" : "",
      ].filter(Boolean).join("; ");
      const { proof, page } = proofFor(problemId, c, checks, checkedAt);
      const { score, reasons } = scoreBusiness({
        label, problemId, hasEmail: !!email, confidence, checkFirst });
      kept.push({
        candidate: c, checks, checkedAt, problemId, label, confidence,
        checkFirst, checkFirstReason, proof, proofPage: page,
        email, emailSource, emailPage, emailSnippet, score, reasons,
      });
    }
  }

  kept.sort((a, b) => b.score - a.score);
  const saved = [];
  for (const item of kept) {
    const c = item.candidate;
    const businessId = crypto.randomUUID();
    const draftInput = {
      name: c.name, city: c.city || input.city, nicheLabel,
      label: item.label, problemId: item.problemId,
      problemProof: item.proof, businessKey: c.businessKey,
      websiteTitle: item.checks.title,
      websiteDescription: item.checks.description,
      copyrightYear: item.checks.copyrightYear,
    };
    const draft = await composeDraft(env, draftInput, user, settings);
    try {
      await db.prepare(
        `INSERT INTO businesses
           (id, run_id, created_by, business_key, niche, name, city, country,
            address, phone, website, domain, email, email_source,
            email_proof_page, email_proof_snippet, source, source_id, label,
            problem_id, problem_title, problem_proof, proof_page, checked_at,
            score, score_reasons, confidence, check_first, check_first_reason,
            checks, website_title, website_description, status,
            created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?)`
      ).bind(businessId, runId, user.id, c.businessKey, nicheLabel, c.name,
        c.city || input.city, input.country, c.address, c.phone, c.website,
        c.domain, item.email, item.emailSource, item.emailPage,
        item.emailSnippet, SOURCE_NAME, c.sourceId, item.label,
        item.problemId, ideaById(item.problemId).title, item.proof,
        item.proofPage, item.checkedAt, item.score,
        JSON.stringify(item.reasons), item.confidence,
        item.checkFirst ? 1 : 0, item.checkFirstReason,
        JSON.stringify({
          hasWebsite: item.checks.hasWebsite,
          websiteOpens: item.checks.websiteOpens,
          phoneFriendly: item.checks.phoneFriendly,
          hasContactForm: item.checks.hasContactForm,
          hasSocial: item.checks.hasSocial,
          hasBooking: item.checks.hasBooking,
          copyrightYear: item.checks.copyrightYear,
          pagesChecked: item.checks.pagesChecked,
        }),
        item.checks.title, item.checks.description, now, now).run();
    } catch (err) {
      if (/unique|constraint/i.test(String(err && err.message))) {
        exclude("duplicate"); continue;
      }
      throw err;
    }
    await db.prepare(
      `INSERT INTO drafts (id, business_id, created_by, subject, body,
         status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 'draft', ?, ?)`
    ).bind(crypto.randomUUID(), businessId, user.id, draft.subject,
           draft.body, now, now).run();
    saved.push(businessId);
  }

  const excludedCount = Object.values(excluded).reduce((a, b) => a + b, 0);
  await db.prepare(
    `UPDATE research_runs
     SET status = 'done', processed_count = ?, found_count = ?,
         kept_count = ?, excluded_count = ?, excluded_reasons = ?,
         completed_at = ?
     WHERE id = ?`
  ).bind(processed, candidates.length, saved.length, excludedCount,
         JSON.stringify(excluded), nowIso(), runId).run();

  const run = await db.prepare(
    "SELECT * FROM research_runs WHERE id = ?").bind(runId).first();
  return { run: publicRun(run), savedIds: saved };
}

function publicRun(row) {
  if (!row) return null;
  let reasons = {};
  try { reasons = JSON.parse(row.excluded_reasons || "{}"); } catch {}
  return {
    id: row.id, niche: row.niche, own_niche: row.own_niche,
    city: row.city, country: row.country,
    requested_count: row.requested_count,
    processed_count: row.processed_count,
    need_filter: row.need_filter, source: row.source,
    status: row.status, found_count: row.found_count,
    kept_count: row.kept_count, excluded_count: row.excluded_count,
    excluded_reasons: reasons,
    excluded_labels: EXCLUSION_LABELS,
    batch_note: row.requested_count > RESEARCH_MAX_PER_RUN
      ? `Large counts run in batches of ${RESEARCH_MAX_PER_RUN}. ` +
        `This run processed up to ${RESEARCH_MAX_PER_RUN}; run research again for the next batch.`
      : "",
    error: row.error, created_at: row.created_at,
    completed_at: row.completed_at,
  };
}

function publicBusiness(row, user) {
  let reasons = [], checks = {};
  try { reasons = JSON.parse(row.score_reasons || "[]"); } catch {}
  try { checks = JSON.parse(row.checks || "{}"); } catch {}
  const mine = row.draft_id && row.draft_created_by === user.id;
  return {
    id: row.id, niche: row.niche, name: row.name, city: row.city,
    country: row.country, address: row.address, phone: row.phone,
    website: row.website, email: row.email,
    email_source: row.email_source,
    email_proof_page: row.email_proof_page,
    email_proof_snippet: row.email_proof_snippet,
    source: row.source, label: row.label,
    problem_id: row.problem_id, problem_title: row.problem_title,
    problem_proof: row.problem_proof, proof_page: row.proof_page,
    checked_at: row.checked_at, score: row.score,
    score_reasons: reasons, confidence: row.confidence,
    check_first: !!row.check_first,
    check_first_reason: row.check_first_reason,
    checks, website_title: row.website_title,
    website_description: row.website_description,
    status: row.status, created_at: row.created_at,
    creator_name: row.creator_name || "",
    // Drafts belong to their creator: only the creator sees the
    // text. Everyone else sees who holds it and its status.
    draft: row.draft_id ? {
      id: row.draft_id, status: row.draft_status,
      owner_name: row.draft_owner_name || "",
      mine: !!mine,
      subject: mine ? row.draft_subject : "",
      body: mine ? row.draft_body : "",
      still_open: mine ? !!row.draft_still_open : false,
      independent: mine ? !!row.draft_independent : false,
      right_person: mine ? !!row.draft_right_person : false,
      approved_at: row.draft_approved_at,
    } : null,
  };
}

async function listBusinesses(db, user) {
  const { results } = await db.prepare(
    `SELECT b.*, u.name AS creator_name,
            d.id AS draft_id, d.created_by AS draft_created_by,
            d.subject AS draft_subject, d.body AS draft_body,
            d.status AS draft_status, d.still_open AS draft_still_open,
            d.independent AS draft_independent,
            d.right_person AS draft_right_person,
            d.approved_at AS draft_approved_at,
            du.name AS draft_owner_name
     FROM businesses b
     LEFT JOIN users u ON u.id = b.created_by
     LEFT JOIN drafts d ON d.business_id = b.id
     LEFT JOIN users du ON du.id = d.created_by
     ORDER BY b.score DESC, b.created_at DESC
     LIMIT 300`
  ).all();
  const runs = await db.prepare(
    "SELECT * FROM research_runs ORDER BY created_at DESC LIMIT 5").all();
  return {
    businesses: results.map((r) => publicBusiness(r, user)),
    runs: runs.results.map(publicRun),
  };
}

async function handleResearchRun(db, env, user, request) {
  const body = await readBody(request);
  if (!body) return fail(400, "Please send valid details.");
  const ownNiche = cleanText(body.own_niche, 80);
  const nicheName = cleanText(body.niche, 80);
  if (!ownNiche && !nicheByName(nicheName)) {
    return fail(400, "Please pick a niche from the list, or write your own niche.");
  }
  const city = cleanText(body.city, 120);
  const country = cleanText(body.country, 120);
  if (!city) return fail(400, "Please write a city to search in.");
  const count = Number(body.count);
  if (!RESEARCH_COUNTS.includes(count)) {
    return fail(400, "Please choose how many businesses: 5, 10, 20, 50, 100, 500 or 1,000.");
  }
  const need = String(body.need || "any");
  if (!RESEARCH_NEEDS.includes(need)) {
    return fail(400, "Please choose a need filter from the list.");
  }
  const result = await runResearch(db, env, user,
    { niche: nicheName, ownNiche, city, country, count, need });
  if (result.error) return fail(502, result.error);
  const listing = await listBusinesses(db, user);
  return json({ ok: true, run: result.run, ...listing });
}

// Draft edits/approval: creator only. Not even the owner can
// edit another member's draft.
async function ownDraft(db, user, id) {
  return db.prepare(
    `SELECT d.*, b.email AS business_email, b.domain AS business_domain,
            b.business_key AS business_key
     FROM drafts d JOIN businesses b ON b.id = d.business_id
     WHERE d.id = ? AND d.created_by = ?`
  ).bind(id, user.id).first();
}

async function handleDraftPatch(db, user, request, id) {
  const draft = await ownDraft(db, user, id);
  if (!draft) return fail(404, "That draft was not found on your list.");
  const body = await readBody(request);
  if (!body) return fail(400, "Please send valid details.");
  const sets = [], values = [];
  if (body.subject !== undefined) {
    sets.push("subject = ?"); values.push(cleanText(body.subject, 200));
  }
  if (body.body !== undefined) {
    const text = String(body.body ?? "").slice(0, 5000);
    if (!text.trim()) return fail(400, "The message cannot be empty.");
    sets.push("body = ?"); values.push(text);
    if (draft.status === "approved") {
      // Editing an approved draft sends it back for approval.
      sets.push("status = 'draft'", "approved_at = NULL");
    }
  }
  for (const field of ["still_open", "independent", "right_person"]) {
    if (body[field] !== undefined) {
      sets.push(field + " = ?"); values.push(body[field] ? 1 : 0);
    }
  }
  if (!sets.length) return fail(400, "Nothing to change.");
  sets.push("updated_at = ?"); values.push(nowIso(), id, user.id);
  await db.prepare(
    `UPDATE drafts SET ${sets.join(", ")} WHERE id = ? AND created_by = ?`
  ).bind(...values).run();
  const listing = await listBusinesses(db, user);
  return json({ ok: true, ...listing });
}

async function handleDraftApprove(db, user, request, id) {
  const draft = await ownDraft(db, user, id);
  if (!draft) return fail(404, "That draft was not found on your list.");
  const body = await readBody(request) || {};
  const stillOpen = body.still_open !== undefined ? !!body.still_open : !!draft.still_open;
  const independent = body.independent !== undefined ? !!body.independent : !!draft.independent;
  const rightPerson = body.right_person !== undefined ? !!body.right_person : !!draft.right_person;
  if (!stillOpen || !independent || !rightPerson) {
    return fail(400,
      "Before approving, tick all three: still open, independent, and right person.");
  }
  const text = body.body !== undefined ? String(body.body).slice(0, 5000) : draft.body;
  if (!text.trim()) return fail(400, "The message cannot be empty.");
  // A stop that arrived after research still blocks approval.
  const stop = await db.prepare(
    `SELECT id FROM do_not_contact
     WHERE lower(business_key) = lower(?)
        OR (? <> '' AND lower(email) = lower(?))
        OR (? <> '' AND lower(domain) = lower(?))`
  ).bind(draft.business_key, draft.business_email, draft.business_email,
         draft.business_domain, draft.business_domain).first();
  if (stop) {
    return fail(403, "This business is on the do-not-contact list, so it cannot be approved.");
  }
  await db.prepare(
    `UPDATE drafts
     SET body = ?, subject = ?, still_open = 1, independent = 1,
         right_person = 1, status = 'approved', approved_at = ?,
         updated_at = ?
     WHERE id = ? AND created_by = ?`
  ).bind(text,
         body.subject !== undefined ? cleanText(body.subject, 200) : draft.subject,
         nowIso(), nowIso(), id, user.id).run();
  const listing = await listBusinesses(db, user);
  return json({ ok: true,
    message: "Approved. Ready to send (sending step next) — nothing has been sent.",
    ...listing });
}

async function handleDraftReject(db, user, id) {
  const draft = await ownDraft(db, user, id);
  if (!draft) return fail(404, "That draft was not found on your list.");
  await db.prepare(
    `UPDATE drafts SET status = 'rejected', approved_at = NULL, updated_at = ?
     WHERE id = ? AND created_by = ?`
  ).bind(nowIso(), id, user.id).run();
  const listing = await listBusinesses(db, user);
  return json({ ok: true, ...listing });
}

function ideasPayload() {
  const groups = [];
  for (const n of NICHES) {
    let g = groups.find((x) => x.group === n.group);
    if (!g) { g = { group: n.group, niches: [] }; groups.push(g); }
    g.niches.push(n.name);
  }
  return {
    ok: true,
    niche_groups: groups,
    niche_count: NICHES.length,
    source: SOURCE_NAME,
    ideas: IDEAS.map(({ id, title, niches, sign, cost, service, question }) =>
      ({ id, title, niches, sign, cost, service, question,
         status: "Still testing" })),
  };
}

async function handleApi(request, env, url) {
  if (url.pathname === "/api/health") {
    return json({ ok: true, app: "resultora", step: "4-research",
      realSendingDefault: false, gmailSetup: !!googleConfig(env),
      aiSetup: !!(env.AI && typeof env.AI.run === "function"),
      researchSource: SOURCE_NAME });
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
     "/api/gmail/connect", "/api/gmail/callback",
     "/api/ideas", "/api/businesses", "/api/research/run"]
      .includes(path) ||
    /^\/api\/drafts\/[^/]+(\/(approve|reject))?$/.test(path) ||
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

  // Step 4 research: approved members only. Businesses are
  // team-visible (so two members never email the same business);
  // drafts belong to their creator.
  if (path === "/api/ideas" || path === "/api/businesses" ||
      path === "/api/research/run" ||
      /^\/api\/drafts\/[^/]+(\/(approve|reject))?$/.test(path)) {
    if (!isApproved(user)) return fail(403, "The owner must approve you first.");
    if (path === "/api/ideas" && method === "GET") return json(ideasPayload());
    if (path === "/api/businesses" && method === "GET") {
      return json({ ok: true, ...(await listBusinesses(db, user)) });
    }
    if (path === "/api/research/run" && method === "POST") {
      return handleResearchRun(db, env, user, request);
    }
    const draftAction = path.match(/^\/api\/drafts\/([^/]+)(?:\/(approve|reject))?$/);
    if (draftAction) {
      const id = decodeURIComponent(draftAction[1]);
      if (!draftAction[2] && method === "PATCH") {
        return handleDraftPatch(db, user, request, id);
      }
      if (draftAction[2] === "approve" && method === "POST") {
        return handleDraftApprove(db, user, request, id);
      }
      if (draftAction[2] === "reject" && method === "POST") {
        return handleDraftReject(db, user, id);
      }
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
      "/api/gmail/connect", "/api/gmail/callback",
      "/api/ideas", "/api/businesses", "/api/research/run"];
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
