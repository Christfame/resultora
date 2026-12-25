// ============================================================
// Resultora — Cloudflare Worker + D1 (free plan)
// Complete app (accounts + Gmail + research + sending +
// follow-ups + replies + reports): serves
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
// - Unlimited members. Only the owner approves/rejects/removes
//   people and changes Real sending / Pause everyone. Every
//   approved member researches, approves and sends their OWN
//   messages themselves — the owner never approves a member's
//   message.
// - The owner cannot be removed or demoted; nobody can promote
//   themselves (role/status are never taken from the client).
// - Each member's Gmail list is strictly their own rows, max
//   10. The same Gmail cannot be connected by two members.
// - The do-not-contact list is permanent: read + add only.
// - Real sending starts OFF in code (owner controls it). Every
//   email to a business needs a person's approval + Send tap,
//   the chosen Gmail, and all server gates. Pause everyone
//   blocks even test emails. The cron never sends.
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

const MAX_GMAILS = 10;
const PBKDF2_ITERATIONS = 100000; // Cloudflare WebCrypto maximum
const SESSION_DAYS = 30;
const SESSION_COOKIE = "resultora_session";
const AUTH_LIMIT = 20; // attempts per window, per IP+email
const AUTH_WINDOW_MS = 15 * 60 * 1000;
const OAUTH_STATE_MS = 10 * 60 * 1000; // Google sign-in link life
const TEST_LIMIT = 5; // test emails per Gmail per hour
const TEST_WINDOW_MS = 60 * 60 * 1000;
// Default connect is SEND-ONLY. gmail.readonly is a Google
// "restricted" scope that can trigger a paid security
// assessment during verification, so it is requested ONLY when
// a member explicitly taps "Enable reply reading" for one Gmail
// and reconnects that Gmail. Existing send-only connections are
// never silently upgraded.
const GOOGLE_SCOPES = [
  "openid",
  "email",
  "https://www.googleapis.com/auth/gmail.send",
].join(" ");
const GOOGLE_READONLY_SCOPES = GOOGLE_SCOPES +
  " https://www.googleapis.com/auth/gmail.readonly";
const SERVICES = [
  "Website repair", "New website", "Website redesign", "Website updates",
  "Social media", "Online booking", "Direct booking",
  "Enquiry forms and follow-up", "Review collection",
  "Urgent contact page", "Job application page", "Email list",
  "Online shop", "Online listings", "Online giving page",
  "Quote follow-up", "Repair quoting", "Repair and retest follow-up",
  "Applicant follow-up", "Missed-call text back",
  "Google Business Profile", "Google and Trustpilot reviews",
  "AI video and short social videos", "Booking reminders",
  "Bringing back past customers", "Automating office work",
  "Simple AI training", "AI search and Google",
];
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
      <li>Only if you tap “Enable reply reading” for a Gmail and
      reconnect it: to show replies to emails Resultora sent, so a
      person can read, edit, and approve an answer. Resultora only
      opens threads it sent and does not read any other email in
      your inbox. The normal Gmail connection is send-only.</li>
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
     research_signals TEXT NOT NULL DEFAULT '{}',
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
     business_id TEXT NOT NULL REFERENCES businesses (id) ON DELETE CASCADE,
     created_by TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
     subject TEXT NOT NULL DEFAULT '',
     body TEXT NOT NULL DEFAULT '',
     status TEXT NOT NULL DEFAULT 'draft'
       CHECK (status IN ('draft','approved','rejected')),
     variants_json TEXT NOT NULL DEFAULT '[]',
     angle TEXT NOT NULL DEFAULT '',
     quality_score INTEGER NOT NULL DEFAULT 0,
     quality_notes TEXT NOT NULL DEFAULT '',
     still_open INTEGER NOT NULL DEFAULT 0,
     independent INTEGER NOT NULL DEFAULT 0,
     right_person INTEGER NOT NULL DEFAULT 0,
     approved_at TEXT,
     created_at TEXT NOT NULL,
     updated_at TEXT NOT NULL,
     UNIQUE (business_id, created_by)
   )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS drafts_business_creator_idx
     ON drafts (business_id, created_by)`,

  `CREATE TABLE IF NOT EXISTS sent_emails (
     id TEXT PRIMARY KEY,
     business_id TEXT NOT NULL REFERENCES businesses (id) ON DELETE CASCADE,
     draft_id TEXT REFERENCES drafts (id) ON DELETE SET NULL,
     follow_up_id TEXT,
     reply_id TEXT,
     sender_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
     gmail_account_id TEXT NOT NULL REFERENCES gmail_accounts (id) ON DELETE CASCADE,
     kind TEXT NOT NULL DEFAULT 'first' CHECK (kind IN ('first','follow_up','reply')),
     recipient TEXT NOT NULL,
     subject TEXT NOT NULL DEFAULT '',
     body TEXT NOT NULL DEFAULT '',
     gmail_message_id TEXT NOT NULL DEFAULT '',
     gmail_thread_id TEXT NOT NULL DEFAULT '',
     status TEXT NOT NULL DEFAULT 'sending'
       CHECK (status IN ('sending','sent','failed')),
     error TEXT NOT NULL DEFAULT '',
     sent_at TEXT,
     created_at TEXT NOT NULL,
     updated_at TEXT NOT NULL
   )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS sent_first_business_idx
     ON sent_emails (business_id) WHERE kind = 'first' AND status <> 'failed'`,
  `CREATE UNIQUE INDEX IF NOT EXISTS sent_followup_idx
     ON sent_emails (follow_up_id) WHERE kind = 'follow_up' AND status <> 'failed' AND follow_up_id IS NOT NULL`,
  `CREATE UNIQUE INDEX IF NOT EXISTS sent_reply_idx
     ON sent_emails (reply_id) WHERE kind = 'reply' AND status <> 'failed' AND reply_id IS NOT NULL`,
  `CREATE TABLE IF NOT EXISTS follow_ups (
     id TEXT PRIMARY KEY,
     business_id TEXT NOT NULL REFERENCES businesses (id) ON DELETE CASCADE,
     sent_email_id TEXT NOT NULL REFERENCES sent_emails (id) ON DELETE CASCADE,
     owner_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
     gmail_account_id TEXT REFERENCES gmail_accounts (id) ON DELETE SET NULL,
     stage INTEGER NOT NULL CHECK (stage IN (3,7,14)),
     due_at TEXT NOT NULL,
     subject TEXT NOT NULL DEFAULT '',
     body TEXT NOT NULL DEFAULT '',
     status TEXT NOT NULL DEFAULT 'scheduled'
       CHECK (status IN ('scheduled','due','approved','rejected','sending','sent','cancelled','snoozed')),
     approved_at TEXT,
     sent_at TEXT,
     created_at TEXT NOT NULL,
     updated_at TEXT NOT NULL,
     UNIQUE (sent_email_id, stage)
   )`,
  `CREATE TABLE IF NOT EXISTS replies (
     id TEXT PRIMARY KEY,
     business_id TEXT NOT NULL REFERENCES businesses (id) ON DELETE CASCADE,
     sent_email_id TEXT REFERENCES sent_emails (id) ON DELETE SET NULL,
     owner_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
     gmail_account_id TEXT REFERENCES gmail_accounts (id) ON DELETE SET NULL,
     gmail_message_id TEXT NOT NULL UNIQUE,
     gmail_thread_id TEXT NOT NULL DEFAULT '',
     from_email TEXT NOT NULL DEFAULT '',
     subject TEXT NOT NULL DEFAULT '',
     body TEXT NOT NULL DEFAULT '',
     intent TEXT NOT NULL DEFAULT 'unsure',
     draft_subject TEXT NOT NULL DEFAULT '',
     draft_body TEXT NOT NULL DEFAULT '',
     status TEXT NOT NULL DEFAULT 'new'
       CHECK (status IN ('new','approved','rejected','sending','sent','no_reply_needed','needs_person')),
     needs_person INTEGER NOT NULL DEFAULT 0,
     snooze_until TEXT,
     received_at TEXT,
     created_at TEXT NOT NULL,
     updated_at TEXT NOT NULL
   )`,
  `CREATE TABLE IF NOT EXISTS feedback (
     id TEXT PRIMARY KEY,
     created_by TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
     message TEXT NOT NULL,
     status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','done')),
     created_at TEXT NOT NULL,
     updated_at TEXT NOT NULL
   )`,
  `CREATE TABLE IF NOT EXISTS ideas (
     id TEXT PRIMARY KEY,
     title TEXT NOT NULL,
     niches TEXT NOT NULL DEFAULT 'all',
     sign TEXT NOT NULL DEFAULT '',
     cost TEXT NOT NULL DEFAULT '',
     service TEXT NOT NULL DEFAULT '',
     question TEXT NOT NULL DEFAULT '',
     weight INTEGER NOT NULL DEFAULT 5,
     active INTEGER NOT NULL DEFAULT 1,
     is_custom INTEGER NOT NULL DEFAULT 0,
     created_by TEXT REFERENCES users (id) ON DELETE SET NULL,
     created_at TEXT NOT NULL,
     updated_at TEXT NOT NULL
   )`,
  `CREATE TABLE IF NOT EXISTS ai_lessons (
     id TEXT PRIMARY KEY,
     lesson TEXT NOT NULL,
     active INTEGER NOT NULL DEFAULT 1,
     created_by TEXT REFERENCES users (id) ON DELETE SET NULL,
     created_at TEXT NOT NULL,
     updated_at TEXT NOT NULL
   )`,
  `CREATE TABLE IF NOT EXISTS overture_cache (
     id TEXT PRIMARY KEY,
     overture_id TEXT NOT NULL DEFAULT '',
     niche TEXT NOT NULL DEFAULT '',
     categories TEXT NOT NULL DEFAULT '[]',
     name TEXT NOT NULL,
     website TEXT NOT NULL DEFAULT '',
     email TEXT NOT NULL DEFAULT '',
     phone TEXT NOT NULL DEFAULT '',
     address TEXT NOT NULL DEFAULT '',
     city TEXT NOT NULL DEFAULT '',
     country TEXT NOT NULL DEFAULT '',
     postcode TEXT NOT NULL DEFAULT '',
     brand TEXT NOT NULL DEFAULT '',
     confidence REAL,
     raw TEXT NOT NULL DEFAULT '{}',
     imported_by TEXT REFERENCES users (id) ON DELETE SET NULL,
     created_at TEXT NOT NULL,
     updated_at TEXT NOT NULL
   )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS overture_cache_id_idx
     ON overture_cache (overture_id) WHERE overture_id <> ''`,
  `CREATE INDEX IF NOT EXISTS overture_cache_city_niche_idx
     ON overture_cache (lower(city), lower(niche))`,
  `CREATE TABLE IF NOT EXISTS research_queue (
     id TEXT PRIMARY KEY,
     niche TEXT NOT NULL,
     own_niche TEXT NOT NULL DEFAULT '',
     city TEXT NOT NULL,
     country TEXT NOT NULL DEFAULT '',
     source TEXT NOT NULL DEFAULT 'Overture Maps',
     requested_by TEXT REFERENCES users (id) ON DELETE SET NULL,
     status TEXT NOT NULL DEFAULT 'queued'
       CHECK (status IN ('queued','ready','done','failed')),
     note TEXT NOT NULL DEFAULT '',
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
  "ALTER TABLE gmail_accounts ADD COLUMN scopes TEXT NOT NULL DEFAULT ''",
  "ALTER TABLE gmail_accounts ADD COLUMN warmup_started_at TEXT",
  "ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0",
  "ALTER TABLE oauth_states ADD COLUMN mode TEXT NOT NULL DEFAULT 'send'",
  "ALTER TABLE oauth_states ADD COLUMN gmail_account_id TEXT",
  "ALTER TABLE drafts ADD COLUMN idea_id TEXT NOT NULL DEFAULT ''",
  "ALTER TABLE drafts ADD COLUMN idea_test INTEGER NOT NULL DEFAULT 0",
  // Draft engine v2 + deeper proven research signals.
  "ALTER TABLE businesses ADD COLUMN research_signals TEXT NOT NULL DEFAULT '{}'",
  "ALTER TABLE drafts ADD COLUMN variants_json TEXT NOT NULL DEFAULT '[]'",
  "ALTER TABLE drafts ADD COLUMN angle TEXT NOT NULL DEFAULT ''",
  "ALTER TABLE drafts ADD COLUMN quality_score INTEGER NOT NULL DEFAULT 0",
  "ALTER TABLE drafts ADD COLUMN quality_notes TEXT NOT NULL DEFAULT ''",
  // Multi-source research: Overture cache/queue + per-source labels.
  "ALTER TABLE businesses ADD COLUMN sources TEXT NOT NULL DEFAULT ''",
  "ALTER TABLE research_runs ADD COLUMN sources TEXT NOT NULL DEFAULT ''",
  "ALTER TABLE research_runs ADD COLUMN source_counts TEXT NOT NULL DEFAULT '{}'",
  "ALTER TABLE research_runs ADD COLUMN source_notes TEXT NOT NULL DEFAULT '[]'",
];

// Per-member drafts migration. Older live databases have
// drafts.business_id UNIQUE (one draft per business for the whole
// team), which stopped a member sending to a business another
// member researched. Rebuild the table with
// UNIQUE (business_id, created_by), preserving every draft row.
// sent_emails.draft_id links are backed up first and restored
// after the rename, because DROP TABLE with foreign keys on can
// null them (ON DELETE SET NULL). One batch = one transaction on
// D1, so a failure leaves the old table untouched.
const DRAFT_COLUMNS =
  "id, business_id, created_by, subject, body, status, " +
  "variants_json, angle, quality_score, quality_notes, " +
  "still_open, independent, right_person, approved_at, " +
  "created_at, updated_at, idea_id, idea_test";
async function migrateDraftsPerMember(db) {
  const row = await db.prepare(
    "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'drafts'"
  ).first();
  if (!row || !/business_id\s+TEXT[^,]*\bUNIQUE\b/i.test(row.sql || "")) {
    // Already per-member; make sure the unique index exists.
    try {
      await db.prepare(
        `CREATE UNIQUE INDEX IF NOT EXISTS drafts_business_creator_idx
           ON drafts (business_id, created_by)`).run();
    } catch { /* index already there */ }
    return;
  }
  await db.batch([
    db.prepare("DROP TABLE IF EXISTS drafts_new_per_member"),
    db.prepare(
      `CREATE TABLE drafts_new_per_member (
         id TEXT PRIMARY KEY,
         business_id TEXT NOT NULL REFERENCES businesses (id) ON DELETE CASCADE,
         created_by TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
         subject TEXT NOT NULL DEFAULT '',
         body TEXT NOT NULL DEFAULT '',
         status TEXT NOT NULL DEFAULT 'draft'
           CHECK (status IN ('draft','approved','rejected')),
         variants_json TEXT NOT NULL DEFAULT '[]',
         angle TEXT NOT NULL DEFAULT '',
         quality_score INTEGER NOT NULL DEFAULT 0,
         quality_notes TEXT NOT NULL DEFAULT '',
         still_open INTEGER NOT NULL DEFAULT 0,
         independent INTEGER NOT NULL DEFAULT 0,
         right_person INTEGER NOT NULL DEFAULT 0,
         approved_at TEXT,
         created_at TEXT NOT NULL,
         updated_at TEXT NOT NULL,
         idea_id TEXT NOT NULL DEFAULT '',
         idea_test INTEGER NOT NULL DEFAULT 0,
         UNIQUE (business_id, created_by)
       )`),
    db.prepare(
      `INSERT INTO drafts_new_per_member (${DRAFT_COLUMNS})
         SELECT ${DRAFT_COLUMNS} FROM drafts`),
    db.prepare("DROP TABLE IF EXISTS drafts_sent_link_backup"),
    db.prepare(
      `CREATE TABLE drafts_sent_link_backup AS
         SELECT id AS sent_id, draft_id FROM sent_emails
          WHERE draft_id IS NOT NULL`),
    db.prepare("DROP TABLE drafts"),
    db.prepare("ALTER TABLE drafts_new_per_member RENAME TO drafts"),
    db.prepare(
      `UPDATE sent_emails
          SET draft_id = (SELECT draft_id FROM drafts_sent_link_backup
                           WHERE sent_id = sent_emails.id)
        WHERE id IN (SELECT sent_id FROM drafts_sent_link_backup)`),
    db.prepare("DROP TABLE drafts_sent_link_backup"),
    db.prepare(
      `CREATE UNIQUE INDEX IF NOT EXISTS drafts_business_creator_idx
         ON drafts (business_id, created_by)`),
  ]);
}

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
      await migrateDraftsPerMember(db);
      await db.prepare(
        `INSERT OR IGNORE INTO team_settings
           (id, real_sending, paused, business_name, business_address, created_at, updated_at)
         VALUES (1, 0, 0, 'Resultora', '', ?, ?)`
      ).bind(now, now).run();
      for (const idea of IDEAS) {
        await db.prepare(
          `INSERT OR IGNORE INTO ideas
             (id, title, niches, sign, cost, service, question, weight,
              active, is_custom, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?)`
        ).bind(idea.id, idea.title, idea.niches, idea.sign, idea.cost,
               idea.service, idea.question, idea.weight, now, now).run();
      }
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
    must_change_password: !!row.must_change_password,
  };
}

function publicSettings(row) {
  if (!row) return null;
  return {
    real_sending: !!row.real_sending,
    paused: !!row.paused,
    business_name: row.business_name,
    business_address: row.business_address,
    services: SERVICES,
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
function effectiveDailyLimit(row) {
  const limit = row.daily_limit || 100;
  if (!row.warmup_enabled) return limit;
  const day = Math.max(0, Math.min(21, row.warmup_day || 0));
  if (day >= 21) return limit;
  return Math.min(limit, Math.ceil(5 + (limit - 5) * (day / 21)));
}
function publicGmail(row) {
  const scopes = String(row.scopes || "");
  return {
    id: row.id, email: row.email, daily_limit: row.daily_limit,
    warmup_enabled: !!row.warmup_enabled, warmup_day: row.warmup_day,
    status: row.status, created_at: row.created_at,
    connected_at: row.connected_at || null,
    last_test_at: row.last_test_at || null,
    sent_today: row.sent_date === lagosDate() ? (row.sent_today || 0) : 0,
    effective_limit: effectiveDailyLimit(row),
    warmup_label: row.warmup_enabled
      ? `warm-up day ${row.warmup_day || 0} of 21 · up to ${effectiveDailyLimit(row)} today`
      : "no warm-up",
    scopes,
    reply_reading: scopes.includes("gmail.readonly"),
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
             token_iv = NULL, connected_at = NULL, scopes = '', updated_at = ?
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
  const existing = await db.prepare(
    "SELECT id FROM users WHERE lower(email) = ?").bind(email).first();
  if (existing) {
    return fail(409, "An account with this email already exists. Please log in instead.");
  }

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPassword(password, salt, PBKDF2_ITERATIONS);
  const id = crypto.randomUUID();
  const now = nowIso();

  // Role/status are decided by the server: the very first account
  // becomes owner+approved, everyone else member+pending. There
  // is NO member cap — as many people can join as the owner
  // approves. The one-owner index backs up the owner seat.
  const insert = (role, status) => db.prepare(
    `INSERT INTO users
       (id, name, email, password_hash, password_salt, password_iterations,
        role, status, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(id, name, email, bytesToBase64(hash), bytesToBase64(salt),
         PBKDF2_ITERATIONS, role, status, now, now).run();

  try {
    const first = countRow.n === 0;
    await insert(first ? "owner" : "member", first ? "approved" : "pending");
  } catch (err) {
    // Lost a race for the owner seat: retry once as a pending member.
    if (/unique|constraint/i.test(String(err && err.message)) && countRow.n === 0) {
      try {
        await insert("member", "pending");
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
  const mode = url.searchParams.get("mode") === "readonly" ? "readonly" : "send";
  const gmailId = cleanText(url.searchParams.get("gmail_id"), 80);
  let targetGmail = null;
  if (mode === "readonly") {
    if (!gmailId) return fail(400, "Please choose which Gmail should read replies.");
    targetGmail = await db.prepare(
      "SELECT * FROM gmail_accounts WHERE id = ? AND owner_id = ? AND status = 'connected'"
    ).bind(gmailId, user.id).first();
    if (!targetGmail) return fail(404, "That connected Gmail was not found on your list.");
  }
  await db.prepare("DELETE FROM oauth_states WHERE expires_at <= ?")
    .bind(nowIso()).run();
  const state = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const now = new Date();
  await db.prepare(
    `INSERT INTO oauth_states
       (state_hash, user_id, created_at, expires_at, mode, gmail_account_id)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).bind(await sha256Hex(state), user.id, now.toISOString(),
         new Date(now.getTime() + OAUTH_STATE_MS).toISOString(),
         mode, targetGmail ? targetGmail.id : null).run();
  const params = new URLSearchParams({
    client_id: config.clientId,
    redirect_uri: url.origin + "/api/gmail/callback",
    response_type: "code",
    scope: mode === "readonly" ? GOOGLE_READONLY_SCOPES : GOOGLE_SCOPES,
    access_type: "offline",
    prompt: "consent select_account",
    ...(targetGmail ? { login_hint: targetGmail.email } : {}),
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
  const grantedScopes = cleanText(token.data.scope || "", 1000);
  if (stateRow.mode === "readonly" && stateRow.gmail_account_id) {
    const target = await db.prepare(
      "SELECT * FROM gmail_accounts WHERE id = ? AND owner_id = ?"
    ).bind(stateRow.gmail_account_id, user.id).first();
    if (!target || target.email.toLowerCase() !== email) {
      return gmailRedirect(url, { error: "wrong_gmail" });
    }
    if (!grantedScopes.includes("gmail.readonly")) {
      return gmailRedirect(url, { error: "no_readonly" });
    }
  }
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
             connected_at = ?, scopes = ?, updated_at = ?
         WHERE id = ? AND owner_id = ?`
      ).bind(encrypted.refresh_token_encrypted, encrypted.token_iv,
             now, grantedScopes || GOOGLE_SCOPES, now, mine.id, user.id).run();
    } else {
      await db.prepare(
        `INSERT INTO gmail_accounts
           (id, owner_id, email, status, refresh_token_encrypted, token_iv,
            connected_at, scopes, created_at, updated_at)
         VALUES (?, ?, ?, 'connected', ?, ?, ?, ?, ?, ?)`
      ).bind(crypto.randomUUID(), user.id, email,
             encrypted.refresh_token_encrypted, encrypted.token_iv,
             now, grantedScopes || GOOGLE_SCOPES, now, now).run();
    }
  } catch (err) {
    if (/unique|constraint/i.test(String(err && err.message))) {
      return gmailRedirect(url, { error: "in_use" });
    }
    throw err;
  }
  return gmailRedirect(url, stateRow.mode === "readonly"
    ? { connected: email, reply_reading: "1" } : { connected: email });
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
         token_iv = NULL, connected_at = NULL, scopes = '', updated_at = ?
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
// Business research + unique draft + approval queue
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
// Research itself never sends email; sending is a separate
// approved action further down.
// ------------------------------------------------------------

const RESEARCH_MAX_PER_RUN = 50; // Worker time limits: batch larger asks
const RESEARCH_COUNTS = [5, 10, 20, 50, 100, 500, 1000];
const RESEARCH_NEEDS = ["any", "no_website", "not_phone_friendly",
  "outdated", "no_social"];
const SOURCE_NAME = "OpenStreetMap";
const RESEARCH_SOURCES = {
  overture: "Overture Maps",
  openstreetmap: "OpenStreetMap",
  registers: "Official registers",
};
const RESEARCH_SOURCE_IDS = Object.keys(RESEARCH_SOURCES);
// Best-effort map from Resultora niches to Overture place
// categories (categories.primary / alternate values). Overture
// taxonomy names vary by release, so matching is substring-based.
const OVERTURE_CATEGORIES = {
  "Restaurants": ["restaurant"], "Cafés": ["cafe", "coffee_shop"],
  "Bakeries": ["bakery"], "Caterers": ["caterer", "catering"],
  "Hotels": ["hotel"], "Short-term rentals": ["guest_house", "bed_and_breakfast", "vacation_rental"],
  "Real estate": ["real_estate"], "Property managers": ["property_management", "real_estate"],
  "Builders": ["construction", "contractor", "builder"],
  "Roofers": ["roofing"], "Plumbers": ["plumbing", "plumber"],
  "Electricians": ["electrician", "electrical"],
  "Cleaners": ["cleaning", "laundry", "dry_cleaning"],
  "Landscapers": ["landscaping", "gardener", "garden"],
  "Interior designers": ["interior_design"],
  "Doctors": ["doctor", "physician", "medical"],
  "Dentists": ["dentist", "dental"],
  "Private clinics": ["clinic", "medical"],
  "Hospitals": ["hospital"],
  "Physiotherapists": ["physical_therapy", "physiotherap"],
  "Vets": ["veterinary", "veterinarian"],
  "Pharmacies": ["pharmacy", "drugstore"],
  "Home care agencies": ["home_care", "home_health"],
  "Salons": ["beauty_salon", "hair_salon", "salon"],
  "Barbers": ["barber"],
  "Spas": ["spa", "massage"],
  "Gyms": ["gym", "fitness"],
  "Lawyers": ["lawyer", "attorney", "law_firm", "legal"],
  "Accountants": ["accountant", "accounting", "tax"],
  "Insurance agents": ["insurance"],
  "Consultants": ["consulting", "consultant"],
  "Recruiters": ["employment", "recruiting", "staffing"],
  "Schools": ["school"],
  "Daycares": ["daycare", "childcare", "kindergarten", "preschool"],
  "Tutors": ["tutoring", "tutor"],
  "Training centres": ["training", "education"],
  "Authors": ["writer", "author", "publisher"],
  "Photographers": ["photographer", "photography"],
  "Musicians": ["musician", "music"],
  "Event planners": ["event_planning", "event"],
  "Boutiques": ["boutique", "clothing"],
  "Jewellers": ["jewelry", "jewellery"],
  "Furniture shops": ["furniture"],
  "Online stores": ["e_commerce", "ecommerce", "online_store"],
  "Car dealers": ["car_dealer", "auto_dealer", "automotive"],
  "Mechanics": ["auto_repair", "mechanic", "car_repair"],
  "Churches": ["church", "place_of_worship"],
  "Charities": ["charity", "nonprofit", "non_profit"],
  "Fire protection companies": ["fire_protection"],
  "Commercial HVAC companies": ["hvac", "heating", "air_conditioning"],
  "Commercial plumbing companies": ["plumbing", "plumber"],
  "Commercial refrigeration companies": ["refrigeration"],
  "Backflow testing companies": ["backflow"],
};
const overtureCategoriesFor = (nicheLabel, ownNiche) =>
  ownNiche ? [normKey(ownNiche).replace(/ /g, "_")]
           : (OVERTURE_CATEGORIES[nicheLabel] || []);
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
  const startedAt = Date.now();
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
    const responseHeaders = {
      server: res.headers.get("Server") || "",
      poweredBy: res.headers.get("X-Powered-By") || "",
      generator: res.headers.get("X-Generator") || "",
    };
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
    return { ok: true, url: current, html,
             bytes: new TextEncoder().encode(html).length,
             responseMs: Date.now() - startedAt,
             headers: responseHeaders };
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
    return { south: lat - 0.18, north: lat + 0.18, west: lon - 0.18, east: lon + 0.18 };
  }
  // Keep the box city-sized so one Overpass request stays light.
  const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));
  const lat = Number(row.lat), lon = Number(row.lon);
  return {
    south: clamp(bb[0], lat - 0.18, lat), north: clamp(bb[1], lat, lat + 0.18),
    west: clamp(bb[2], lon - 0.18, lon), east: clamp(bb[3], lon, lon + 0.18),
  };
}

function overpassQuery(selectors, bbox, limit) {
  const box = `${bbox.south},${bbox.west},${bbox.north},${bbox.east}`;
  const parts = selectors.map((sel) => {
    const tags = Object.entries(sel)
      .map(([k, v]) => `["${k}"="${String(v).replace(/"/g, "")}"]`).join("");
    return `nwr${tags}(${box});`;
  });
  return `[out:json][timeout:15];(${parts.join("")});out center tags ${limit};`;
}

async function fetchBusinessesFromSource({ niche, ownNiche, city, country, limit }) {
  const bbox = await geocodeCity(city, country);
  let query;
  if (ownNiche) {
    const box = `${bbox.south},${bbox.west},${bbox.north},${bbox.east}`;
    const term = normKey(ownNiche).replace(/ /g, ".*").replace(/[^a-z0-9.*]/g, "");
    query = `[out:json][timeout:15];(` +
      `nwr["name"~"${term}",i](${box});` +
      `nwr["craft"~"${term}",i](${box});` +
      `nwr["shop"~"${term}",i](${box});` +
      `nwr["office"~"${term}",i](${box});` +
      `nwr["amenity"~"${term}",i](${box});` +
      `);out center tags ${limit};`;
  } else {
    query = overpassQuery(niche.selectors, bbox, limit);
  }
  // Public Overpass mirrors vary in speed; try each once, in order,
  // with the same query. Only fail if every mirror fails.
  const OVERPASS_ENDPOINTS = [
    "https://overpass.private.coffee/api/interpreter",
    "https://maps.mail.ru/osm/tools/overpass/api/interpreter",
    "https://overpass-api.de/api/interpreter",
  ];
  let data = null;
  for (const endpoint of OVERPASS_ENDPOINTS) {
    try {
      const res = await fetchWithTimeout(endpoint, {
        method: "POST",
        headers: {
          "User-Agent": SOURCE_UA,
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/json",
        },
        body: "data=" + encodeURIComponent(query),
      }, 18000);
      if (!res.ok) continue;
      const parsed = await res.json().catch(() => null);
      if (parsed && Array.isArray(parsed.elements)) { data = parsed; break; }
    } catch (err) {
      // Timeout or network error on this mirror: try the next one.
      continue;
    }
  }
  if (!data) throw new Error("source_failed");
  return data.elements.map((el) => {
    const t = el.tags || {};
    const website = cleanText(t.website || t["contact:website"] || t.url || "", 300);
    const email = cleanEmail(t.email || t["contact:email"] || "");
    const address = [
      [t["addr:housenumber"], t["addr:street"]].filter(Boolean).join(" "),
      t["addr:city"] || city, t["addr:postcode"],
    ].filter(Boolean).join(", ");
    return {
      source: "OpenStreetMap", sources: ["OpenStreetMap"],
      sourceId: `${el.type}/${el.id}`,
      postcode: cleanText(t["addr:postcode"] || "", 30),
      name: cleanText(t.name || t["name:en"] || "", 160),
      website: website && !/^https?:\/\//i.test(website) ? "https://" + website : website,
      email: validEmail(email) ? email : "",
      phone: cleanText(t.phone || t["contact:phone"] || "", 60),
      address: cleanText(address, 250),
      city: cleanText(t["addr:city"] || city, 120),
      brand: cleanText(t.brand || t.operator || "", 120),
      openingHours: cleanText(t.opening_hours || "", 160),
      street: cleanText([t["addr:housenumber"], t["addr:street"]]
        .filter(Boolean).join(" "), 160),
      cuisine: cleanText(t.cuisine || "", 120),
      speciality: cleanText(t["healthcare:speciality"] || t.speciality || "", 120),
      listingType: cleanText(t.amenity || t.shop || t.craft || t.office ||
        t.tourism || t.leisure || t.healthcare || "", 80),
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

const SOCIAL_NAMES = {
  "facebook.com": "Facebook", "instagram.com": "Instagram",
  "tiktok.com": "TikTok", "twitter.com": "X", "x.com": "X",
  "youtube.com": "YouTube", "linkedin.com": "LinkedIn",
};

function uniqueClean(values, maxItems, maxLen = 120) {
  const seen = new Set(), out = [];
  for (const value of values || []) {
    const text = cleanText(value, maxLen).replace(/\s+/g, " ").trim();
    const key = normKey(text);
    if (!text || !key || seen.has(key)) continue;
    seen.add(key); out.push(text);
    if (out.length >= maxItems) break;
  }
  return out;
}

function extractHeadings(html) {
  return uniqueClean([...String(html).matchAll(
    /<h[1-3][^>]*>([\s\S]*?)<\/h[1-3]>/gi)].map((m) => stripTags(m[1])), 10, 100);
}

function extractOfferings(pages, businessName = "") {
  const navWords = /^(home|about( us)?|contact( us)?|menu|services?|book( now)?|order( now)?|gallery|team|prices?|pricing|opening hours|find us|welcome|read more|learn more)$/i;
  const values = [];
  // List items are usually the real offerings/menu/services, so
  // they outrank headings (which often repeat the business name).
  for (const page of pages) {
    values.push(...[...String(page.html).matchAll(/<li[^>]*>([\s\S]*?)<\/li>/gi)]
      .map((m) => stripTags(m[1])));
  }
  for (const page of pages) {
    values.push(...extractHeadings(page.html));
    values.push(...[...String(page.html).matchAll(/<(?:strong|b)[^>]*>([\s\S]*?)<\/(?:strong|b)>/gi)]
      .map((m) => stripTags(m[1])));
  }
  return uniqueClean(values.filter((v) => {
    const text = cleanText(v, 90);
    return text.length >= 4 && text.length <= 80 && !navWords.test(text) &&
      normKey(text) !== normKey(businessName) &&
      !/^(our|the) (menu|services|story|team)$/i.test(text) &&
      !/@|https?:|www\.|copyright|privacy|cookie/i.test(text) &&
      text.split(/\s+/).length <= 9;
  }), 8, 80);
}

function extractOpeningHours(text) {
  const clean = String(text || "").replace(/\s+/g, " ");
  const match = clean.match(
    /\b(?:mon(?:day)?|tue(?:sday)?|wed(?:nesday)?|thu(?:rsday)?|fri(?:day)?|sat(?:urday)?|sun(?:day)?)(?:\s*(?:-|–|to)\s*(?:mon(?:day)?|tue(?:sday)?|wed(?:nesday)?|thu(?:rsday)?|fri(?:day)?|sat(?:urday)?|sun(?:day)?))?\s*:?\s*\d{1,2}(?::\d{2})?\s*(?:am|pm)?\s*(?:-|–|to)\s*\d{1,2}(?::\d{2})?\s*(?:am|pm)?/i) ||
    clean.match(/\bopen(?:ing hours)?\s*:?\s*\d{1,2}(?::\d{2})?\s*(?:am|pm)\s*(?:-|–|to)\s*\d{1,2}(?::\d{2})?\s*(?:am|pm)/i);
  return match ? cleanText(match[0], 100) : "";
}

function extractPhone(html, text) {
  const tel = String(html).match(/href=["']tel:([^"']+)["']/i);
  if (tel) return cleanText(decodeURIComponent(tel[1]), 60);
  const match = String(text || "").match(
    /(?:\+?\d[\d\s().-]{7,}\d)/);
  const phone = match ? cleanText(match[0], 60) : "";
  // Avoid treating years / prices / long ids as a phone number.
  return phone.replace(/\D/g, "").length >= 9 ? phone : "";
}

function pageTypeFor(urlText, linkText = "") {
  const hay = (urlText + " " + linkText).toLowerCase();
  if (/contact|find-us|visit/.test(hay)) return "contact";
  if (/menu|food|drink/.test(hay)) return "menu";
  if (/service|treatment|class|course|what-we-do/.test(hay)) return "services";
  if (/about|our-story|who-we-are/.test(hay)) return "about";
  if (/book|reserve|appointment|order/.test(hay)) return "booking";
  if (/price|pricing|fees/.test(hay)) return "pricing";
  if (/team|gallery|portfolio|work/.test(hay)) return "proof";
  return "page";
}

// Compact, proven-only signals. Absence is always phrased as
// "not found on pages checked" in the UI/draft facts — never as a
// claim that the business definitely lacks the thing everywhere.
function buildResearchSignals(candidate, checks) {
  const socialPresent = uniqueClean(checks.socialLinks || [], 8, 40);
  const allSocial = [...new Set(Object.values(SOCIAL_NAMES))];
  const offerings = uniqueClean([
    ...(checks.offerings || []),
    candidate.cuisine ? candidate.cuisine.replace(/;/g, ", ") + " food" : "",
    candidate.speciality || "",
  ], 8, 80);
  const street = candidate.street ||
    String(candidate.address || "").split(",")[0].trim();
  const signals = {
    pages_checked: checks.pagesChecked || [],
    page_types: checks.pageTypes || [],
    title: checks.title || "",
    description: checks.description || "",
    headings: checks.headings || [],
    offerings,
    location: {
      address: candidate.address || "",
      street: street || "",
      city: candidate.city || "",
    },
    opening_hours: checks.openingHours || candidate.openingHours || "",
    opening_hours_source: checks.openingHours ? "website"
      : candidate.openingHours ? "open-data listing" : "",
    phone: checks.phoneFound || candidate.phone || "",
    phone_present: !!(checks.phoneFound || candidate.phone),
    phone_source: checks.phoneFound ? "website"
      : candidate.phone ? "open-data listing" : "",
    social_present: socialPresent,
    social_not_found: checks.websiteOpens
      ? allSocial.filter((name) => !socialPresent.includes(name)) : [],
    booking_present: !!checks.hasBooking,
    contact_form_present: !!checks.hasContactForm,
    public_email_present: !!(checks.emailFound || candidate.email),
    copyright_year: checks.copyrightYear || null,
    website_opens: !!checks.websiteOpens,
    phone_friendly: checks.phoneFriendly,
    snippets: checks.snippets || [],
    sources: candidate.sources || (candidate.source ? [candidate.source] : []),
    categories: candidate.categories || [],
    register: candidate.register || null,
    tech: checks.tech || null,
    email_mx: checks.emailMx || candidate.emailMx || null,
  };
  signals.noticed = noticedFromSignals(signals, candidate);
  return signals;
}

function noticedFromSignals(signals, candidate = {}) {
  const s = signals || {};
  const out = [];
  if (s.offerings && s.offerings.length) {
    out.push("Mentions: " + s.offerings.slice(0, 4).join(", ") + ".");
  }
  if (s.headings && s.headings.length) {
    const heading = s.headings.find((h) =>
      normKey(h) !== normKey(candidate.name || ""));
    if (heading) out.push("Website heading: “" + heading + "”.");
  }
  if (s.location && (s.location.street || s.location.city)) {
    out.push("Location found: " +
      [s.location.street, s.location.city].filter(Boolean).join(", ") + ".");
  }
  if (s.opening_hours) out.push("Opening hours found: " + s.opening_hours + ".");
  if (s.phone_present) out.push("A phone number is shown (" +
    (s.phone_source || "found") + ").");
  if (s.social_present && s.social_present.length) {
    out.push("Social links found: " + s.social_present.join(", ") + ".");
  } else if (s.website_opens) {
    out.push("Social links not found on pages checked.");
  }
  if (s.website_opens) {
    out.push(s.booking_present
      ? "A booking/order path was found on pages checked."
      : "Booking/order path not found on pages checked.");
    out.push(s.contact_form_present || s.public_email_present
      ? "A contact form or public email was found."
      : "Contact form/public email not found on pages checked.");
    if (s.phone_friendly === false) {
      out.push("Homepage is not set up for phones (no mobile viewport).");
    }
    if (s.copyright_year) out.push("Newest copyright year found: " + s.copyright_year + ".");
  } else if (candidate.website) {
    out.push("Listed website did not open when checked.");
  } else {
    out.push("No website was listed in the open data checked.");
  }
  if (s.register && s.register.rating) {
    out.push("Food hygiene rating " + s.register.rating + "/5" +
      (s.register.rating_date ? " (rated " + s.register.rating_date + ")" : "") +
      (s.register.local_authority
        ? ", " + s.register.local_authority + " council" : "") +
      " — Food Standards Agency register.");
  }
  if (s.tech) {
    if (s.tech.platform_hints && s.tech.platform_hints.length) {
      out.push("Website platform hint: " + s.tech.platform_hints.join(", ") + ".");
    }
    out.push(s.tech.https
      ? "Website uses HTTPS."
      : "Website checked without HTTPS.");
    if (s.tech.page_weight_kb) {
      out.push("Homepage weight measured: about " + s.tech.page_weight_kb + " KB" +
        (s.tech.response_ms ? ", answered in " + s.tech.response_ms + " ms" : "") + ".");
    }
    if (s.tech.analytics && s.tech.analytics.length) {
      out.push("Analytics found: " + s.tech.analytics.join(", ") + ".");
    }
    out.push(s.tech.schema_local_business
      ? "Local-business schema markup found."
      : "Local-business schema markup not found on pages checked.");
  }
  if (s.email_mx && s.email_mx.checked) {
    out.push(s.email_mx.has_mx
      ? "Email domain accepts mail (MX record found for " + s.email_mx.domain + ")."
      : "No MX record found for email domain " + s.email_mx.domain +
        " — mail to it may bounce.");
  }
  if (s.sources && s.sources.length) {
    out.push("Found in: " + s.sources.join(" + ") + ".");
  }
  if (s.pages_checked && s.pages_checked.length) {
    out.push("Pages checked: " + s.pages_checked.length + ".");
  }
  return uniqueClean(out, 18, 220);
}

function parseSignals(value, candidate = {}, checks = null) {
  let signals = value;
  if (typeof value === "string") {
    try { signals = JSON.parse(value || "{}"); } catch { signals = {}; }
  }
  if (!signals || typeof signals !== "object" || !Object.keys(signals).length) {
    if (checks) return buildResearchSignals(candidate, checks);
    signals = {};
  }
  if (!Array.isArray(signals.noticed) || !signals.noticed.length) {
    signals.noticed = noticedFromSignals(signals, candidate);
  }
  return signals;
}

// Website tech signals from fetched HTML/headers only. Platform
// hints are labelled as hints; page weight/time are what this
// check actually measured, not a lab speed score.
function techSignalsFromPage(home, allHtml) {
  const html = String(allHtml || (home && home.html) || "");
  const lower = html.toLowerCase();
  const headers = (home && home.headers) || {};
  const headerText = [headers.server, headers.poweredBy, headers.generator]
    .join(" ").toLowerCase();
  const platforms = [
    ["WordPress", /wp-content|wp-includes|wordpress/.test(lower) ||
      headerText.includes("wordpress")],
    ["Wix", /wix\.com|wixstatic|_wix/.test(lower)],
    ["Shopify", /cdn\.shopify|shopify/.test(lower) ||
      headerText.includes("shopify")],
    ["Squarespace", /squarespace/.test(lower)],
    ["Webflow", /webflow/.test(lower)],
  ].filter(([, hit]) => hit).map(([name]) => name);
  const analytics = [
    ["Google Analytics", /googletagmanager|google-analytics|gtag\(/.test(lower)],
    ["Meta Pixel", /connect\.facebook\.net|fbq\(/.test(lower)],
    ["Hotjar", /hotjar/.test(lower)],
  ].filter(([, hit]) => hit).map(([name]) => name);
  return {
    https: !!(home && /^https:/i.test(home.url || "")),
    final_url: (home && home.url) || "",
    page_weight_kb: home && home.bytes
      ? Math.round(home.bytes / 1024) : null,
    response_ms: home && Number.isFinite(home.responseMs)
      ? home.responseMs : null,
    platform_hints: platforms,
    analytics,
    schema_local_business:
      /"@type"\s*:\s*"(LocalBusiness|Restaurant|Store|Organization)"/i.test(html) ||
      /schema\.org\/(LocalBusiness|Restaurant)/i.test(html),
  };
}

// Email domain MX check via Cloudflare DNS-over-HTTPS. Proves the
// domain accepts mail routing only — never that a mailbox exists.
async function emailMxSignal(email) {
  const domain = String(email || "").split("@")[1] || "";
  if (!domain) return null;
  try {
    const res = await fetchWithTimeout(
      "https://cloudflare-dns.com/dns-query?name=" +
        encodeURIComponent(domain) + "&type=MX",
      { headers: { Accept: "application/dns-json" } }, 5000);
    if (!res.ok) return { domain, checked: false, has_mx: null };
    const data = await res.json().catch(() => null);
    const answers = data && Array.isArray(data.Answer) ? data.Answer : [];
    const mx = answers.filter((a) => a.type === 15)
      .map((a) => cleanText(a.data, 120)).filter(Boolean);
    return { domain, checked: true, has_mx: mx.length > 0,
             mx: mx.slice(0, 3) };
  } catch {
    return { domain, checked: false, has_mx: null };
  }
}

async function researchWebsite(candidate) {
  const checks = {
    hasWebsite: !!candidate.website, websiteOpens: false,
    websiteBlocked: false, phoneFriendly: null, hasContactForm: false,
    hasSocial: false, hasBooking: false, copyrightYear: null,
    title: "", description: "", emailFound: null, pagesChecked: [],
    pageTypes: [], headings: [], offerings: [], snippets: [],
    socialLinks: [], phoneFound: "", openingHours: "", tech: null,
  };
  if (!candidate.website) {
    checks.signals = buildResearchSignals(candidate, checks);
    return checks;
  }
  const home = await fetchPublicPage(candidate.website);
  checks.pagesChecked.push(candidate.website);
  if (!home.ok) {
    checks.websiteBlocked = !!home.blocked;
    checks.signals = buildResearchSignals(candidate, checks);
    return checks;
  }
  checks.websiteOpens = true;
  checks.pageTypes.push("home");
  const pages = [{ ...home, type: "home" }];
  // Follow a few useful same-site pages: contact, menu, services,
  // about, booking/pricing/proof. Capped for Worker time; every
  // hop still goes through the SSRF-guarded fetcher.
  const linkScore = (type) => ({
    contact: 100, menu: 92, services: 88, about: 82,
    booking: 74, pricing: 64, proof: 54, page: 0,
  }[type] || 0);
  const seen = new Set([home.url]);
  const links = [...home.html.matchAll(
    /<a[^>]+href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi)]
    .map((m) => {
      try {
        const url = new URL(m[1], home.url).toString();
        const text = stripTags(m[2]);
        return { url, text, type: pageTypeFor(url, text) };
      } catch { return null; }
    })
    .filter((link) => link && linkScore(link.type) > 0 &&
      domainOf(link.url) === domainOf(home.url) && !seen.has(link.url))
    .sort((a, b) => linkScore(b.type) - linkScore(a.type));
  const chosen = [];
  const chosenTypes = new Set();
  for (const link of links) {
    if (seen.has(link.url)) continue;
    // Prefer one page per type, then fill remaining slots.
    if (chosenTypes.has(link.type) && chosen.length < 3) continue;
    seen.add(link.url); chosenTypes.add(link.type); chosen.push(link);
    if (chosen.length >= 4) break;
  }
  const extraPages = await Promise.all(chosen.map(async (link) => {
    checks.pagesChecked.push(link.url);
    const page = await fetchPublicPage(link.url);
    return page.ok ? { ...page, type: link.type } : null;
  }));
  for (const page of extraPages) {
    if (!page) continue;
    pages.push(page);
    checks.pageTypes.push(page.type);
  }
  const allHtml = pages.map((p) => p.html).join("\n");
  const allText = stripTags(allHtml);
  checks.title = pageTitle(home.html);
  checks.description = pageDescription(home.html);
  checks.headings = uniqueClean(
    pages.flatMap((p) => extractHeadings(p.html)), 10, 100);
  checks.offerings = extractOfferings(pages, candidate.name);
  checks.snippets = uniqueClean([
    checks.description,
    ...checks.headings,
    ...allText.split(/(?<=[.!?])\s+/).filter((sentence) =>
      sentence.length >= 35 && sentence.length <= 180 &&
      /(serve|offer|special|fresh|local|family|book|order|class|treatment|repair|quote|care|learn|shop|menu)/i.test(sentence)),
  ], 6, 180);
  checks.phoneFriendly =
    /<meta[^>]+name=["']viewport["']/i.test(home.html);
  checks.hasContactForm = /<form[\s>]/i.test(allHtml);
  checks.socialLinks = uniqueClean(SOCIAL_HOSTS
    .filter((h) => allHtml.toLowerCase().includes(h))
    .map((h) => SOCIAL_NAMES[h]), 8, 40);
  checks.hasSocial = checks.socialLinks.length > 0;
  checks.hasBooking = BOOKING_WORDS.test(allText) ||
    /(calendly|opentable|resy|booksy|fresha|treatwell|mindbody)/i.test(allHtml);
  checks.phoneFound = extractPhone(allHtml, allText);
  checks.openingHours = extractOpeningHours(allText);
  const years = [...allText.matchAll(
    /(?:©|copyright)\s*(?:\d{4}\s*[-–]\s*)?(\d{4})/gi)]
    .map((m) => Number(m[1])).filter((y) => y >= 1990 && y <= 2100);
  checks.copyrightYear = years.length ? Math.max(...years) : null;
  for (const page of pages) {
    const found = extractEmail(page.html, page.url);
    if (found) { checks.emailFound = found; break; }
  }
  checks.tech = techSignalsFromPage(home, allHtml);
  checks.signals = buildResearchSignals(candidate, checks);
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

function hashCode(text) {
  let h = 0;
  const value = String(text || "");
  for (let i = 0; i < value.length; i++) h = (h * 31 + value.charCodeAt(i)) | 0;
  return Math.abs(h);
}

const OPT_OUT = 'Not interested? Reply "no thanks" and I won\'t write again.';

function signOff(user, settings) {
  const first = String(user.name || "").trim().split(/\s+/)[0] || "there";
  const lines = ["Thanks for reading,", first,
    (settings && settings.business_name) || "Resultora"];
  if (settings && settings.business_address) lines.push(settings.business_address);
  lines.push("", OPT_OUT);
  return lines.join("\n");
}

// ---------- niche-agent knowledge + draft engine v2 ----------
//
// The agent thinks like a careful cold-outreach writer for one
// niche at a time: how the business makes money, where enquiries
// leak, what the owner cares about, and the smallest believable
// next step. It may use ONLY proven signals. A strong draft opens
// with a specific observation, names one proven gap, frames the
// possible cost in that niche's money language with "may", and
// ends with one low-friction question. No hype, no invented proof.

const NICHE_KNOWLEDGE = {
  "Food and hospitality": {
    money: "covers, table bookings, takeaway orders, functions and repeat local guests",
    leak: "hungry people decide fast on phones; if menus, booking or ordering are hard to find, they choose the next place",
    cares: "full tables at quiet times, fewer empty seats, and not paying commission on every order",
    offer: "a free one-page check showing where phone visitors may drop off before booking or ordering",
    use: ["table", "booking", "menu", "guests", "orders", "quiet nights"],
    avoid: ["footfall", "synergy", "leverage", "brand journey"],
    enquiry: "table bookings and orders",
    ctas: [
      "Want me to send the one-page check for {name}?",
      "Shall I show you the one phone fix I would make first?",
      "Would a short sample booking page help you judge it?",
    ],
    subjects: ["{name} phone bookings?", "Your {signal} page", "{city} diners on phones"],
  },
  "Property and home": {
    money: "quote requests, booked jobs, repeat work and referrals from nearby homes",
    leak: "people with an urgent job search on phones and call the first trusted firm that makes contact easy",
    cares: "good local jobs, fewer time-wasting calls, and a diary filled with work worth doing",
    offer: "a free one-page check of how a homeowner gets from search to a quote request",
    use: ["quote", "job", "homeowner", "local", "call-out", "diary"],
    avoid: ["pipeline", "disrupt", "growth hack", "leverage"],
    enquiry: "quote requests and booked jobs",
    ctas: [
      "Want me to send the one-page check for {name}?",
      "Shall I show you where a quote request may be leaking?",
      "Would a sample quote page help you judge it?",
    ],
    subjects: ["{name} quote requests?", "Your {signal} enquiries", "{city} jobs on phones"],
  },
  "Health": {
    money: "appointments, treatment plans, repeat visits and trusted referrals",
    leak: "worried patients compare trust and ease of booking; friction or an old-looking site can send them elsewhere",
    cares: "filled appointment books, calm patients, and fewer missed or late-cancelled slots",
    offer: "a free one-page check of the path from search to a booked appointment",
    use: ["appointment", "patients", "booking", "trust", "care"],
    avoid: ["patients are suffering", "guaranteed bookings", "medical claims"],
    enquiry: "appointments",
    ctas: [
      "Want me to send the one-page check for {name}?",
      "Shall I show you the one booking fix I would make first?",
      "Would a short sample appointment page help?",
    ],
    subjects: ["{name} appointments?", "Your {signal} booking path", "{city} patients on phones"],
  },
  "Beauty and fitness": {
    money: "booked chairs, classes, memberships, packages and repeat clients",
    leak: "clients book in the moment on phones; if prices, times or booking are unclear, another salon or gym wins",
    cares: "full chairs and classes, fewer no-shows, and regulars who rebook without chasing",
    offer: "a free one-page check showing where phone clients may stop before booking",
    use: ["chair", "class", "clients", "rebook", "appointments"],
    avoid: ["glow-up guarantees", "viral", "influencer", "hustle"],
    enquiry: "bookings and rebookings",
    ctas: [
      "Want me to send the one-page check for {name}?",
      "Shall I show you the one booking fix I would make first?",
      "Would a sample booking page help you judge it?",
    ],
    subjects: ["{name} bookings?", "Your {signal} clients", "{city} clients on phones"],
  },
  "Professional": {
    money: "qualified enquiries, consultations, retainers and referrals",
    leak: "serious buyers check credibility first; weak contact paths lose the few enquiries worth having",
    cares: "the right clients, trust, and less time on poor-fit enquiries",
    offer: "a free one-page check of how a serious buyer moves from first look to enquiry",
    use: ["enquiry", "consultation", "clients", "trust", "clear next step"],
    avoid: ["thought leadership", "synergy", "disrupt", "10x"],
    enquiry: "qualified enquiries",
    ctas: [
      "Want me to send the one-page check for {name}?",
      "Shall I show you where a good enquiry may be leaking?",
      "Would a short sample enquiry page help?",
    ],
    subjects: ["{name} enquiries?", "Your {signal} first impression", "{city} clients checking you"],
  },
  "Education": {
    money: "enrolments, trial lessons, term fees and parent referrals",
    leak: "parents compare safety, clarity and ease of asking; unclear pages lose enquiries before a visit",
    cares: "full classes, confident parents, and enquiries that turn into visits",
    offer: "a free one-page check of the parent journey from search to enquiry",
    use: ["parents", "classes", "enquiries", "visits", "places"],
    avoid: ["guaranteed grades", "pressure tactics", "funnel"],
    enquiry: "parent enquiries and enrolments",
    ctas: [
      "Want me to send the one-page check for {name}?",
      "Shall I show you where a parent enquiry may stop?",
      "Would a sample enquiry page help you judge it?",
    ],
    subjects: ["{name} parent enquiries?", "Your {signal} places", "{city} parents on phones"],
  },
  "Creative": {
    money: "booked dates, commissions, ticket or book sales, and repeat clients",
    leak: "buyers need to see the work and ask fast; if examples or contact paths are buried, the date goes elsewhere",
    cares: "the right bookings, being judged on the work, and fewer vague enquiries",
    offer: "a free one-page check showing how a buyer moves from your work to an enquiry",
    use: ["bookings", "dates", "work", "enquiries", "sample"],
    avoid: ["viral", "exposure", "personal brand guru"],
    enquiry: "booked dates and commissions",
    ctas: [
      "Want me to send the one-page check for {name}?",
      "Shall I show you the one enquiry fix I would make first?",
      "Would a short sample page help you judge it?",
    ],
    subjects: ["{name} bookings?", "Your {signal} enquiries", "{city} buyers checking work"],
  },
  "Shops and auto": {
    money: "sales, test drives, repair bookings, repeat customers and higher basket value",
    leak: "shoppers check stock, trust and contact options on phones; friction sends them to a competitor or marketplace",
    cares: "sales without heavy fees, repeat local customers, and enquiries that are ready to buy",
    offer: "a free one-page check of how a phone shopper gets from looking to buying or booking",
    use: ["customers", "sales", "stock", "booking", "repeat buyers"],
    avoid: ["footfall", "omnichannel", "synergy", "flash-sale hype"],
    enquiry: "sales and bookings",
    ctas: [
      "Want me to send the one-page check for {name}?",
      "Shall I show you where a phone buyer may drop off?",
      "Would a short sample product page help?",
    ],
    subjects: ["{name} phone buyers?", "Your {signal} sales path", "{city} shoppers on phones"],
  },
  "Community": {
    money: "visitors, members, donations, volunteers and people finding help or a welcome",
    leak: "people look quietly online first; unclear times, giving or contact paths can stop a first step",
    cares: "welcome, trust, clear information, and support that is easy to give",
    offer: "a free one-page check of how a first-time visitor finds times, contact or giving options",
    use: ["visitors", "welcome", "giving", "community", "clear times"],
    avoid: ["sales funnel", "conversion pressure", "guilt language"],
    enquiry: "visitors, donations and volunteers",
    ctas: [
      "Want me to send the one-page check for {name}?",
      "Shall I show you the one visitor fix I would make first?",
      "Would a short sample visitor page help?",
    ],
    subjects: ["{name} first visits?", "Your {signal} welcome path", "{city} visitors on phones"],
  },
  "Commercial services": {
    money: "compliance contracts, repeat inspections, urgent call-outs and facility-manager trust",
    leak: "facility buyers need proof, clarity and fast contact; weak pages lose contract enquiries to better-presented rivals",
    cares: "contract work, repeat testing dates, and enquiries from serious sites",
    offer: "a free one-page check of how a facility buyer moves from search to a quote or retest request",
    use: ["contracts", "compliance", "retest", "facility", "quote"],
    avoid: ["fear tactics", "guaranteed compliance", "synergy"],
    enquiry: "contract and retest enquiries",
    ctas: [
      "Want me to send the one-page check for {name}?",
      "Shall I show you where a contract enquiry may leak?",
      "Would a sample quote page help you judge it?",
    ],
    subjects: ["{name} contract enquiries?", "Your {signal} quote path", "{city} facilities checking suppliers"],
  },
};

const PROBLEM_ANGLES = {
  no_website: {
    observation: "there is no website in the listing I checked",
    money: "people who want to check you before they call may choose a rival they can see first",
    fix: "one simple page with what you offer, where you are, and how to enquire",
  },
  website_down: {
    observation: "the listed website did not open when I checked",
    money: "a dead page can turn ready buyers away before they ever reach you",
    fix: "repair the page and make the contact path obvious",
  },
  not_phone_friendly: {
    observation: "the homepage is not set up for phones, so it stays tiny on a mobile screen",
    money: "phone visitors may leave before they book, call or ask",
    fix: "make the first phone screen clear, readable and tappable",
  },
  no_contact_way: {
    observation: "I could not find a contact form or public email on the pages checked",
    money: "after-hours questions may never reach you",
    fix: "add one simple enquiry path and reply to it fast",
  },
  no_booking: {
    observation: "I could not find a booking or order path on the pages checked",
    money: "people ready at night or on weekends may book elsewhere",
    fix: "let customers start a booking online, then confirm personally",
  },
  outdated: {
    observation: "the site still shows an old copyright year",
    money: "visitors may wonder if you are still open or taking work",
    fix: "refresh the proof, dates and contact details people check first",
  },
  no_social: {
    observation: "I could not find social links on the pages checked",
    money: "happy customers may have no easy way to follow, share or return",
    fix: "connect the places customers already use to the website",
  },
  general: {
    observation: "",
    money: "the leak is unknown, so the honest move is to ask",
    fix: "find the one step where enquiries slow down",
  },
};

const DRAFT_ANGLES = ["observation", "money_leak", "helpful"];
const ANGLE_LABELS = {
  observation: "Observation-led",
  money_leak: "Money-leak",
  helpful: "Helpful-question",
  shorter: "Shorter",
  auto: "Auto",
};

function nicheGroupFor(b) {
  if (b.nicheGroup && NICHE_KNOWLEDGE[b.nicheGroup]) return b.nicheGroup;
  const known = nicheByName(b.nicheLabel || b.niche);
  if (known) return known.group;
  const hay = normKey((b.nicheLabel || b.niche || "") + " " +
    ((b.signals && b.signals.offerings) || []).join(" "));
  const rules = [
    ["Food and hospitality", /restaurant|cafe|bakery|cater|hotel|food|menu|bar|pub/],
    ["Property and home", /plumb|electric|roof|build|clean|garden|estate|property|interior/],
    ["Health", /doctor|dent|clinic|physio|vet|pharmacy|care|health/],
    ["Beauty and fitness", /salon|barber|spa|gym|beauty|fitness|hair/],
    ["Professional", /law|account|insurance|consult|recruit|legal|tax/],
    ["Education", /school|daycare|tutor|training|course|class/],
    ["Creative", /author|photo|music|event|wedding|design/],
    ["Shops and auto", /shop|boutique|jewel|furniture|store|car|mechanic/],
    ["Community", /church|charity|community|donation/],
    ["Commercial services", /fire|hvac|refrigeration|backflow|commercial|compliance/],
  ];
  const hit = rules.find(([, re]) => re.test(hay));
  return hit ? hit[0] : "Professional";
}

function knowledgeFor(b) {
  return NICHE_KNOWLEDGE[nicheGroupFor(b)] || NICHE_KNOWLEDGE.Professional;
}

function draftSignals(b) {
  if (b.signals) return parseSignals(b.signals, b);
  return parseSignals({}, {
    name: b.name, city: b.city, address: b.address || "",
    phone: b.phone || "", website: b.website || "",
  }, {
    pagesChecked: [], pageTypes: [], title: b.websiteTitle || "",
    description: b.websiteDescription || "", headings: [],
    offerings: b.offerings || [], snippets: [],
    socialLinks: [], hasBooking: false, hasContactForm: false,
    emailFound: null, copyrightYear: b.copyrightYear || null,
    websiteOpens: !!b.websiteTitle, phoneFriendly: null,
    phoneFound: "", openingHours: b.openingHours || "",
  });
}

function specificSignal(b, signals) {
  const offering = (signals.offerings || []).find((v) =>
    normKey(v) !== normKey(b.name) && v.length >= 4);
  if (offering) return { text: offering, kind: "offering" };
  const heading = (signals.headings || []).find((v) =>
    normKey(v) !== normKey(b.name) && v.length >= 4);
  if (heading) return { text: heading, kind: "heading" };
  if (signals.location && signals.location.street) {
    return { text: signals.location.street, kind: "street" };
  }
  if (signals.opening_hours) return { text: signals.opening_hours, kind: "hours" };
  if (b.websiteDescription) {
    return { text: cleanText(b.websiteDescription, 80), kind: "description" };
  }
  if (b.websiteTitle && normKey(b.websiteTitle) !== normKey(b.name)) {
    return { text: b.websiteTitle, kind: "title" };
  }
  return { text: b.city || b.nicheLabel || "your area", kind: "city" };
}

function fillTemplate(text, b, signal) {
  return String(text || "")
    .replaceAll("{name}", b.name || "your business")
    .replaceAll("{city}", b.city || "your city")
    .replaceAll("{signal}", signal ? signal.text : (b.city || "website"));
}

function subjectVariants(b, signals, knowledge) {
  const signal = specificSignal(b, signals);
  const shortSignal = signal.text.split(/\s+/).slice(0, 3).join(" ");
  const raw = [
    ...knowledge.subjects.map((t) => fillTemplate(t, b, { text: shortSignal })),
    `${b.name}: ${knowledge.enquiry.split(" and ")[0]}?`,
    signal.kind === "street" ? `${signal.text} enquiries?` : "",
    signal.kind === "offering" ? `Your ${shortSignal} page?` : "",
    `${b.city} ${knowledge.enquiry.split(" and ")[0]}?`,
  ];
  return uniqueClean(raw.map((s) => s.replace(/\s+/g, " ").trim()), 8, 90)
    .filter((s) => s.split(/\s+/).length <= 7 &&
      !/^a quick question for/i.test(s));
}

const SPAM_WORDS = ["free!!!", "act now", "limited time", "guaranteed",
  "risk-free", "winner", "cash bonus", "buy now", "urgent!!!",
  "100%", "double your", "secret", "miracle"];
const HYPE_WORDS = ["amazing", "incredible", "best in town", "world-class",
  "game-changer", "revolutionary", "customers love", "everyone loves",
  "award-winning", "top-rated", "busy", "popular"];
const JARGON_WORDS = ["leverage", "synergy", "disrupt", "funnel",
  "conversion rate", "omnichannel", "thought leadership", "growth hack"];

function wordCount(text) {
  return String(text || "").trim().split(/\s+/).filter(Boolean).length;
}

function signalTokens(b, signals) {
  const values = [
    b.name, b.city, b.nicheLabel, signals.title, signals.description,
    ...(signals.offerings || []), ...(signals.headings || []),
    signals.location && signals.location.street,
    signals.opening_hours,
    signals.register && signals.register.rating
      ? "hygiene rating " + signals.register.rating : "",
    signals.register && signals.register.local_authority,
    signals.tech && (signals.tech.platform_hints || []).join(" "),
    ...(signals.social_present || []),
  ].filter(Boolean);
  return uniqueClean(values.flatMap((v) =>
    normKey(v).split(" ").filter((t) => t.length > 3)), 80, 40);
}

function validateDraftVariant(variant, b, signals, options = {}) {
  const errors = [];
  const subject = cleanText(variant && variant.subject, 160);
  const body = String((variant && variant.body) || "").trim();
  const words = wordCount(body);
  const minWords = options.minWords || 50;
  const maxWords = options.maxWords || 110;
  if (!subject || subject.split(/\s+/).length > 7) errors.push("subject");
  if (/^a quick question for/i.test(subject)) errors.push("generic_subject");
  if (words < minWords || words > maxWords) errors.push("word_count");
  if ((body.match(/\?/g) || []).length !== 1) errors.push("one_question");
  if (/https?:\/\/|www\.|\b[a-z0-9-]+\.(com|co\.uk|org|net)\b/i.test(body)) {
    errors.push("link");
  }
  if (/[$£€]\s?\d|\b\d+\s?(usd|gbp|eur|dollars|pounds)\b/i.test(body)) {
    errors.push("price");
  }
  const lower = body.toLowerCase();
  if (/guarantee|guaranteed|promise you|will double|will triple|risk-free/.test(lower)) {
    errors.push("guarantee");
  }
  if (HYPE_WORDS.some((w) => lower.includes(w))) errors.push("false_praise");
  if (JARGON_WORDS.some((w) => lower.includes(w))) errors.push("jargon");
  if (!normKey(body).includes(normKey(b.name).split(" ")[0] || "")) {
    errors.push("business_name");
  }
  const tokens = signalTokens(b, signals)
    .filter((t) => !normKey(b.name).includes(t));
  if (!tokens.some((t) => normKey(body).includes(t)) &&
      !normKey(body).includes(normKey(b.city || ""))) {
    errors.push("specific_signal");
  }
  const subjectTokens = [...signalTokens(b, signals),
    ...normKey(knowledgeFor(b).enquiry).split(" ")];
  if (!subjectTokens.some((t) => t.length > 3 && normKey(subject).includes(t))) {
    errors.push("subject_personalization");
  }
  // Numbers must come from proven facts (copyright year / hours).
  const factText = normKey(JSON.stringify(signals) + " " +
    (b.problemProof || "") + " " + (b.copyrightYear || ""));
  for (const n of body.match(/\b\d{2,}\b/g) || []) {
    if (!factText.includes(n)) { errors.push("invented_number"); break; }
  }
  if (b.label === "General" &&
      /(i noticed|i found|you have no|you do not have|your website is|not set up for phones|did not open|no website|no booking|no social|old copyright)/i.test(body)) {
    errors.push("general_claim");
  }
  if (b.label === "True detail") {
    const problemWords = {
      no_website: /no website|could not find a website|website in the listing/,
      website_down: /did not open|does not open|dead page|not loading/,
      not_phone_friendly: /phone|mobile|tiny/,
      no_contact_way: /contact form|public email|quick question|after-hours/,
      no_booking: /booking|order|reserve|appointment/,
      outdated: /copyright|old-looking|still open|outdated/,
      no_social: /social|follow|share/,
    }[b.problemId];
    if (problemWords && !problemWords.test(lower)) errors.push("problem_missing");
  }
  const sentences = body.split(/[.!?]+/).map((x) => x.trim()).filter(Boolean);
  const avg = sentences.length ? words / sentences.length : words;
  if (avg > 24) errors.push("hard_to_read");
  return { ok: errors.length === 0, errors, words };
}

function scoreDraftVariant(variant, b, signals) {
  const subject = String(variant.subject || "");
  const body = String(variant.body || "");
  const lower = body.toLowerCase();
  const tokens = signalTokens(b, signals)
    .filter((t) => !normKey(b.name).includes(t));
  const signalHits = tokens.filter((t) => normKey(body).includes(t)).length;
  const personalization = Math.min(28,
    8 + signalHits * 6 +
    (normKey(body).includes(normKey(b.city || "")) ? 5 : 0) +
    ((signals.offerings || []).some((o) =>
      normKey(body).includes(normKey(o).split(" ")[0])) ? 7 : 0));
  const curiosity = Math.min(20,
    (/one (thing|leak|fix|gap|question)/i.test(body) ? 8 : 3) +
    (/may|might|could/.test(lower) ? 5 : 0) +
    (/^p\.?s\.?/im.test(body) ? 4 : 0) +
    (subject.includes("?") ? 3 : 0));
  const words = wordCount(body);
  const sentences = body.split(/[.!?]+/).filter((x) => x.trim()).length || 1;
  const clarity = Math.max(0, Math.min(20,
    20 - Math.max(0, words - 95) / 3 -
    Math.max(0, words / sentences - 18) -
    JARGON_WORDS.filter((w) => lower.includes(w)).length * 5));
  const cta = Math.min(15,
    ((body.match(/\?/g) || []).length === 1 ? 7 : 0) +
    (/want me|shall i|would .* help|send .*check|show you/i.test(body) ? 8 : 3));
  const credibility = Math.max(0, Math.min(15,
    15 - HYPE_WORDS.filter((w) => lower.includes(w)).length * 5 -
    (/guarantee|promise|double your/i.test(body) ? 10 : 0) +
    (/may|might|not found on pages checked/i.test(body) ? 2 : 0) - 2));
  const spamPenalty = SPAM_WORDS.filter((w) =>
    (subject + " " + body).toLowerCase().includes(w)).length * 8 +
    ((subject.match(/!/g) || []).length > 1 ? 6 : 0) +
    (subject === subject.toUpperCase() && /[A-Z]/.test(subject) ? 8 : 0);
  const breakdown = {
    personalization: Math.round(personalization),
    curiosity: Math.round(curiosity),
    clarity: Math.round(clarity),
    low_friction_cta: Math.round(cta),
    credibility: Math.round(credibility),
    spam_penalty: spamPenalty,
  };
  const score = Math.max(0, Math.min(100,
    breakdown.personalization + breakdown.curiosity + breakdown.clarity +
    breakdown.low_friction_cta + breakdown.credibility - spamPenalty));
  const notes = [];
  if (breakdown.personalization >= 22) notes.push("Opens with a specific proven detail, so it does not read like a mass email.");
  else notes.push("Personal detail is present, but a stronger offering/location hook could lift it.");
  if (breakdown.curiosity >= 14) notes.push("One clear gap creates an open loop without hype.");
  if (breakdown.low_friction_cta >= 13) notes.push("Ends with one easy yes/no next step.");
  if (breakdown.clarity >= 16) notes.push("Short, plain English and easy to scan on a phone.");
  if (spamPenalty) notes.push("Spam-trigger wording reduced the score.");
  return { score, breakdown, notes: notes.join(" ") };
}

function finalizeVariants(rawVariants, b, user, settings, signals, requestedAngle) {
  const seen = new Set();
  const variants = [];
  for (const raw of rawVariants || []) {
    const angle = DRAFT_ANGLES.includes(raw.angle) ? raw.angle
      : requestedAngle === "shorter" ? "observation" : "observation";
    const core = String(raw.body || "").trim()
      .replace(/\n\nThanks for reading,[\s\S]*$/i, "").trim();
    const candidate = {
      angle,
      angle_label: ANGLE_LABELS[angle],
      subject: cleanText(raw.subject, 160),
      body: core,
    };
    const validation = validateDraftVariant(candidate, b, signals);
    if (!validation.ok) continue;
    const key = normKey(candidate.subject + " " + candidate.body);
    if (seen.has(key)) continue;
    seen.add(key);
    const scored = scoreDraftVariant(candidate, b, signals);
    variants.push({
      ...candidate,
      body: core + "\n\n" + signOff(user, settings),
      score: scored.score,
      quality_score: scored.score,
      breakdown: scored.breakdown,
      why: scored.notes,
      quality_notes: scored.notes,
      source: raw.source || "fallback",
    });
    if (variants.length >= 3) break;
  }
  variants.sort((a, b2) => b2.score - a.score);
  return variants;
}

function problemSentence(b) {
  const idea = ideaById(b.problemId);
  if (b.problemId === "not_phone_friendly") {
    return `I opened the ${b.name} homepage and it is not set up for phones, so the text stays tiny on a mobile screen.`;
  }
  if (b.problemId === "no_website") {
    return `I looked for ${b.name} online and could not find a website in the listing I checked.`;
  }
  if (b.problemId === "outdated") {
    return `The ${b.name} website still shows an old copyright year${b.copyrightYear ? " (" + b.copyrightYear + ")" : ""}, which can make visitors wonder if you are still open.`;
  }
  return idea.detail({ ...b, copyrightYear: b.copyrightYear });
}

function composeFallbackVariants(b, user, settings, requestedAngle = "auto") {
  const signals = draftSignals(b);
  const knowledge = knowledgeFor(b);
  const idea = ideaById(b.problemId);
  const angleInfo = PROBLEM_ANGLES[b.problemId] || PROBLEM_ANGLES.general;
  const signal = specificSignal(b, signals);
  const subjects = subjectVariants(b, signals, knowledge);
  const cta = (i) => fillTemplate(
    knowledge.ctas[(hashCode(b.businessKey || b.name) + i) % knowledge.ctas.length],
    b, signal);
  const signalPhrase = signal.kind === "offering"
    ? `your ${signal.text}`
    : signal.kind === "street"
      ? `your ${signal.text} listing`
      : signal.kind === "hours"
        ? `your listed hours (${signal.text})`
        : signal.kind === "heading"
          ? `your “${signal.text}” heading`
          : `${b.name} in ${b.city}`;
  const shorter = requestedAngle === "shorter";
  const angles = DRAFT_ANGLES.includes(requestedAngle)
    ? [requestedAngle, requestedAngle, requestedAngle]
    : DRAFT_ANGLES;
  const bodies = angles.map((angle, i) => {
    let parts;
    if (b.label === "General") {
      const question = knowledge.ctas[i % knowledge.ctas.length]
        .includes("{name}")
        ? `How do most ${knowledge.enquiry} reach ${b.name} today?`
        : idea.question;
      if (angle === "observation") {
        parts = [
          `Hello ${b.name} team — I found ${signalPhrase} while looking at ${String(b.nicheLabel).toLowerCase()} in ${b.city}.`,
          `I do not want to guess where ${knowledge.enquiry} slow down for you, because the honest answer depends on how people find you now.`,
          shorter ? "One quick question before I suggest anything." :
            "A small fix only matters if it matches the way your customers already behave.",
          question,
        ];
      } else if (angle === "money_leak") {
        parts = [
          `Hello ${b.name} team, ${signalPhrase} stood out when I checked ${b.nicheLabel} options in ${b.city}.`,
          `For businesses like yours, money usually comes from ${knowledge.money}, and the leak is often one unclear step before enquiry.`,
          shorter ? "I would rather ask than claim I found a problem." :
            "I have not proven a gap on your pages, so I will not pretend that I have.",
          question,
        ];
      } else {
        parts = [
          `Hello ${b.name} team — quick, helpful question from someone who studies how ${b.nicheLabel} businesses win ${knowledge.enquiry}.`,
          `I saw ${signalPhrase}, and it made me wonder which step feels hardest today: being found, being trusted, or turning interest into contact.`,
          shorter ? "Your answer would tell me if I can help." :
            "If it is already working well, I will happily leave you in peace.",
          question,
        ];
      }
    } else if (angle === "observation") {
      parts = [
        `Hello ${b.name} team — I found ${signalPhrase} while checking ${String(b.nicheLabel).toLowerCase()} in ${b.city}.`,
        problemSentence(b),
        shorter
          ? `That may cost ${knowledge.enquiry} when people decide quickly on phones.`
          : `For ${String(b.nicheLabel).toLowerCase()}, that may mean fewer ${knowledge.enquiry}: ${angleInfo.money}, especially when people decide quickly on their phones.`,
        cta(i),
      ];
    } else if (angle === "money_leak") {
      parts = [
        `Hello ${b.name} team, one possible leak stood out at ${signalPhrase}.`,
        problemSentence(b),
        shorter
          ? `Each missed step may mean fewer ${knowledge.enquiry}.`
          : `Your money likely comes from ${knowledge.money}; a gap like this may quietly send some of those people to the next option.`,
        cta(i),
      ];
    } else {
      parts = [
        `Hello ${b.name} team — a helpful thought, not a pitch. I saw ${signalPhrase} and checked the path a customer takes.`,
        problemSentence(b),
        shorter
          ? `The fix may be simple: ${angleInfo.fix}.`
          : `The useful fix may be simple: ${angleInfo.fix}. I can show it on one page before you decide anything.`,
        cta(i),
      ];
    }
    if (!shorter && i === 0 && b.label === "True detail") {
      parts.push(`P.S. I only used what I could prove from the pages checked.`);
    }
    return { angle, subject: subjects[i % subjects.length] || subjects[0],
             body: parts.filter(Boolean).join("\n\n"), source: "fallback" };
  });
  return finalizeVariants(bodies, b, user, settings, signals, requestedAngle);
}

function composeFallbackDraft(b, user, settings, requestedAngle = "auto") {
  const variants = composeFallbackVariants(b, user, settings, requestedAngle);
  const best = variants[0];
  return {
    subject: best.subject, body: best.body, variants,
    angle: requestedAngle === "shorter" ? "shorter" : best.angle,
    quality_score: best.score, quality_notes: best.why,
  };
}

const AI_PRIMARY_MODEL = "@cf/meta/llama-3.3-70b-instruct-fp8-fast";
const AI_FALLBACK_MODEL = "@cf/google/gemma-4-26b-a4b-it";

function aiModels(env) {
  return [...new Set([
    env.AI_MODEL ? String(env.AI_MODEL) : "",
    AI_PRIMARY_MODEL,
    AI_FALLBACK_MODEL,
  ].filter(Boolean))];
}

function aiResponseText(result) {
  return String((result && (result.response ||
    (result.choices && result.choices[0] &&
     result.choices[0].message && result.choices[0].message.content))) || "")
    .trim();
}

async function runWorkersAi(env, messages, maxTokens = 900, timeoutMs = 18000) {
  if (!env.AI || typeof env.AI.run !== "function") {
    throw new Error("ai_unavailable");
  }
  let lastError = null;
  for (const model of aiModels(env)) {
    try {
      const result = await Promise.race([
        env.AI.run(model, { messages, max_tokens: maxTokens, temperature: 0.55 }),
        new Promise((_, reject) =>
          setTimeout(() => reject(new Error("ai_timeout")), timeoutMs)),
      ]);
      const text = aiResponseText(result);
      if (text) return { text, model };
      lastError = new Error("ai_empty");
    } catch (err) {
      lastError = err;
    }
  }
  throw lastError || new Error("ai_failed");
}

function parseAiVariants(text) {
  const cleaned = String(text || "")
    .replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/i, "").trim();
  const start = cleaned.indexOf("{");
  const end = cleaned.lastIndexOf("}");
  if (start < 0 || end <= start) return [];
  try {
    const parsed = JSON.parse(cleaned.slice(start, end + 1));
    const list = Array.isArray(parsed) ? parsed : parsed.variants;
    if (!Array.isArray(list)) return [];
    return list.slice(0, 3).map((v) => ({
      angle: String(v.angle || "").toLowerCase().replace(/[\s-]+/g, "_"),
      subject: cleanText(v.subject, 160),
      body: String(v.body || "").trim(),
      source: "ai",
    }));
  } catch {
    return [];
  }
}

async function composeDraft(env, b, user, settings, lessons = [],
                            requestedAngle = "auto") {
  const fallback = composeFallbackDraft(b, user, settings, requestedAngle);
  if (!env.AI || typeof env.AI.run !== "function") return fallback;
  const signals = draftSignals(b);
  const knowledge = knowledgeFor(b);
  const idea = ideaById(b.problemId);
  const angleInfo = PROBLEM_ANGLES[b.problemId] || PROBLEM_ANGLES.general;
  const facts = {
    business: b.name,
    city: b.city,
    niche: b.nicheLabel,
    niche_group: nicheGroupFor(b),
    label: b.label,
    proven_problem: b.label === "True detail"
      ? { title: idea.title, proof: b.problemProof,
          observation: angleInfo.observation, possible_cost: angleInfo.money,
          smallest_fix: angleInfo.fix }
      : null,
    signals,
    niche_knowledge: knowledge,
    owner_lessons: lessons,
  };
  const angleInstruction = DRAFT_ANGLES.includes(requestedAngle)
    ? `Write all 3 variants in the ${ANGLE_LABELS[requestedAngle]} angle, with different hooks and subjects. Set angle to "${requestedAngle}" for each.`
    : requestedAngle === "shorter"
      ? "Write 3 shorter variants (50-70 words each): one observation, one money_leak, one helpful."
      : "Write exactly 3 variants: one observation, one money_leak, one helpful.";
  try {
    const { text, model } = await runWorkersAi(env, [
      { role: "system", content:
        "You are Resultora's niche outreach agent. Write cold emails that earn a reply by being specific, honest and easy to answer. " +
        "Use ONLY proven facts in the JSON. Never invent clients, reviews, ratings, awards, years, popularity, prices, results or promises. " +
        "Absence means 'not found on pages checked', not proof it exists nowhere. " +
        "Each body: 50-110 words before sign-off, greeting with business name, specific observation first (never 'I was looking at businesses in city'), " +
        "one proven problem or (General only) one niche-smart question, possible cost with 'may', tiny next step, exactly one question mark. " +
        "No links, prices, service lists, false praise, guarantees, jargon or spam words. Subject: max 7 words, personalised with name/signal/city/enquiry, never 'A quick question for...'. " +
        "Simple English. Optional P.S. only if it adds honest curiosity. Do not write sign-off or opt-out. " +
        angleInstruction +
        ' Return ONLY JSON: {"variants":[{"angle":"observation","subject":"...","body":"..."}]}' },
      { role: "user", content: JSON.stringify(facts) },
    ], 1100, 18000);
    const aiVariants = finalizeVariants(
      parseAiVariants(text), b, user, settings, signals, requestedAngle);
    if (!aiVariants.length) return fallback;
    // Fill to three choices with scored fallback variants if the
    // model produced fewer valid options.
    const merged = [...aiVariants];
    for (const variant of fallback.variants) {
      if (merged.length >= 3) break;
      if (!merged.some((v) => normKey(v.body) === normKey(variant.body))) {
        merged.push(variant);
      }
    }
    merged.sort((a, b2) => b2.score - a.score);
    const best = merged[0];
    return {
      subject: best.subject, body: best.body, variants: merged,
      angle: requestedAngle === "shorter" ? "shorter" : best.angle,
      quality_score: best.score, quality_notes: best.why,
      model,
    };
  } catch {
    return fallback;
  }
}


// ---------- source adapters: Overture cache + official registers ----------
//
// Overture places ship as GeoParquet on S3/Azure; there is no free
// live query API a Worker can call, and DuckDB range-reads do not
// fit a Worker request. So Overture data is prepared offline by
// scripts/overture-import.py and pushed into overture_cache by the
// owner import endpoint. Research uses cached rows when present;
// otherwise it queues the city/niche and says so plainly. It never
// fakes Overture results.

function normalizeCandidate(raw, sourceLabel) {
  const website = cleanText(raw.website || "", 300);
  const email = cleanEmail(raw.email || "");
  return {
    source: sourceLabel,
    sources: [sourceLabel],
    sourceId: cleanText(raw.sourceId || raw.overture_id || raw.id || "", 120),
    name: cleanText(raw.name || "", 160),
    website: website && !/^https?:\/\//i.test(website)
      ? "https://" + website : website,
    email: validEmail(email) ? email : "",
    phone: cleanText(raw.phone || "", 60),
    address: cleanText(raw.address || "", 250),
    city: cleanText(raw.city || "", 120),
    postcode: cleanText(raw.postcode || "", 30),
    brand: cleanText(raw.brand || "", 120),
    openingHours: cleanText(raw.openingHours || raw.opening_hours || "", 160),
    street: cleanText(raw.street ||
      String(raw.address || "").split(",")[0].trim(), 160),
    cuisine: cleanText(raw.cuisine || "", 120),
    speciality: cleanText(raw.speciality || "", 120),
    listingType: cleanText(raw.listingType || "", 80),
    categories: Array.isArray(raw.categories)
      ? raw.categories.map((c) => cleanText(c, 80)).filter(Boolean).slice(0, 8)
      : [],
    confidenceValue: Number.isFinite(Number(raw.confidence))
      ? Number(raw.confidence) : null,
    register: raw.register || null,
  };
}

async function overtureCacheCandidates(db, { nicheLabel, ownNiche, city, limit }) {
  const { results } = await db.prepare(
    `SELECT * FROM overture_cache
     WHERE lower(city) = lower(?) AND (lower(niche) = lower(?) OR niche = '')
     ORDER BY confidence DESC LIMIT ?`
  ).bind(city, nicheLabel, Math.min(limit, 200)).all();
  const wanted = overtureCategoriesFor(nicheLabel, ownNiche);
  return results.filter((row) => {
    if (row.niche && row.niche.toLowerCase() === nicheLabel.toLowerCase()) {
      return true;
    }
    let cats = [];
    try { cats = JSON.parse(row.categories || "[]"); } catch {}
    const hay = cats.join(" ").toLowerCase();
    return wanted.some((w) => hay.includes(w));
  }).map((row) => {
    let cats = [];
    try { cats = JSON.parse(row.categories || "[]"); } catch {}
    return normalizeCandidate({
      sourceId: row.overture_id || row.id, name: row.name,
      website: row.website, email: row.email, phone: row.phone,
      address: row.address, city: row.city, postcode: row.postcode,
      brand: row.brand, categories: cats, confidence: row.confidence,
    }, "Overture Maps");
  });
}

async function queueOverturePrep(db, user, { nicheLabel, ownNiche, city, country }) {
  const existing = await db.prepare(
    `SELECT id FROM research_queue
     WHERE lower(niche) = lower(?) AND lower(city) = lower(?)
       AND source = 'Overture Maps' AND status = 'queued' LIMIT 1`
  ).bind(nicheLabel, city).first();
  if (existing) return existing.id;
  const id = crypto.randomUUID();
  const now = nowIso();
  await db.prepare(
    `INSERT INTO research_queue
       (id, niche, own_niche, city, country, source, requested_by,
        status, note, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, 'Overture Maps', ?, 'queued', ?, ?, ?)`
  ).bind(id, nicheLabel, ownNiche || "", city, country, user.id,
         "Waiting for Overture places import for this city/niche.",
         now, now).run();
  return id;
}

// Owner-only import of normalized Overture JSON prepared offline
// by scripts/overture-import.py. Validated + capped; upserts by
// overture_id so re-imports refresh instead of duplicating.
async function handleOvertureImport(db, user, request) {
  if (!isOwner(user)) return fail(403, "Only the owner can import Overture data.");
  const body = await readBody(request);
  if (!body || !Array.isArray(body.places)) {
    return fail(400, "Please send { places: [...] } from the Overture import script.");
  }
  if (body.places.length > 1000) {
    return fail(400, "Import at most 1,000 places at a time.");
  }
  const nicheLabel = cleanText(body.niche, 80);
  const city = cleanText(body.city, 120);
  const country = cleanText(body.country, 120);
  let imported = 0, skipped = 0;
  const now = nowIso();
  for (const raw of body.places) {
    const c = normalizeCandidate(raw || {}, "Overture Maps");
    if (!c.name) { skipped++; continue; }
    const id = crypto.randomUUID();
    await db.prepare(
      `INSERT INTO overture_cache
         (id, overture_id, niche, categories, name, website, email,
          phone, address, city, country, postcode, brand, confidence,
          raw, imported_by, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(overture_id) WHERE overture_id <> '' DO UPDATE SET
         niche = excluded.niche, categories = excluded.categories,
         name = excluded.name, website = excluded.website,
         email = excluded.email, phone = excluded.phone,
         address = excluded.address, city = excluded.city,
         country = excluded.country, postcode = excluded.postcode,
         brand = excluded.brand, confidence = excluded.confidence,
         raw = excluded.raw, updated_at = excluded.updated_at`
    ).bind(id, c.sourceId, cleanText(raw.niche || nicheLabel, 80),
           JSON.stringify(c.categories), c.name, c.website, c.email,
           c.phone, c.address, c.city || city,
           cleanText(raw.country || country, 120), c.postcode, c.brand,
           c.confidenceValue,
           JSON.stringify(raw).slice(0, 4000), user.id, now, now).run();
    imported++;
  }
  if (imported && city && nicheLabel) {
    await db.prepare(
      `UPDATE research_queue SET status = 'ready', updated_at = ?
       WHERE lower(city) = lower(?) AND lower(niche) = lower(?)
         AND status = 'queued'`
    ).bind(now, city, nicheLabel).run();
  }
  return json({ ok: true, imported, skipped,
    message: `Imported ${imported} Overture place(s)` +
      (skipped ? `, skipped ${skipped} without a name.` : ".") });
}

// Official registers adapter. Live today: UK Food Standards
// Agency FHRS (free, no key) for food niches in the UK. Other
// registers plug in here later; nothing is faked meanwhile.
const FHRS_NICHE_TYPES = {
  "Restaurants": ["restaurant", "takeaway"],
  "Cafés": ["restaurant", "cafe", "takeaway"],
  "Bakeries": ["retailers - other", "takeaway", "restaurant"],
  "Caterers": ["mobile caterer", "restaurant", "takeaway"],
  "Hotels": ["hotel"],
};
const UK_COUNTRIES = ["uk", "united kingdom", "england", "scotland",
  "wales", "northern ireland", "great britain", "gb"];

function registerApplies(nicheLabel, ownNiche, country) {
  if (ownNiche || !FHRS_NICHE_TYPES[nicheLabel]) return false;
  const c = normKey(country || "");
  return !c || UK_COUNTRIES.includes(c);
}

async function fetchRegisterCandidates({ nicheLabel, city, limit }) {
  const url = "https://api.ratings.food.gov.uk/Establishments" +
    "?address=" + encodeURIComponent(city) +
    "&pageSize=" + Math.min(Math.max(limit, 20), 100) + "&pageNumber=1";
  const res = await fetchWithTimeout(url, {
    headers: { "x-api-version": "2", Accept: "application/json",
               "User-Agent": SOURCE_UA },
  }, 10000);
  if (!res.ok) throw new Error("register_failed");
  const data = await res.json().catch(() => null);
  const rows = data && Array.isArray(data.establishments)
    ? data.establishments : null;
  if (!rows) throw new Error("register_failed");
  const types = FHRS_NICHE_TYPES[nicheLabel] || [];
  return rows.filter((e) => {
    const type = String(e.BusinessType || "").toLowerCase();
    return types.some((t) => type.includes(t));
  }).slice(0, limit).map((e) => {
    const address = [e.AddressLine1, e.AddressLine2, e.AddressLine3,
      e.AddressLine4].filter(Boolean).join(", ");
    return normalizeCandidate({
      sourceId: "fhrs:" + (e.FHRSID || ""),
      name: e.BusinessName || "",
      address, city: e.AddressLine3 || e.AddressLine4 || city,
      postcode: e.PostCode || "",
      listingType: e.BusinessType || "",
      register: {
        kind: "UK Food Standards Agency hygiene rating",
        rating: cleanText(e.RatingValue, 20),
        rating_date: cleanText(String(e.RatingDate || "").slice(0, 10), 20),
        local_authority: cleanText(e.LocalAuthorityName, 120),
        business_type: cleanText(e.BusinessType, 120),
        postcode: cleanText(e.PostCode, 30),
        fhrs_id: e.FHRSID || null,
      },
    }, "Official registers");
  });
}

// Merge candidates from several sources: same business found in
// two sources becomes one candidate with both labels, keeping the
// richest fields (website/email/phone/register proof).
function mergeCandidates(list) {
  const byKey = new Map();
  const order = [];
  for (const c of list) {
    const domain = domainOf(c.website);
    const keys = [
      domain ? "domain:" + domain : "",
      "name:" + normKey(c.name) + "|" + normKey(c.city),
      c.postcode ? "name:" + normKey(c.name) + "|" +
        normKey(c.postcode).replace(/ /g, "") : "",
    ].filter(Boolean);
    let existing = null;
    for (const k of keys) if (byKey.has(k)) { existing = byKey.get(k); break; }
    if (!existing) {
      const copy = { ...c, sources: [...(c.sources || [c.source])] };
      for (const k of keys) byKey.set(k, copy);
      order.push(copy);
      continue;
    }
    for (const field of ["website", "email", "phone", "address",
                         "postcode", "brand", "openingHours", "street",
                         "cuisine", "speciality", "listingType"]) {
      if (!existing[field] && c[field]) existing[field] = c[field];
    }
    if (!existing.register && c.register) existing.register = c.register;
    if (c.confidenceValue != null &&
        (existing.confidenceValue == null ||
         c.confidenceValue > existing.confidenceValue)) {
      existing.confidenceValue = c.confidenceValue;
    }
    existing.categories = uniqueClean(
      [...(existing.categories || []), ...(c.categories || [])], 8, 80);
    for (const label of c.sources || [c.source]) {
      if (!existing.sources.includes(label)) existing.sources.push(label);
    }
    for (const k of keys) byKey.set(k, existing);
  }
  return order;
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
  const sources = (input.sources && input.sources.length)
    ? input.sources : RESEARCH_SOURCE_IDS;
  const sourceLabels = sources.map((id) => RESEARCH_SOURCES[id]);
  const runId = crypto.randomUUID();
  const now = nowIso();
  await db.prepare(
    `INSERT INTO research_runs
       (id, created_by, niche, own_niche, city, country, requested_count,
        need_filter, source, sources, status, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'running', ?)`
  ).bind(runId, user.id, nicheLabel, input.ownNiche || "", input.city,
         input.country, input.count, input.need,
         sourceLabels.join(" + "), JSON.stringify(sources), now).run();

  const failRun = async (message) => {
    await db.prepare(
      `UPDATE research_runs SET status = 'failed', error = ?, completed_at = ?
       WHERE id = ?`
    ).bind(message, nowIso(), runId).run();
    return { error: message };
  };

  // Gather from every selected source, then merge/dedupe. One
  // source failing does not sink the run if another answered.
  const limit = Math.min(batch * 4, 200);
  const gathered = [];
  const sourceCounts = {};
  const sourceNotes = [];
  let osmError = null;

  if (sources.includes("overture")) {
    try {
      const rows = await overtureCacheCandidates(db, {
        nicheLabel, ownNiche: input.ownNiche, city: input.city, limit });
      sourceCounts["Overture Maps"] = rows.length;
      gathered.push(...rows);
      if (!rows.length) {
        await queueOverturePrep(db, user, {
          nicheLabel, ownNiche: input.ownNiche,
          city: input.city, country: input.country });
        sourceNotes.push(
          `Overture data for ${input.city} (${nicheLabel}) is being prepared; ` +
          "results below are from the other selected sources for now.");
      }
    } catch {
      sourceCounts["Overture Maps"] = 0;
      sourceNotes.push("Overture cache could not be read this run.");
    }
  }
  if (sources.includes("openstreetmap")) {
    try {
      const rows = await fetchBusinessesFromSource({
        niche, ownNiche: input.ownNiche, city: input.city,
        country: input.country, limit,
      });
      sourceCounts["OpenStreetMap"] = rows.length;
      gathered.push(...rows);
    } catch (err) {
      osmError = err;
      sourceCounts["OpenStreetMap"] = 0;
      sourceNotes.push("OpenStreetMap data source was busy this run.");
    }
  }
  if (sources.includes("registers")) {
    if (registerApplies(nicheLabel, input.ownNiche, input.country)) {
      try {
        const rows = await fetchRegisterCandidates({
          nicheLabel, city: input.city, limit });
        sourceCounts["Official registers"] = rows.length;
        gathered.push(...rows);
        if (!rows.length) {
          sourceNotes.push(
            "UK Food Standards Agency register returned no matching " +
            "establishments for this search.");
        }
      } catch {
        sourceCounts["Official registers"] = 0;
        sourceNotes.push(
          "Official register (UK Food Standards Agency) could not be " +
          "reached this run; skipped.");
      }
    } else {
      sourceCounts["Official registers"] = 0;
      sourceNotes.push(
        "Official registers: UK Food Standards Agency covers food " +
        "niches in the UK; more registers are coming. Nothing was " +
        "added from registers for this search.");
    }
  }

  const candidates = mergeCandidates(gathered);
  if (!candidates.length) {
    if (osmError && osmError.message === "city_not_found") {
      return failRun(`We could not find "${input.city}" on the map. ` +
        "Please check the city name and try again.");
    }
    if (osmError && sources.includes("openstreetmap")) {
      return failRun("The free business data source is busy right now. " +
        "Nothing was saved. Please try again in a few minutes, " +
        "or try a smaller city.");
    }
    // Honest empty run (e.g. Overture-only before import): save
    // the run with notes instead of faking results or erroring.
    await db.prepare(
      `UPDATE research_runs
       SET status = 'done', processed_count = 0, found_count = 0,
           kept_count = 0, excluded_count = 0, excluded_reasons = '{}',
           source_counts = ?, source_notes = ?, completed_at = ?
       WHERE id = ?`
    ).bind(JSON.stringify(sourceCounts), JSON.stringify(sourceNotes),
           nowIso(), runId).run();
    const emptyRun = await db.prepare(
      "SELECT * FROM research_runs WHERE id = ?").bind(runId).first();
    return { run: publicRun(emptyRun), savedIds: [] };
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
  const lessonRows = await db.prepare(
    "SELECT lesson FROM ai_lessons WHERE active = 1 ORDER BY created_at ASC").all();
  const lessons = lessonRows.results.map((r) => r.lesson);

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
        emailSource = "From the " +
          (c.sources || [c.source || SOURCE_NAME]).join(" + ") +
          " open-data listing";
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
      if (email) {
        checks.emailMx = await emailMxSignal(email);
        checks.signals = buildResearchSignals(c, checks);
      }
      kept.push({
        candidate: c, checks, checkedAt, problemId, label, confidence,
        checkFirst, checkFirstReason, proof, proofPage: page,
        email, emailSource, emailPage, emailSnippet, score, reasons,
      });
    }
  }

  kept.sort((a, b) => b.score - a.score);
  const saved = [];
  let keptIndex = 0;
  for (const item of kept) {
    keptIndex++;
    const c = item.candidate;
    const businessId = crypto.randomUUID();
    const draftInput = {
      name: c.name, city: c.city || input.city, nicheLabel,
      label: item.label, problemId: item.problemId,
      problemProof: item.proof, businessKey: c.businessKey,
      websiteTitle: item.checks.title,
      websiteDescription: item.checks.description,
      copyrightYear: item.checks.copyrightYear,
      address: c.address, phone: c.phone, website: c.website,
      openingHours: c.openingHours,
      nicheGroup: niche ? niche.group : nicheGroupFor({ nicheLabel }),
      signals: item.checks.signals || buildResearchSignals(c, item.checks),
    };
    const draft = await composeDraft(env, draftInput, user, settings, lessons);
    try {
      await db.prepare(
        `INSERT INTO businesses
           (id, run_id, created_by, business_key, niche, name, city, country,
            address, phone, website, domain, email, email_source,
            email_proof_page, email_proof_snippet, source, source_id, label,
            problem_id, problem_title, problem_proof, proof_page, checked_at,
            score, score_reasons, confidence, check_first, check_first_reason,
            checks, research_signals, website_title, website_description, status,
            sources, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?)`
      ).bind(businessId, runId, user.id, c.businessKey, nicheLabel, c.name,
        c.city || input.city, input.country, c.address, c.phone, c.website,
        c.domain, item.email, item.emailSource, item.emailPage,
        item.emailSnippet,
        (c.sources || [c.source || SOURCE_NAME]).join(" + "),
        c.sourceId, item.label,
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
        JSON.stringify(draftInput.signals),
        item.checks.title, item.checks.description,
        (c.sources || [c.source || SOURCE_NAME]).join(" + "),
        now, now).run();
    } catch (err) {
      if (/unique|constraint/i.test(String(err && err.message))) {
        exclude("duplicate"); continue;
      }
      throw err;
    }
    await db.prepare(
      `INSERT INTO drafts (id, business_id, created_by, subject, body,
         status, idea_id, idea_test, variants_json, angle,
         quality_score, quality_notes, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 'draft', ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(crypto.randomUUID(), businessId, user.id, draft.subject,
           draft.body, item.problemId, keptIndex % 5 === 0 ? 1 : 0,
           JSON.stringify(draft.variants || []), draft.angle || "",
           draft.quality_score || 0, draft.quality_notes || "",
           now, now).run();
    saved.push(businessId);
  }

  const excludedCount = Object.values(excluded).reduce((a, b) => a + b, 0);
  await db.prepare(
    `UPDATE research_runs
     SET status = 'done', processed_count = ?, found_count = ?,
         kept_count = ?, excluded_count = ?, excluded_reasons = ?,
         source_counts = ?, source_notes = ?, completed_at = ?
     WHERE id = ?`
  ).bind(processed, candidates.length, saved.length, excludedCount,
         JSON.stringify(excluded), JSON.stringify(sourceCounts),
         JSON.stringify(sourceNotes), nowIso(), runId).run();

  const run = await db.prepare(
    "SELECT * FROM research_runs WHERE id = ?").bind(runId).first();
  return { run: publicRun(run), savedIds: saved };
}

function publicRun(row) {
  if (!row) return null;
  let reasons = {}, sourceCounts = {}, sourceNotes = [], runSources = [];
  try { reasons = JSON.parse(row.excluded_reasons || "{}"); } catch {}
  try { sourceCounts = JSON.parse(row.source_counts || "{}"); } catch {}
  try { sourceNotes = JSON.parse(row.source_notes || "[]"); } catch {}
  try { runSources = JSON.parse(row.sources || "[]"); } catch {}
  return {
    id: row.id, niche: row.niche, own_niche: row.own_niche,
    city: row.city, country: row.country,
    requested_count: row.requested_count,
    processed_count: row.processed_count,
    need_filter: row.need_filter, source: row.source,
    sources: runSources, source_counts: sourceCounts,
    source_notes: sourceNotes,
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


// Full details & pitch panel data, built ONLY from stored proven
// signals/checks. "Missing" always means not found on the pages
// checked — never a claim it exists nowhere. Pitch uses the
// proven problem's idea + niche knowledge; General pitches only
// a question, claiming nothing.
function businessDetail(row, signals, checks, reasons) {
  const idea = ideaById(row.problem_id);
  const knowledge = knowledgeFor({
    nicheLabel: row.niche, signals });
  const year = new Date().getFullYear();
  const have = [], missing = [];
  const websiteListed = !!row.website;
  const websiteOpens = !!signals.website_opens;
  if (websiteListed && websiteOpens) have.push("Website listed and opens: " + row.website);
  else if (websiteListed) missing.push("Listed website did not open when checked: " + row.website);
  else missing.push("No website found in the open data checked");
  if (row.email) have.push("Public email found: " + row.email +
    (row.email_source ? " (" + row.email_source + ")" : ""));
  else missing.push("Public email not found on pages checked — never guess one");
  if (signals.phone_present || row.phone) {
    have.push("Phone shown: " + (signals.phone || row.phone) +
      (signals.phone_source ? " (" + signals.phone_source + ")" : ""));
  } else missing.push("Phone not found on pages checked or listing");
  if (signals.offerings && signals.offerings.length) {
    have.push("What they offer (from their pages): " +
      signals.offerings.slice(0, 6).join(", "));
  }
  if (signals.opening_hours) {
    have.push("Opening hours found: " + signals.opening_hours +
      (signals.opening_hours_source
        ? " (" + signals.opening_hours_source + ")" : ""));
  } else missing.push("Opening hours not found on pages checked");
  if (websiteOpens) {
    if (signals.phone_friendly === true) have.push("Homepage is set up for phones (mobile viewport found)");
    else if (signals.phone_friendly === false) missing.push("Homepage not set up for phones (no mobile viewport) — text stays tiny on mobile");
    if (signals.booking_present) have.push("Booking/order path found on pages checked");
    else missing.push("Booking/order path not found on pages checked");
    if (signals.contact_form_present) have.push("Contact form found on pages checked");
    else missing.push("Contact form not found on pages checked");
    if (signals.social_present && signals.social_present.length) {
      have.push("Social links found: " + signals.social_present.join(", "));
    } else missing.push("Social media links not found on pages checked");
    if (signals.copyright_year) {
      if (signals.copyright_year <= year - 3) {
        missing.push("Newest copyright year found is " +
          signals.copyright_year + " — site may look outdated");
      } else {
        have.push("Copyright year found: " + signals.copyright_year);
      }
    }
    if (signals.tech) {
      const tech = signals.tech;
      if (tech.https) have.push("Website uses HTTPS");
      else missing.push("Website checked without HTTPS");
      if (tech.platform_hints && tech.platform_hints.length) {
        have.push("Website platform hint: " + tech.platform_hints.join(", "));
      }
      if (tech.analytics && tech.analytics.length) {
        have.push("Analytics found: " + tech.analytics.join(", "));
      } else missing.push("Analytics not found on pages checked");
      if (tech.schema_local_business) have.push("Local-business schema markup found");
      else missing.push("Local-business schema markup not found on pages checked");
      if (tech.page_weight_kb) {
        have.push("Homepage weight measured: about " + tech.page_weight_kb +
          " KB" + (tech.response_ms
            ? ", answered in " + tech.response_ms + " ms" : ""));
      }
    }
  }
  if (signals.register && signals.register.rating) {
    have.push("Food hygiene rating " + signals.register.rating + "/5" +
      (signals.register.rating_date
        ? " (rated " + signals.register.rating_date + ")" : "") +
      " — Food Standards Agency register");
  }
  if (signals.email_mx && signals.email_mx.checked) {
    if (signals.email_mx.has_mx) {
      have.push("Email domain accepts mail (MX record found for " +
        signals.email_mx.domain + ")");
    } else {
      missing.push("No MX record found for email domain " +
        signals.email_mx.domain + " — mail to it may bounce");
    }
  }
  const isGeneral = row.label !== "True detail" || row.problem_id === "general";
  return {
    about: {
      niche: row.niche,
      city: row.city, country: row.country, address: row.address,
      website: row.website, email: row.email, phone: row.phone,
      source: row.sources || row.source,
      checked_at: row.checked_at,
      opening_hours: signals.opening_hours || "",
      website_title: row.website_title || signals.title || "",
      website_description: row.website_description ||
        signals.description || "",
      offerings: signals.offerings || [],
      pages_checked: signals.pages_checked || checks.pagesChecked || [],
      confidence: row.confidence,
      check_first: !!row.check_first,
      check_first_reason: row.check_first_reason || "",
    },
    have,
    missing,
    pitch: {
      service: idea.service,
      idea_title: idea.title,
      why: isGeneral
        ? "Nothing strong was proven, so do not claim a problem. " +
          "Ask one honest question. In this niche, money comes from " +
          knowledge.money + "; enquiries may leak because " +
          knowledge.leak + "."
        : "Proven problem: " + idea.title + ". " + idea.cost +
          " In this niche, money comes from " + knowledge.money +
          ", so fixing this may help them earn more.",
      first_question: idea.question,
      free_offer: "Offer " + knowledge.offer + ".",
      owner_cares: knowledge.cares,
    },
    proof: {
      label: row.label,
      problem_title: row.problem_title,
      problem_proof: row.problem_proof,
      proof_page: row.proof_page,
      checked_at: row.checked_at,
      score: row.score,
      score_reasons: reasons,
    },
  };
}

function publicBusiness(row, user) {
  let reasons = [], checks = {}, variants = [];
  try { reasons = JSON.parse(row.score_reasons || "[]"); } catch {}
  try { checks = JSON.parse(row.checks || "{}"); } catch {}
  try { variants = JSON.parse(row.draft_variants_json || "[]"); } catch {}
  const signals = parseSignals(row.research_signals || "{}", row, {
    pagesChecked: checks.pagesChecked || [],
    pageTypes: [], title: row.website_title || "",
    description: row.website_description || "", headings: [],
    offerings: [], snippets: [], socialLinks: [],
    hasBooking: !!checks.hasBooking,
    hasContactForm: !!checks.hasContactForm, emailFound: null,
    copyrightYear: checks.copyrightYear || null,
    websiteOpens: !!checks.websiteOpens,
    phoneFriendly: checks.phoneFriendly,
    phoneFound: "", openingHours: "",
  });
  const mine = row.draft_id && row.draft_created_by === user.id;
  let otherDrafts = [];
  try { otherDrafts = JSON.parse(row.other_drafts_json || "[]"); } catch {}
  const contacted = row.status === "contacted" || !!row.contacted_by_name;
  return {
    id: row.id, niche: row.niche, name: row.name, city: row.city,
    country: row.country, address: row.address, phone: row.phone,
    website: row.website, email: row.email,
    email_source: row.email_source,
    email_proof_page: row.email_proof_page,
    email_proof_snippet: row.email_proof_snippet,
    source: row.source,
    sources: row.sources
      ? row.sources.split(" + ").filter(Boolean) : [row.source],
    label: row.label,
    problem_id: row.problem_id, problem_title: row.problem_title,
    problem_proof: row.problem_proof, proof_page: row.proof_page,
    checked_at: row.checked_at, score: row.score,
    score_reasons: reasons, confidence: row.confidence,
    check_first: !!row.check_first,
    check_first_reason: row.check_first_reason,
    checks, research_signals: signals, noticed: signals.noticed || [],
    website_title: row.website_title,
    website_description: row.website_description,
    status: row.status, created_at: row.created_at,
    creator_name: row.creator_name || "",
    detail: businessDetail(row, signals, checks, reasons),
    // Team-wide protection: once ANY member sends, nobody else
    // can email this business.
    contacted,
    contacted_by_name: row.contacted_by_name || "",
    contacted_at: row.contacted_at || "",
    // Other members' drafts: names/status only, never their text.
    // Their draft does NOT block you making and sending your own.
    other_drafts: otherDrafts,
    // Drafts belong to their creator: this is MY draft only.
    // Every member can make, approve and send their own message
    // for any uncontacted business.
    draft: mine ? {
      id: row.draft_id, status: row.draft_status,
      owner_name: row.draft_owner_name || "",
      mine: true,
      subject: row.draft_subject,
      body: row.draft_body,
      still_open: !!row.draft_still_open,
      independent: !!row.draft_independent,
      right_person: !!row.draft_right_person,
      approved_at: row.draft_approved_at,
      idea_id: row.draft_idea_id || row.problem_id,
      idea_test: !!row.draft_idea_test,
      variants,
      angle: row.draft_angle || "",
      angle_label: ANGLE_LABELS[row.draft_angle] || "",
      quality_score: row.draft_quality_score || 0,
      quality_notes: row.draft_quality_notes || "",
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
            d.approved_at AS draft_approved_at, d.idea_id AS draft_idea_id,
            d.idea_test AS draft_idea_test,
            d.variants_json AS draft_variants_json,
            d.angle AS draft_angle,
            d.quality_score AS draft_quality_score,
            d.quality_notes AS draft_quality_notes,
            du.name AS draft_owner_name,
            (SELECT json_group_array(json_object(
                      'owner_name', ou.name, 'status', od.status))
               FROM drafts od JOIN users ou ON ou.id = od.created_by
              WHERE od.business_id = b.id AND od.created_by <> ?
            ) AS other_drafts_json,
            (SELECT su.name FROM sent_emails se
               JOIN users su ON su.id = se.sender_id
              WHERE se.business_id = b.id AND se.kind = 'first'
                AND se.status <> 'failed'
              ORDER BY se.created_at ASC LIMIT 1) AS contacted_by_name,
            (SELECT se.sent_at FROM sent_emails se
              WHERE se.business_id = b.id AND se.kind = 'first'
                AND se.status = 'sent'
              ORDER BY se.created_at ASC LIMIT 1) AS contacted_at
     FROM businesses b
     LEFT JOIN users u ON u.id = b.created_by
     LEFT JOIN drafts d ON d.business_id = b.id AND d.created_by = ?
     LEFT JOIN users du ON du.id = d.created_by
     ORDER BY b.score DESC, b.created_at DESC
     LIMIT 300`
  ).bind(user.id, user.id).all();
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
  let sources = RESEARCH_SOURCE_IDS;
  if (body.sources !== undefined) {
    if (!Array.isArray(body.sources) || !body.sources.length ||
        body.sources.some((x) => !RESEARCH_SOURCE_IDS.includes(x))) {
      return fail(400,
        "Please tick at least one research source: Overture Maps, " +
        "OpenStreetMap, or Official registers.");
    }
    sources = [...new Set(body.sources)];
  }
  const result = await runResearch(db, env, user,
    { niche: nicheName, ownNiche, city, country, count, need, sources });
  if (result.error) return fail(502, result.error);
  const listing = await listBusinesses(db, user);
  return json({ ok: true, run: result.run, ...listing });
}

// Draft edits/approval: creator only. Not even the owner can
// edit another member's draft.
async function ownDraft(db, user, id) {
  return db.prepare(
    `SELECT d.*, b.email AS business_email, b.domain AS business_domain,
            b.business_key AS business_key, b.name AS business_name,
            b.city AS business_city, b.niche AS business_niche,
            b.label AS business_label, b.problem_id AS business_problem_id,
            b.problem_proof AS business_problem_proof,
            b.address AS business_address, b.phone AS business_phone,
            b.website AS business_website,
            b.website_title AS business_website_title,
            b.website_description AS business_website_description,
            b.research_signals AS business_research_signals,
            b.checks AS business_checks, b.status AS business_status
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
  if (body.variant_index !== undefined) {
    if (draft.business_status === "contacted") {
      return fail(409, "This business has already been emailed, so the first draft cannot be changed.");
    }
    let variants = [];
    try { variants = JSON.parse(draft.variants_json || "[]"); } catch {}
    const variant = variants[Number(body.variant_index)];
    if (!variant) return fail(400, "That draft version was not found.");
    sets.push("subject = ?", "body = ?", "angle = ?",
              "quality_score = ?", "quality_notes = ?");
    values.push(cleanText(variant.subject, 200),
                String(variant.body || "").slice(0, 5000),
                variant.angle || "", variant.score || variant.quality_score || 0,
                variant.why || variant.quality_notes || "");
    if (draft.status === "approved") {
      sets.push("status = 'draft'", "approved_at = NULL");
    }
  }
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
    message: "Approved. Ready to send — choose your Gmail and tap Send when you are ready. Nothing has been sent yet.",
    ...listing });
}


async function handleDraftRegenerate(db, env, user, request, id) {
  const draft = await ownDraft(db, user, id);
  if (!draft) return fail(404, "That draft was not found on your list.");
  if (!["draft", "approved"].includes(draft.status)) {
    return fail(400, "Only a draft or approved draft can be regenerated.");
  }
  const sent = await db.prepare(
    `SELECT id FROM sent_emails
     WHERE business_id = ? AND kind = 'first' AND status <> 'failed' LIMIT 1`
  ).bind(draft.business_id).first();
  if (sent || draft.business_status === "contacted") {
    return fail(409, "This business has already been emailed, so the first draft cannot be regenerated.");
  }
  const body = await readBody(request) || {};
  const requested = String(body.angle || "auto").toLowerCase()
    .replace(/[\s-]+/g, "_");
  const angleMap = {
    auto: "auto", observation: "observation",
    observation_led: "observation", money_leak: "money_leak",
    helpful: "helpful", helpful_question: "helpful",
    shorter: "shorter",
  };
  const requestedAngle = angleMap[requested];
  if (!requestedAngle) {
    return fail(400, "Please choose Auto, Observation-led, Money-leak, Helpful-question, or Shorter.");
  }
  const settings = await getSettings(db);
  const lessonRows = await db.prepare(
    "SELECT lesson FROM ai_lessons WHERE active = 1 ORDER BY created_at ASC").all();
  let checks = {};
  try { checks = JSON.parse(draft.business_checks || "{}"); } catch {}
  const business = {
    name: draft.business_name, city: draft.business_city,
    nicheLabel: draft.business_niche, label: draft.business_label,
    problemId: draft.business_problem_id,
    problemProof: draft.business_problem_proof,
    businessKey: draft.business_key,
    websiteTitle: draft.business_website_title,
    websiteDescription: draft.business_website_description,
    copyrightYear: checks.copyrightYear || null,
    address: draft.business_address, phone: draft.business_phone,
    website: draft.business_website,
    signals: parseSignals(draft.business_research_signals || "{}", {
      name: draft.business_name, city: draft.business_city,
      address: draft.business_address, phone: draft.business_phone,
      website: draft.business_website,
    }),
  };
  const next = await composeDraft(env, business, user, settings,
    lessonRows.results.map((r) => r.lesson), requestedAngle);
  await db.prepare(
    `UPDATE drafts
     SET subject = ?, body = ?, variants_json = ?, angle = ?,
         quality_score = ?, quality_notes = ?, status = 'draft',
         approved_at = NULL, updated_at = ?
     WHERE id = ? AND created_by = ?`
  ).bind(next.subject, next.body, JSON.stringify(next.variants || []),
         next.angle || requestedAngle, next.quality_score || 0,
         next.quality_notes || "", nowIso(), id, user.id).run();
  const listing = await listBusinesses(db, user);
  const updated = listing.businesses
    .find((b) => b.draft && b.draft.id === id);
  return json({ ok: true,
    message: "New draft versions are ready. Pick the one you like, then approve it. Nothing has been sent.",
    draft: updated ? updated.draft : null, ...listing });
}


// POST /api/businesses/:id/my-draft
// Every approved member can make THEIR OWN message for any
// uncontacted business, even one another member researched.
// Crafted by Draft Engine v2 from stored research/signals.
// Blocked only by: already contacted by anyone, stop list, or
// the member already having a draft (returns that draft).
async function handleMakeMyDraft(db, env, user, businessId) {
  const business = await db.prepare(
    "SELECT * FROM businesses WHERE id = ?").bind(businessId).first();
  if (!business) return fail(404, "That business was not found.");
  const existing = await db.prepare(
    "SELECT id FROM drafts WHERE business_id = ? AND created_by = ?")
    .bind(businessId, user.id).first();
  if (existing) {
    const listing = await listBusinesses(db, user);
    return json({ ok: true,
      message: "You already have your own draft for this business. Edit, approve and send it yourself when ready.",
      ...listing });
  }
  const sent = await db.prepare(
    `SELECT su.name AS sender_name FROM sent_emails se
       JOIN users su ON su.id = se.sender_id
      WHERE se.business_id = ? AND se.kind = 'first'
        AND se.status <> 'failed'
      ORDER BY se.created_at ASC LIMIT 1`).bind(businessId).first();
  if (sent || business.status === "contacted") {
    return fail(409,
      "Another member already contacted this business" +
      (sent && sent.sender_name ? " (" + sent.sender_name + ")" : "") +
      ", so nobody can email it again.");
  }
  if (await stopRowFor(db, business)) {
    return fail(403,
      "This business is on the do-not-contact list, so it cannot be emailed by anyone on the team.");
  }
  const settings = await getSettings(db);
  const lessonRows = await db.prepare(
    "SELECT lesson FROM ai_lessons WHERE active = 1 ORDER BY created_at ASC").all();
  let checks = {};
  try { checks = JSON.parse(business.checks || "{}"); } catch {}
  const draftInput = {
    name: business.name, city: business.city,
    nicheLabel: business.niche, label: business.label,
    problemId: business.problem_id,
    problemProof: business.problem_proof,
    businessKey: business.business_key,
    websiteTitle: business.website_title,
    websiteDescription: business.website_description,
    copyrightYear: checks.copyrightYear || null,
    address: business.address, phone: business.phone,
    website: business.website,
    signals: parseSignals(business.research_signals || "{}", {
      name: business.name, city: business.city,
      address: business.address, phone: business.phone,
      website: business.website,
    }),
  };
  const draft = await composeDraft(env, draftInput, user, settings,
    lessonRows.results.map((r) => r.lesson));
  const now = nowIso();
  try {
    await db.prepare(
      `INSERT INTO drafts (id, business_id, created_by, subject, body,
         status, idea_id, idea_test, variants_json, angle,
         quality_score, quality_notes, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 'draft', ?, 0, ?, ?, ?, ?, ?, ?)`
    ).bind(crypto.randomUUID(), businessId, user.id, draft.subject,
           draft.body, business.problem_id,
           JSON.stringify(draft.variants || []), draft.angle || "",
           draft.quality_score || 0, draft.quality_notes || "",
           now, now).run();
  } catch (err) {
    if (!/unique|constraint/i.test(String(err && err.message))) throw err;
    // Raced with themselves: their draft now exists.
  }
  const listing = await listBusinesses(db, user);
  const mine = listing.businesses.find((b) => b.id === businessId);
  return json({ ok: true,
    message: "Your own draft is ready. Read it, tick the three checks, then Approve & send from your Gmail. The owner does not need to approve your message.",
    draft: mine ? mine.draft : null, ...listing });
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

// Paste a message written by another AI: parse Subject:, strip
// markdown, keep/regenerate subject, ensure sign-off + opt-out.
// Warnings (links/prices/guarantees) are shown, never silently sent.
function parsePastedMessage(rawText, user, settings, fallbackSubject, businessName) {
  let text = String(rawText ?? "").replace(/\r\n?/g, "\n").trim();
  if (!text) return { error: "Paste the message from the other AI first." };
  if (text.length > 6000) {
    return { error: "That message is too long. Please paste a shorter message (under 6,000 characters)." };
  }
  // Strip markdown code fences and bold/italic/heading markers.
  text = text.replace(/^```[a-zA-Z]*\s*$/gm, "")
             .replace(/\*\*([^*]+)\*\*/g, "$1")
             .replace(/__([^_]+)__/g, "$1")
             .replace(/^#{1,6}\s+/gm, "")
             .trim();
  const lines = text.split("\n");
  let subject = "";
  let nonEmptySeen = 0;
  for (let i = 0; i < lines.length && nonEmptySeen < 5; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    nonEmptySeen += 1;
    const m = line.match(/^subject(?: line)?\s*:\s*(.+)$/i);
    if (m) {
      subject = cleanText(m[1].replace(/^["']|["']$/g, ""), 200);
      lines.splice(i, 1);
      break;
    }
  }
  let body = lines.join("\n").replace(/^\n+/, "").trim();
  if (!subject) {
    const firstLine = (body.split("\n").find((l) => l.trim()) || "").trim();
    const words = firstLine.split(/\s+/).filter(Boolean).length;
    const titleLike = firstLine && firstLine.length <= 80 && words <= 10 &&
      !/[.!?,;:]$/.test(firstLine) &&
      !/^(hello|hi|hey|dear|good)\b/i.test(firstLine);
    if (titleLike && body.includes("\n")) {
      subject = cleanText(firstLine, 200);
      body = body.slice(body.indexOf(firstLine) + firstLine.length).replace(/^\n+/, "").trim();
    } else {
      subject = cleanText(fallbackSubject, 200) ||
        ("A quick question for " + (businessName || "your business"));
    }
  }
  if (!body) return { error: "That paste had a subject but no message. Please paste the full message." };
  const warnings = [];
  if (/https?:\/\/|www\./i.test(body)) {
    warnings.push("This message contains a link. Cold outreach with links can look like spam — check it before approving.");
  }
  if (/[$£€]\s?\d|\b\d+\s?(dollars|pounds|euros|naira)\b/i.test(body)) {
    warnings.push("This message mentions a price. Resultora's rule is no price in the first message — check it before approving.");
  }
  if (/guarantee|guaranteed|double your|100%|risk[- ]free/i.test(body)) {
    warnings.push("This message makes a guarantee-style promise. Check it before approving — never promise results.");
  }
  if (!body.includes(OPT_OUT)) {
    body = body + "\n\n" + signOff(user, settings);
  } else if (settings && settings.business_address &&
             !body.includes(settings.business_address)) {
    body = body.replace(OPT_OUT,
      settings.business_address + "\n\n" + OPT_OUT);
  }
  return { subject, body: body.slice(0, 5000), warnings };
}

async function handleDraftPaste(db, user, request, id) {
  const draft = await ownDraft(db, user, id);
  if (!draft) return fail(404, "That draft was not found on your list.");
  if (draft.business_status === "contacted") {
    return fail(409, "This business has already been emailed, so the first draft cannot be changed.");
  }
  const body = await readBody(request) || {};
  const settings = await getSettings(db);
  const parsed = parsePastedMessage(body.text, user, settings,
    draft.subject, draft.business_name);
  if (parsed.error) return fail(400, parsed.error);
  await db.prepare(
    `UPDATE drafts
     SET subject = ?, body = ?, status = 'draft', approved_at = NULL,
         updated_at = ?
     WHERE id = ? AND created_by = ?`
  ).bind(parsed.subject, parsed.body, nowIso(), id, user.id).run();
  const listing = await listBusinesses(db, user);
  const updated = listing.businesses.find((b) => b.draft && b.draft.id === id);
  return json({ ok: true,
    message: "Message auto-filled into the draft. Read it, tick the three checks, then Approve or Approve & send. Nothing has been sent.",
    warnings: parsed.warnings,
    draft: updated ? updated.draft : null, ...listing });
}

// Approve all of MY drafts that have an email: ticks all three
// checks + approved. Skips are counted with plain reasons.
async function handleDraftApproveAll(db, user) {
  const { results } = await db.prepare(
    `SELECT d.id AS draft_id, d.status AS draft_status, d.body AS draft_body,
            b.id AS business_id, b.name AS business_name, b.email,
            b.domain, b.business_key, b.status AS business_status
     FROM drafts d JOIN businesses b ON b.id = d.business_id
     WHERE d.created_by = ?
     ORDER BY b.score DESC, b.created_at DESC`
  ).bind(user.id).all();
  let approved = 0, alreadyApproved = 0;
  const skipped = {};
  const skip = (reason) => { skipped[reason] = (skipped[reason] || 0) + 1; };
  for (const row of results) {
    if (row.draft_status === "rejected") { skip("rejected"); continue; }
    if (!validEmail(row.email || "")) { skip("no_email"); continue; }
    if (row.business_status === "contacted") { skip("already_contacted"); continue; }
    if (!String(row.draft_body || "").trim()) { skip("empty_message"); continue; }
    if (await stopRowFor(db, row)) { skip("do_not_contact"); continue; }
    const sent = await db.prepare(
      `SELECT id FROM sent_emails
       WHERE business_id = ? AND kind = 'first' AND status <> 'failed' LIMIT 1`
    ).bind(row.business_id).first();
    if (sent) { skip("already_sent"); continue; }
    if (row.draft_status === "approved") { alreadyApproved += 1; continue; }
    await db.prepare(
      `UPDATE drafts
       SET still_open = 1, independent = 1, right_person = 1,
           status = 'approved', approved_at = ?, updated_at = ?
       WHERE id = ? AND created_by = ?`
    ).bind(nowIso(), nowIso(), row.draft_id, user.id).run();
    approved += 1;
  }
  const listing = await listBusinesses(db, user);
  const skippedTotal = Object.values(skipped).reduce((a, n) => a + n, 0);
  return json({ ok: true, approved, already_approved: alreadyApproved,
    skipped, skipped_total: skippedTotal,
    message: `Approved ${approved} draft(s)` +
      (alreadyApproved ? `, ${alreadyApproved} already approved` : "") +
      (skippedTotal ? `, skipped ${skippedTotal} (see reasons)` : "") +
      ". Nothing has been sent yet — use Send all approved when ready.",
    ...listing });
}

// ------------------------------------------------------------
// Complete app: sending, follow-ups, replies, reports, tools
// A person must approve + tap Send for EVERY email. The
// scheduled job only prepares follow-up drafts and checks for
// replies; it never sends anything.
// ------------------------------------------------------------

const headerSafe = (v, max = 300) =>
  cleanText(String(v ?? "").replace(/[\r\n]+/g, " "), max);

async function stopRowFor(db, business) {
  return db.prepare(
    `SELECT id FROM do_not_contact
     WHERE lower(business_key) = lower(?)
        OR (? <> '' AND lower(email) = lower(?))
        OR (? <> '' AND lower(domain) = lower(?))`
  ).bind(business.business_key || "", business.email || "", business.email || "",
         business.domain || "", business.domain || "").first();
}

async function addStop(db, business, reason, userId) {
  const now = nowIso();
  const inserts = [];
  if (business.business_key) inserts.push(["business_key", business.business_key]);
  if (business.email) inserts.push(["email", business.email.toLowerCase()]);
  if (business.domain) inserts.push(["domain", business.domain.toLowerCase()]);
  for (const [col, val] of inserts) {
    try {
      await db.prepare(
        `INSERT INTO do_not_contact (id, ${col}, reason, created_by, created_at)
         VALUES (?, ?, ?, ?, ?)`
      ).bind(crypto.randomUUID(), val, reason, userId || null, now).run();
    } catch { /* already blocked: permanent either way */ }
  }
  await db.prepare(
    `UPDATE follow_ups SET status = 'cancelled', updated_at = ?
     WHERE business_id = ? AND status IN ('scheduled','due','approved','snoozed')`
  ).bind(now, business.id).run();
  await db.prepare(
    "UPDATE businesses SET status = 'stopped', updated_at = ? WHERE id = ?"
  ).bind(now, business.id).run();
}

// Shared send gate. Returns {settings, gmail} or {failResponse}.
async function sendGate(db, user, gmailId) {
  const settings = await getSettings(db);
  if (!settings || !settings.real_sending) {
    return { failResponse: fail(403,
      "Real sending is Off. The owner must turn Real sending On before any email can go to a business.") };
  }
  if (settings.paused) {
    return { failResponse: fail(403,
      "Paused for everyone: the owner has paused all sending. Ask the owner to lift the pause.") };
  }
  if (!cleanText(settings.business_name, 120) ||
      !cleanText(settings.business_address, 300)) {
    return { failResponse: fail(400,
      "Before sending, the owner must save the business name and real business address on My page. They go at the end of every email.") };
  }
  const gmail = await db.prepare(
    "SELECT * FROM gmail_accounts WHERE id = ? AND owner_id = ?"
  ).bind(gmailId, user.id).first();
  if (!gmail) return { failResponse: fail(404, "That Gmail was not found on your list.") };
  if (gmail.status !== "connected" || !gmail.refresh_token_encrypted) {
    return { failResponse: fail(400, "Connect that Gmail first, then send.") };
  }
  const sentToday = gmail.sent_date === lagosDate() ? (gmail.sent_today || 0) : 0;
  const limit = effectiveDailyLimit(gmail);
  if (sentToday >= limit) {
    return { failResponse: fail(429,
      `That Gmail has reached today's limit (${sentToday} of ${limit}` +
      (gmail.warmup_enabled ? ", warm-up day " + (gmail.warmup_day || 0) + " of 21" : "") +
      "). Choose another Gmail or wait until tomorrow.") };
  }
  return { settings, gmail, sentToday, limit };
}

// Claim one of today's sends atomically-ish (single UPDATE with
// the limit in the WHERE), so two taps cannot both pass.
async function claimDailySend(db, gmail) {
  const today = lagosDate();
  const limit = effectiveDailyLimit(gmail);
  const result = await db.prepare(
    `UPDATE gmail_accounts
     SET sent_today = CASE WHEN sent_date = ? THEN sent_today + 1 ELSE 1 END,
         sent_date = ?, updated_at = ?
     WHERE id = ? AND (sent_date <> ? OR sent_today < ?)`
  ).bind(today, today, nowIso(), gmail.id, today, limit).run();
  return !!(result.meta && result.meta.changes > 0);
}
async function releaseDailySend(db, gmail) {
  await db.prepare(
    `UPDATE gmail_accounts
     SET sent_today = MAX(0, sent_today - 1), updated_at = ?
     WHERE id = ? AND sent_date = ?`
  ).bind(nowIso(), gmail.id, lagosDate()).run();
}

async function gmailSendMessage(db, env, gmail, { to, subject, body, threadId }) {
  const config = googleConfig(env);
  if (!config) throw new Error("gmail_not_setup");
  const accessToken = await freshAccessToken(db, config, gmail);
  if (!accessToken) throw new Error("gmail_reconnect");
  const lines = [
    "From: " + headerSafe(gmail.email),
    "To: " + headerSafe(to),
    "Subject: " + headerSafe(subject, 200),
    "Content-Type: text/plain; charset=utf-8",
    "",
    String(body || "").slice(0, 8000),
  ];
  const payload = { raw: bytesToBase64Url(new TextEncoder().encode(lines.join("\r\n"))) };
  if (threadId) payload.threadId = threadId;
  const res = await fetch(
    "https://gmail.googleapis.com/gmail/v1/users/me/messages/send", {
      method: "POST",
      headers: {
        Authorization: "Bearer " + accessToken,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
    });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error("gmail_send_failed");
  return { id: data.id || "", threadId: data.threadId || threadId || "" };
}

// Insert the claim row BEFORE calling Gmail. Unique partial
// indexes make a double-click / retry fail instead of sending twice.
async function claimSentRow(db, fields) {
  const id = crypto.randomUUID();
  const now = nowIso();
  try {
    await db.prepare(
      `INSERT INTO sent_emails
         (id, business_id, draft_id, follow_up_id, reply_id, sender_id,
          gmail_account_id, kind, recipient, subject, body, status,
          created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'sending', ?, ?)`
    ).bind(id, fields.businessId, fields.draftId || null,
           fields.followUpId || null, fields.replyId || null,
           fields.senderId, fields.gmailId, fields.kind,
           fields.recipient, fields.subject, fields.body, now, now).run();
  } catch (err) {
    if (/unique|constraint/i.test(String(err && err.message))) return null;
    throw err;
  }
  return id;
}

async function finishSentRow(db, id, result) {
  await db.prepare(
    `UPDATE sent_emails
     SET status = 'sent', gmail_message_id = ?, gmail_thread_id = ?,
         sent_at = ?, updated_at = ?
     WHERE id = ?`
  ).bind(result.id, result.threadId, nowIso(), nowIso(), id).run();
}
async function failSentRow(db, id, message) {
  await db.prepare(
    "UPDATE sent_emails SET status = 'failed', error = ?, updated_at = ? WHERE id = ?"
  ).bind(cleanText(message, 300), nowIso(), id).run();
}

function sendErrorResponse(err) {
  if (err && err.message === "gmail_not_setup") return fail(503, GMAIL_NOT_SETUP);
  if (err && err.message === "gmail_reconnect") {
    return fail(502,
      "Google did not accept that Gmail's connection any more. Please disconnect it and connect it again. Nothing was sent.");
  }
  return fail(502, "Google could not send that email. Nothing was sent. Please try again in a few minutes.");
}

// Core first-email send. Returns {ok, status, error|message,...}
// so single send, Approve & send, and Send all approved share
// every gate and the idempotency claim. Never bypasses gates.
async function sendApprovedDraft(db, env, user, id, gmailId) {
  const draft = await db.prepare(
    `SELECT b.*, b.id AS bid, d.id AS did, d.subject AS subject,
            d.body AS body, d.status AS status,
            d.still_open AS still_open, d.independent AS independent,
            d.right_person AS right_person
     FROM drafts d JOIN businesses b ON b.id = d.business_id
     WHERE d.id = ? AND d.created_by = ?`
  ).bind(id, user.id).first();
  if (!draft) return { ok: false, status: 404,
    error: "That draft was not found on your list." };
  const business = { ...draft, id: draft.bid, email: draft.email };
  const failWith = (status, error) => ({ ok: false, status, error,
    business_name: business.name, email: business.email || "" });
  if (draft.status !== "approved") {
    return failWith(400, "Approve this draft first (tick still open, independent, right person), then send.");
  }
  if (!draft.still_open || !draft.independent || !draft.right_person) {
    return failWith(400, "Before sending, tick all three: still open, independent, and right person.");
  }
  if (!validEmail(business.email || "")) {
    return failWith(400, "This business has no public email, so it cannot be emailed. We never guess an email.");
  }
  if (await stopRowFor(db, business)) {
    return failWith(403, "This business is on the do-not-contact list, so it cannot be emailed.");
  }
  const already = await db.prepare(
    `SELECT id FROM sent_emails
     WHERE business_id = ? AND kind = 'first' AND status <> 'failed'`
  ).bind(business.id).first();
  if (already) {
    return failWith(409, "This business has already been emailed by the team, so it cannot be emailed again.");
  }
  const gate = await sendGate(db, user, cleanText(gmailId, 80));
  if (gate.failResponse) {
    const data = await gate.failResponse.clone().json().catch(() => ({}));
    return failWith(gate.failResponse.status,
      data.error || "Sending is blocked right now.");
  }
  const claimId = await claimSentRow(db, {
    businessId: business.id, draftId: draft.did, senderId: user.id,
    gmailId: gate.gmail.id, kind: "first", recipient: business.email,
    subject: draft.subject, body: draft.body,
  });
  if (!claimId) {
    return failWith(409, "This business is already being emailed or has been emailed. It will not be sent twice.");
  }
  if (!(await claimDailySend(db, gate.gmail))) {
    await failSentRow(db, claimId, "daily limit");
    return failWith(429, "That Gmail has reached today's limit. Choose another Gmail or wait until tomorrow.");
  }
  let result;
  try {
    result = await gmailSendMessage(db, env, gate.gmail, {
      to: business.email, subject: draft.subject, body: draft.body });
  } catch (err) {
    await failSentRow(db, claimId, err.message);
    await releaseDailySend(db, gate.gmail);
    const resp = sendErrorResponse(err);
    const data = await resp.clone().json().catch(() => ({}));
    return failWith(resp.status, data.error || "Google could not send that email. Nothing was sent.");
  }
  await finishSentRow(db, claimId, result);
  const now = nowIso();
  await db.prepare(
    "UPDATE businesses SET status = 'contacted', updated_at = ? WHERE id = ?"
  ).bind(now, business.id).run();
  for (const stage of [3, 7, 14]) {
    const due = new Date(Date.now() + stage * 24 * 60 * 60 * 1000).toISOString();
    try {
      await db.prepare(
        `INSERT INTO follow_ups
           (id, business_id, sent_email_id, owner_id, gmail_account_id,
            stage, due_at, status, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'scheduled', ?, ?)`
      ).bind(crypto.randomUUID(), business.id, claimId, user.id,
             gate.gmail.id, stage, due, now, now).run();
    } catch { /* already scheduled */ }
  }
  return { ok: true, status: 200, business_name: business.name,
    email: business.email, from: gate.gmail.email,
    message: `Sent to ${business.email} from ${gate.gmail.email}. Follow-ups are set for 3, 7 and 14 days — each one still needs your approval.` };
}

// POST /api/drafts/:id/send {gmail_account_id}
async function handleDraftSend(db, env, user, request, id) {
  const body = await readBody(request) || {};
  const result = await sendApprovedDraft(db, env, user, id, body.gmail_account_id);
  if (!result.ok) return fail(result.status, result.error);
  const listing = await listBusinesses(db, user);
  return json({ ok: true, message: result.message, ...listing });
}

// POST /api/drafts/:id/approve-and-send
// {gmail_account_id, subject, body, still_open, independent, right_person}
// One user action: approve (with the three ticks) then send.
async function handleDraftApproveAndSend(db, env, user, request, id) {
  const body = await readBody(request) || {};
  const draft = await ownDraft(db, user, id);
  if (!draft) return fail(404, "That draft was not found on your list.");
  const stillOpen = body.still_open !== undefined ? !!body.still_open : !!draft.still_open;
  const independent = body.independent !== undefined ? !!body.independent : !!draft.independent;
  const rightPerson = body.right_person !== undefined ? !!body.right_person : !!draft.right_person;
  if (!stillOpen || !independent || !rightPerson) {
    return fail(400,
      "Before Approve & send, tick all three: still open, independent, and right person.");
  }
  const text = body.body !== undefined ? String(body.body).slice(0, 5000) : draft.body;
  if (!text.trim()) return fail(400, "The message cannot be empty.");
  if (!validEmail(draft.business_email || "")) {
    return fail(400, "This business has no public email, so it cannot be emailed. We never guess an email.");
  }
  const stop = await stopRowFor(db, {
    business_key: draft.business_key, email: draft.business_email,
    domain: draft.business_domain });
  if (stop) {
    return fail(403, "This business is on the do-not-contact list, so it cannot be emailed.");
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
  const result = await sendApprovedDraft(db, env, user, id, body.gmail_account_id);
  if (!result.ok) {
    // Draft stays approved and ready; error says plainly why
    // nothing was sent (address missing, paused, limit, ...).
    return fail(result.status,
      "Approved, but not sent: " + result.error);
  }
  const listing = await listBusinesses(db, user);
  return json({ ok: true, message: "Approved and " +
    result.message.charAt(0).toLowerCase() + result.message.slice(1),
    ...listing });
}

// POST /api/drafts/send-all {gmail_account_id}
// Sends MY approved drafts with email, one by one, respecting
// every gate. Returns sent/skipped/failed summary with reasons.
async function handleDraftSendAll(db, env, user, request) {
  const body = await readBody(request) || {};
  const gmailId = cleanText(body.gmail_account_id, 80);
  if (!gmailId) return fail(400, "Choose which Gmail sends these emails first.");
  const { results } = await db.prepare(
    `SELECT d.id AS draft_id, d.status AS draft_status,
            b.name AS business_name, b.email, b.status AS business_status
     FROM drafts d JOIN businesses b ON b.id = d.business_id
     WHERE d.created_by = ? AND d.status = 'approved'
     ORDER BY b.score DESC, b.created_at DESC
     LIMIT 100`
  ).bind(user.id).all();
  let sent = 0, skipped = 0, failed = 0;
  const details = [];
  for (const row of results) {
    if (!validEmail(row.email || "")) {
      skipped += 1;
      details.push({ business: row.business_name, email: row.email || "",
        ok: false, skipped: true,
        reason: "No public email found, so it cannot be emailed." });
      continue;
    }
    if (row.business_status === "contacted") {
      skipped += 1;
      details.push({ business: row.business_name, email: row.email,
        ok: false, skipped: true, reason: "Already emailed by the team." });
      continue;
    }
    const result = await sendApprovedDraft(db, env, user, row.draft_id, gmailId);
    if (result.ok) {
      sent += 1;
      details.push({ business: row.business_name, email: row.email,
        ok: true, reason: result.message });
    } else if ([400, 403, 409].includes(result.status) &&
               /already|do-not-contact|no public email/i.test(result.error)) {
      skipped += 1;
      details.push({ business: row.business_name, email: row.email,
        ok: false, skipped: true, reason: result.error });
    } else {
      failed += 1;
      details.push({ business: row.business_name, email: row.email,
        ok: false, skipped: false, reason: result.error });
    }
  }
  const listing = await listBusinesses(db, user);
  const firstProblem = details.find((d) => !d.ok);
  return json({ ok: true, sent, skipped, failed, total: results.length,
    results: details,
    message: `Send all approved finished: ${sent} sent, ${skipped} skipped, ${failed} failed` +
      (results.length === 0
        ? ". There were no approved drafts. Approve drafts first."
        : firstProblem && sent === 0
          ? ". First problem: " + firstProblem.reason
          : "."),
    ...listing });
}

// ---------- follow-ups ----------

function composeFollowUp(business, stage, user, settings) {
  const idea = ideaById(business.problem_id);
  const signals = parseSignals(business.research_signals || "{}", business);
  const b = {
    name: business.name, city: business.city,
    nicheLabel: business.niche || "local",
    label: business.label, problemId: business.problem_id,
    businessKey: business.business_key, signals,
    websiteTitle: business.website_title || signals.title || "",
    websiteDescription: business.website_description || signals.description || "",
    copyrightYear: signals.copyright_year || null,
  };
  const knowledge = knowledgeFor(b);
  const signal = specificSignal(b, signals);
  const signalPhrase = signal.kind === "offering"
    ? `your ${signal.text}`
    : signal.kind === "street" ? `your ${signal.text} listing`
    : `${business.name} in ${business.city}`;
  const angleInfo = PROBLEM_ANGLES[business.problem_id] || PROBLEM_ANGLES.general;
  const variants = {
    3: [
      `Hello ${business.name} team — bringing this back with one useful detail, not just a chase.`,
      business.label === "True detail"
        ? `At ${signalPhrase}, ${angleInfo.observation}. That may affect ${knowledge.enquiry} when people decide on phones.`
        : `I still do not know where ${knowledge.enquiry} slow down for ${signalPhrase}, so I will not guess.`,
      fillTemplate(knowledge.ctas[0], b, signal),
    ],
    7: [
      `Hello ${business.name} team, a different angle from my first note.`,
      business.label === "True detail"
        ? `The possible money leak is simple: ${angleInfo.money}. The smallest fix may be to ${angleInfo.fix}.`
        : `For ${b.nicheLabel} businesses, the leak is often one unclear step before ${knowledge.enquiry}.`,
      "Would a free one-page check help you see if it matters?",
    ],
    14: [
      `Hello ${business.name} team, I will close the loop after this note.`,
      business.label === "True detail"
        ? `I only wrote because ${angleInfo.observation}, and that may matter for ${knowledge.enquiry}.`
        : `I only wrote to ask where ${knowledge.enquiry} feel hardest for ${signalPhrase}.`,
      "Should I close this, or send the free one-page check?",
    ],
  };
  const original = cleanText(business.original_subject, 160);
  const subject = original
    ? (/^re:/i.test(original) ? original : "Re: " + original)
    : "Re: " + (subjectVariants(b, signals, knowledge)[0] || business.name);
  return {
    subject,
    body: variants[stage].join("\n\n") + "\n\n" + signOff(user, settings),
    angle: stage === 3 ? "observation" : stage === 7 ? "money_leak" : "helpful",
  };
}

// Prepare due follow-up drafts. Never sends. Stops on reply/stop.
async function prepareFollowUps(db) {
  const settings = await getSettings(db);
  if (settings && settings.paused) return { prepared: 0, paused: true };
  const { results } = await db.prepare(
    `SELECT f.*, b.name, b.city, b.niche, b.label, b.problem_id,
            b.business_key, b.email, b.domain, b.research_signals,
            b.website_title, b.website_description,
            s.subject AS original_subject, u.name AS owner_name
     FROM follow_ups f
     JOIN businesses b ON b.id = f.business_id
     JOIN sent_emails s ON s.id = f.sent_email_id
     JOIN users u ON u.id = f.owner_id
     WHERE f.status IN ('scheduled','snoozed') AND f.due_at <= ?
     ORDER BY f.due_at ASC LIMIT 100`
  ).bind(nowIso()).all();
  let prepared = 0;
  for (const f of results) {
    const replied = await db.prepare(
      `SELECT id FROM replies WHERE business_id = ?
         AND intent NOT IN ('auto_reply') LIMIT 1`
    ).bind(f.business_id).first();
    if (replied || await stopRowFor(db, f)) {
      await db.prepare(
        "UPDATE follow_ups SET status = 'cancelled', updated_at = ? WHERE id = ?"
      ).bind(nowIso(), f.id).run();
      continue;
    }
    const draft = composeFollowUp(f, f.stage, { name: f.owner_name }, settings);
    await db.prepare(
      `UPDATE follow_ups SET status = 'due', subject = ?, body = ?, updated_at = ?
       WHERE id = ? AND status IN ('scheduled','snoozed')`
    ).bind(draft.subject, draft.body, nowIso(), f.id).run();
    prepared++;
  }
  return { prepared };
}

function publicFollowUp(row) {
  return {
    id: row.id, business_id: row.business_id, business_name: row.business_name,
    business_email: row.business_email, niche: row.niche, stage: row.stage,
    due_at: row.due_at, subject: row.subject, body: row.body,
    status: row.status, gmail_account_id: row.gmail_account_id,
    approved_at: row.approved_at, sent_at: row.sent_at,
  };
}
async function listFollowUps(db, user) {
  const { results } = await db.prepare(
    `SELECT f.*, b.name AS business_name, b.email AS business_email, b.niche
     FROM follow_ups f JOIN businesses b ON b.id = f.business_id
     WHERE f.owner_id = ? AND f.status IN ('due','approved','scheduled','snoozed')
     ORDER BY f.due_at ASC LIMIT 200`
  ).bind(user.id).all();
  return results.map(publicFollowUp);
}
async function ownFollowUp(db, user, id) {
  return db.prepare(
    `SELECT f.*, b.name AS business_name, b.email AS business_email,
            b.business_key, b.domain, b.niche
     FROM follow_ups f JOIN businesses b ON b.id = f.business_id
     WHERE f.id = ? AND f.owner_id = ?`
  ).bind(id, user.id).first();
}

async function handleFollowUpAction(db, env, user, request, id, action) {
  const f = await ownFollowUp(db, user, id);
  if (!f) return fail(404, "That follow-up was not found on your list.");
  const body = await readBody(request) || {};
  if (action === "patch") {
    if (["sent", "cancelled", "sending"].includes(f.status)) {
      return fail(400, "That follow-up can no longer be changed.");
    }
    const sets = [], values = [];
    if (body.subject !== undefined) { sets.push("subject = ?"); values.push(cleanText(body.subject, 200)); }
    if (body.body !== undefined) {
      const text = String(body.body).slice(0, 5000);
      if (!text.trim()) return fail(400, "The message cannot be empty.");
      sets.push("body = ?"); values.push(text);
      if (f.status === "approved") sets.push("status = 'due'", "approved_at = NULL");
    }
    if (body.gmail_account_id !== undefined) {
      sets.push("gmail_account_id = ?"); values.push(cleanText(body.gmail_account_id, 80) || null);
    }
    if (!sets.length) return fail(400, "Nothing to change.");
    sets.push("updated_at = ?"); values.push(nowIso(), id, user.id);
    await db.prepare(
      `UPDATE follow_ups SET ${sets.join(", ")} WHERE id = ? AND owner_id = ?`
    ).bind(...values).run();
    return json({ ok: true, follow_ups: await listFollowUps(db, user) });
  }
  if (action === "reject") {
    await db.prepare(
      `UPDATE follow_ups SET status = 'rejected', updated_at = ?
       WHERE id = ? AND owner_id = ? AND status IN ('due','approved','scheduled','snoozed')`
    ).bind(nowIso(), id, user.id).run();
    return json({ ok: true, follow_ups: await listFollowUps(db, user),
      message: "Follow-up rejected. It will not be sent." });
  }
  if (action === "approve") {
    if (f.status !== "due" && f.status !== "approved") {
      return fail(400, "That follow-up is not due yet.");
    }
    const text = body.body !== undefined ? String(body.body).slice(0, 5000) : f.body;
    if (!text.trim()) return fail(400, "The message cannot be empty.");
    await db.prepare(
      `UPDATE follow_ups SET status = 'approved', body = ?, subject = ?,
         approved_at = ?, updated_at = ? WHERE id = ? AND owner_id = ?`
    ).bind(text, body.subject !== undefined ? cleanText(body.subject, 200) : f.subject,
           nowIso(), nowIso(), id, user.id).run();
    return json({ ok: true, follow_ups: await listFollowUps(db, user),
      message: "Follow-up approved. Tap Send when you are ready — nothing has been sent yet." });
  }
  // send
  if (f.status !== "approved") {
    return fail(400, "Approve this follow-up first, then send.");
  }
  const business = { id: f.business_id, business_key: f.business_key,
                     email: f.business_email, domain: f.domain };
  if (await stopRowFor(db, business)) {
    return fail(403, "This business is on the do-not-contact list, so it cannot be emailed.");
  }
  const replied = await db.prepare(
    `SELECT id FROM replies WHERE business_id = ? AND intent NOT IN ('auto_reply') LIMIT 1`
  ).bind(f.business_id).first();
  if (replied) {
    await db.prepare(
      "UPDATE follow_ups SET status = 'cancelled', updated_at = ? WHERE id = ?"
    ).bind(nowIso(), id).run();
    return fail(409, "This business already replied, so follow-ups have stopped.");
  }
  const gmailId = cleanText(body.gmail_account_id, 80) || f.gmail_account_id;
  const gate = await sendGate(db, user, gmailId);
  if (gate.failResponse) return gate.failResponse;
  const claim = await db.prepare(
    `UPDATE follow_ups SET status = 'sending', gmail_account_id = ?, updated_at = ?
     WHERE id = ? AND owner_id = ? AND status = 'approved'`
  ).bind(gate.gmail.id, nowIso(), id, user.id).run();
  if (!claim.meta || claim.meta.changes === 0) {
    return fail(409, "That follow-up is already being sent or has been sent.");
  }
  const claimId = await claimSentRow(db, {
    businessId: f.business_id, followUpId: f.id, senderId: user.id,
    gmailId: gate.gmail.id, kind: "follow_up", recipient: f.business_email,
    subject: f.subject, body: f.body,
  });
  if (!claimId) {
    return fail(409, "That follow-up has already been sent. It will not be sent twice.");
  }
  if (!(await claimDailySend(db, gate.gmail))) {
    await failSentRow(db, claimId, "daily limit");
    await db.prepare(
      "UPDATE follow_ups SET status = 'approved', updated_at = ? WHERE id = ?"
    ).bind(nowIso(), id).run();
    return fail(429, "That Gmail has reached today's limit. Choose another Gmail or wait until tomorrow.");
  }
  let result;
  try {
    const first = await db.prepare(
      "SELECT gmail_thread_id FROM sent_emails WHERE id = ?"
    ).bind(f.sent_email_id).first();
    result = await gmailSendMessage(db, env, gate.gmail, {
      to: f.business_email, subject: f.subject, body: f.body,
      threadId: first && first.gmail_thread_id ? first.gmail_thread_id : "" });
  } catch (err) {
    await failSentRow(db, claimId, err.message);
    await releaseDailySend(db, gate.gmail);
    await db.prepare(
      "UPDATE follow_ups SET status = 'approved', updated_at = ? WHERE id = ?"
    ).bind(nowIso(), id).run();
    return sendErrorResponse(err);
  }
  await finishSentRow(db, claimId, result);
  await db.prepare(
    "UPDATE follow_ups SET status = 'sent', sent_at = ?, updated_at = ? WHERE id = ?"
  ).bind(nowIso(), nowIso(), id).run();
  return json({ ok: true, follow_ups: await listFollowUps(db, user),
    message: `Follow-up sent to ${f.business_email} from ${gate.gmail.email}.` });
}

// ---------- replies ----------

const REPLY_INTENTS = ["interested", "question", "price", "free_check",
  "robot", "where", "real", "not_now", "wrong_person",
  "already_has_someone", "wants_call", "no_calls", "stop",
  "angry_legal_sad", "auto_reply", "unsure"];

function classifyReplyRules(text) {
  const t = " " + String(text || "").toLowerCase().replace(/\s+/g, " ") + " ";
  if (/out of office|automatic reply|auto-reply|away from (the )?office|on (annual )?leave|will return on/.test(t)) return "auto_reply";
  if (/no thanks|stop emailing|unsubscribe|remove me|do not (email|contact)|not interested|leave me alone/.test(t)) return "stop";
  if (/lawyer|legal action|sue you|court|harassment|my (husband|wife|mother|father) (died|passed)|bereavement|funeral/.test(t)) return "angry_legal_sad";
  if (/how much|what.*(price|cost|charge)|pricing|your rates|quote/.test(t)) return "price";
  if (/is (it|the check|this) free|free check|do you charge for/.test(t)) return "free_check";
  if (/are you (a )?(robot|bot|ai)|is this (a )?(robot|bot|automated)|real person/.test(t)) return "robot";
  if (/where are you|where.*based|which country|your location/.test(t)) return "where";
  if (/are you real|is this (real|a scam|legit)|prove you/.test(t)) return "real";
  if (/no calls|don'?t call|do not call|email only|only email/.test(t)) return "no_calls";
  if (/call me|book a call|phone call|let'?s talk|speak (on|by) phone|schedule a call/.test(t)) return "wants_call";
  if (/wrong person|not my (job|department)|contact .* instead|speak to|reach out to|email .* instead/.test(t)) return "wrong_person";
  if (/already (have|has|work with)|we have (someone|an agency|a company)|our (agency|developer|marketing)/.test(t)) return "already_has_someone";
  if (/not now|next (month|year|quarter)|try (again|later)|in a few (weeks|months)|after (christmas|the holidays)|busy right now/.test(t)) return "not_now";
  if (/interested|sounds good|tell me more|yes please|send (me )?(the|more)|let'?s do it|go ahead/.test(t)) return "interested";
  if (t.includes("?")) return "question";
  if (/[^\x00-\x7F]{4,}/.test(String(text || ""))) return "unsure";
  return "unsure";
}

async function classifyReply(env, text) {
  const rule = classifyReplyRules(text);
  if (!env.AI || typeof env.AI.run !== "function") return rule;
  try {
    const { text: labelText } = await runWorkersAi(env, [
      { role: "system", content:
        "Classify this business email reply into exactly one label: " +
        REPLY_INTENTS.join(", ") +
        ". Answer with only the label. Stop/clear-no is 'stop'. " +
        "Angry, legal or sad news is 'angry_legal_sad'." },
      { role: "user", content: String(text || "").slice(0, 2000) },
    ], 20, 8000);
    const label = labelText.trim().toLowerCase();
    // Safety labels from rules always win over the AI.
    if (["stop", "angry_legal_sad", "auto_reply"].includes(rule)) return rule;
    return REPLY_INTENTS.includes(label) ? label : rule;
  } catch {
    return rule;
  }
}

function snoozeDateFor(text) {
  const t = String(text || "").toLowerCase();
  const now = Date.now();
  const day = 24 * 60 * 60 * 1000;
  if (/next year/.test(t)) return new Date(now + 60 * day).toISOString();
  if (/next month|in a month/.test(t)) return new Date(now + 30 * day).toISOString();
  if (/few weeks|next quarter/.test(t)) return new Date(now + 21 * day).toISOString();
  if (/next week/.test(t)) return new Date(now + 7 * day).toISOString();
  return new Date(now + 14 * day).toISOString();
}

// Spec answers. Returns {body, needsPerson, noReply}.
function draftReplyAnswer(intent, business, user, settings, replyText) {
  const idea = ideaById(business.problem_id);
  const signals = parseSignals(business.research_signals || "{}", business);
  const knowledge = knowledgeFor({
    name: business.name, city: business.city || "",
    nicheLabel: business.niche || "local", signals,
  });
  const signal = specificSignal({
    name: business.name, city: business.city || "",
    nicheLabel: business.niche || "local", signals,
  }, signals);
  const hello = `Hello ${business.name} team, thank you for replying.`;
  const sign = "\n\n" + signOff(user, settings);
  switch (intent) {
    case "stop":
      return { body: "", noReply: true };
    case "angry_legal_sad":
      return { body: "", needsPerson: true };
    case "auto_reply":
      return { body: "", noReply: true };
    case "unsure":
      return { body: "", needsPerson: true };
    case "price":
      return { body: hello + "\n\nIt depends on what you need, so I don't want to guess. " +
        "Can I ask what you'd like to change first?" + sign };
    case "free_check":
      return { body: hello + "\n\nYes, it's free, and we won't bill you for it. " +
        "If you want us to do any work after that, we agree on it first.\n\n" +
        "Shall I send the free one-page check?" + sign };
    case "robot":
      return { body: hello + "\n\nSoftware helps write our messages, and a person reads and approves each one.\n\n" +
        "Would you like me to send the free one-page check?" + sign };
    case "where":
      return { body: hello + "\n\nWe are a small team in Lagos, Nigeria, and we work online, " +
        "so we help businesses in other places by email and calls.\n\n" +
        "Would the free one-page check be useful?" + sign };
    case "real":
      return { body: hello + "\n\nYes, we are real. We are " +
        ((settings && settings.business_name) || "Resultora") +
        ", a small team in Lagos, Nigeria, working online. " +
        "We never ask for passwords or card details by email.\n\n" +
        "Would you like the free one-page check first?" + sign };
    case "interested":
      return { body: hello + "\n\n" +
        (business.label === "True detail"
          ? `The one idea is this: ${idea.title.toLowerCase()}. ` +
            `For ${signal.kind === "offering" ? "your " + signal.text : business.name}, that may mean ${idea.cost.charAt(0).toLowerCase()}${idea.cost.slice(1)}`
          : `The idea is to find where ${knowledge.enquiry} slow down, then fix that one step first.`) +
        "\n\nI can send a free one-page check, a short sample, or we can have a 10-minute call. " +
        "Which would you like first?" + sign };
    case "not_now":
      return { body: hello + "\n\nNo problem at all. I will wait and write again later. " +
        "Is there a better time for you?" + sign };
    case "wrong_person":
      return { body: hello + "\n\nThank you for telling me, and sorry for writing to the wrong person. " +
        "Please, how can I reach the right person?" + sign };
    case "already_has_someone":
      return { body: hello + "\n\nThat is fine, and I respect that. " +
        `If ${knowledge.enquiry} ever feel slower than they should, what is the part that frustrates you most?` + sign };
    case "wants_call":
      return { body: hello + "\n\nHappy to talk. I can call between 3pm and 8pm Lagos time, " +
        "Monday to Friday. Please tell me your time zone and a time that suits you in that window, " +
        "and I will confirm it in your time." + sign };
    case "no_calls":
      return { body: hello + "\n\nOf course, email only — I will not call. " +
        "Shall I send the free one-page check here by email?" + sign };
    case "question":
    default:
      return { body: hello + "\n\nThank you for your question. " +
        "The short answer is that we help with one clear thing first, " +
        "and we agree everything before any work starts. " +
        `For ${business.name}, I would start by checking the path to ${knowledge.enquiry}. ` +
        "The free one-page check shows exactly what we found, with no bill.\n\n" +
        "What would you like to change first?" + sign };
  }
}

function decodeGmailBody(payload) {
  const decode = (data) => {
    try {
      const b64 = String(data).replace(/-/g, "+").replace(/_/g, "/");
      return new TextDecoder().decode(base64ToBytes(b64));
    } catch { return ""; }
  };
  if (!payload) return "";
  if (payload.body && payload.body.data && payload.mimeType !== "text/html") {
    return decode(payload.body.data);
  }
  for (const part of payload.parts || []) {
    if (part.mimeType === "text/plain" && part.body && part.body.data) {
      return decode(part.body.data);
    }
  }
  for (const part of payload.parts || []) {
    const inner = decodeGmailBody(part);
    if (inner) return inner;
  }
  if (payload.body && payload.body.data) return stripTags(decode(payload.body.data));
  return "";
}
function gmailHeader(message, name) {
  const headers = (message.payload && message.payload.headers) || [];
  const found = headers.find((h) => h.name.toLowerCase() === name.toLowerCase());
  return found ? found.value : "";
}

// Check replies for one Gmail. ONLY threads Resultora sent.
async function checkRepliesForGmail(db, env, gmail) {
  const config = googleConfig(env);
  if (!config) return { checked: 0, found: 0 };
  if (!String(gmail.scopes || "").includes("gmail.readonly")) {
    return { checked: 0, found: 0, skipped: "no_readonly" };
  }
  const accessToken = await freshAccessToken(db, config, gmail);
  if (!accessToken) return { checked: 0, found: 0, skipped: "reconnect" };
  const auth = { Authorization: "Bearer " + accessToken };
  const { results: sentRows } = await db.prepare(
    `SELECT s.*, b.name AS business_name, b.label, b.problem_id,
            b.business_key, b.domain, b.email AS business_email,
            b.city, b.niche, b.research_signals,
            u.name AS sender_name
     FROM sent_emails s
     JOIN businesses b ON b.id = s.business_id
     JOIN users u ON u.id = s.sender_id
     WHERE s.gmail_account_id = ? AND s.status = 'sent'
     ORDER BY s.sent_at DESC LIMIT 100`
  ).bind(gmail.id).all();
  const settings = await getSettings(db);
  let found = 0;
  for (const sent of sentRows) {
    let messages = [];
    try {
      if (sent.gmail_thread_id) {
        const res = await fetch(
          "https://gmail.googleapis.com/gmail/v1/users/me/threads/" +
            encodeURIComponent(sent.gmail_thread_id) + "?format=full",
          { headers: auth });
        if (!res.ok) continue;
        const data = await res.json().catch(() => ({}));
        messages = data.messages || [];
      } else {
        const q = encodeURIComponent(
          `from:${sent.recipient} subject:${sent.subject}`);
        const res = await fetch(
          "https://gmail.googleapis.com/gmail/v1/users/me/messages?q=" + q,
          { headers: auth });
        if (!res.ok) continue;
        const data = await res.json().catch(() => ({}));
        for (const ref of (data.messages || []).slice(0, 5)) {
          const one = await fetch(
            "https://gmail.googleapis.com/gmail/v1/users/me/messages/" +
              encodeURIComponent(ref.id) + "?format=full",
            { headers: auth });
          if (one.ok) messages.push(await one.json().catch(() => ({})));
        }
      }
    } catch { continue; }
    for (const message of messages) {
      if (!message.id || message.id === sent.gmail_message_id) continue;
      const from = cleanEmail((gmailHeader(message, "From").match(/<([^>]+)>/) || [])[1] ||
        gmailHeader(message, "From"));
      if (!from || from === gmail.email.toLowerCase()) continue;
      // Only the business we emailed, in a thread we started.
      if (from !== String(sent.recipient).toLowerCase()) continue;
      const exists = await db.prepare(
        "SELECT id FROM replies WHERE gmail_message_id = ?"
      ).bind(message.id).first();
      if (exists) continue;
      const bodyText = (decodeGmailBody(message.payload) || message.snippet || "")
        .slice(0, 8000);
      const intent = await classifyReply(env, bodyText);
      const business = { id: sent.business_id, name: sent.business_name,
        label: sent.label, problem_id: sent.problem_id,
        business_key: sent.business_key, domain: sent.domain,
        email: sent.business_email, city: sent.city, niche: sent.niche,
        research_signals: sent.research_signals };
      const answer = draftReplyAnswer(intent, business,
        { name: sent.sender_name }, settings, bodyText);
      const status = answer.noReply ? "no_reply_needed"
        : answer.needsPerson ? "needs_person" : "new";
      const now = nowIso();
      await db.prepare(
        `INSERT INTO replies
           (id, business_id, sent_email_id, owner_id, gmail_account_id,
            gmail_message_id, gmail_thread_id, from_email, subject, body,
            intent, draft_subject, draft_body, status, needs_person,
            snooze_until, received_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(crypto.randomUUID(), sent.business_id, sent.id, sent.sender_id,
             gmail.id, message.id, message.threadId || sent.gmail_thread_id,
             from, headerSafe(gmailHeader(message, "Subject"), 200),
             bodyText, intent,
             "Re: " + headerSafe(sent.subject, 180), answer.body || "",
             status, answer.needsPerson ? 1 : 0,
             intent === "not_now" ? snoozeDateFor(bodyText) : null,
             message.internalDate
               ? new Date(Number(message.internalDate)).toISOString() : now,
             now, now).run();
      found++;
      if (intent === "stop") {
        await addStop(db, business, "Business replied: stop / no thanks", sent.sender_id);
      } else if (intent === "angry_legal_sad") {
        await db.prepare(
          `UPDATE follow_ups SET status = 'cancelled', updated_at = ?
           WHERE business_id = ? AND status IN ('scheduled','due','approved','snoozed')`
        ).bind(now, sent.business_id).run();
        await db.prepare(
          "UPDATE businesses SET status = 'needs_person', updated_at = ? WHERE id = ?"
        ).bind(now, sent.business_id).run();
      } else if (intent === "not_now") {
        await db.prepare(
          `UPDATE follow_ups SET status = 'snoozed', due_at = ?, updated_at = ?
           WHERE business_id = ? AND status IN ('scheduled','due','approved')`
        ).bind(snoozeDateFor(bodyText), now, sent.business_id).run();
      } else if (intent === "auto_reply") {
        await db.prepare(
          `UPDATE follow_ups SET due_at = ?, updated_at = ?
           WHERE business_id = ? AND status IN ('scheduled','due')`
        ).bind(new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString(),
               now, sent.business_id).run();
      } else {
        // Any real reply stops follow-ups.
        await db.prepare(
          `UPDATE follow_ups SET status = 'cancelled', updated_at = ?
           WHERE business_id = ? AND status IN ('scheduled','due','approved','snoozed')`
        ).bind(now, sent.business_id).run();
        await db.prepare(
          "UPDATE businesses SET status = 'replied', updated_at = ? WHERE id = ?"
        ).bind(now, sent.business_id).run();
      }
    }
  }
  return { checked: sentRows.length, found };
}

async function checkAllReplies(db, env, userId) {
  const query = userId
    ? "SELECT * FROM gmail_accounts WHERE owner_id = ? AND status = 'connected'"
    : "SELECT * FROM gmail_accounts WHERE status = 'connected'";
  const stmt = db.prepare(query);
  const { results } = userId ? await stmt.bind(userId).all() : await stmt.all();
  let found = 0, checked = 0, skipped = 0;
  for (const gmail of results) {
    const r = await checkRepliesForGmail(db, env, gmail);
    found += r.found; checked += r.checked;
    if (r.skipped) skipped++;
  }
  return { found, checked, skipped, gmails: results.length };
}

function publicReply(row) {
  return {
    id: row.id, business_id: row.business_id, business_name: row.business_name,
    niche: row.niche, from_email: row.from_email, subject: row.subject,
    body: row.body, intent: row.intent, draft_subject: row.draft_subject,
    draft_body: row.draft_body, status: row.status,
    needs_person: !!row.needs_person, snooze_until: row.snooze_until,
    received_at: row.received_at, gmail_account_id: row.gmail_account_id,
  };
}
async function listReplies(db, user) {
  const { results } = await db.prepare(
    `SELECT r.*, b.name AS business_name, b.niche
     FROM replies r JOIN businesses b ON b.id = r.business_id
     WHERE r.owner_id = ? ORDER BY r.created_at DESC LIMIT 200`
  ).bind(user.id).all();
  return results.map(publicReply);
}

async function handleReplyAction(db, env, user, request, id, action) {
  const reply = await db.prepare(
    `SELECT r.*, b.name AS business_name, b.email AS business_email,
            b.business_key, b.domain
     FROM replies r JOIN businesses b ON b.id = r.business_id
     WHERE r.id = ? AND r.owner_id = ?`
  ).bind(id, user.id).first();
  if (!reply) return fail(404, "That reply was not found on your list.");
  const body = await readBody(request) || {};
  if (action === "patch") {
    if (["sent", "sending"].includes(reply.status)) {
      return fail(400, "That answer can no longer be changed.");
    }
    const sets = [], values = [];
    if (body.draft_subject !== undefined) {
      sets.push("draft_subject = ?"); values.push(cleanText(body.draft_subject, 200));
    }
    if (body.draft_body !== undefined) {
      const text = String(body.draft_body).slice(0, 5000);
      if (!text.trim()) return fail(400, "The answer cannot be empty.");
      sets.push("draft_body = ?"); values.push(text);
      if (reply.status === "approved") sets.push("status = 'new'");
      if (reply.status === "needs_person") sets.push("status = 'new'", "needs_person = 0");
    }
    if (!sets.length) return fail(400, "Nothing to change.");
    sets.push("updated_at = ?"); values.push(nowIso(), id, user.id);
    await db.prepare(
      `UPDATE replies SET ${sets.join(", ")} WHERE id = ? AND owner_id = ?`
    ).bind(...values).run();
    return json({ ok: true, replies: await listReplies(db, user) });
  }
  if (action === "reject") {
    await db.prepare(
      `UPDATE replies SET status = 'rejected', updated_at = ?
       WHERE id = ? AND owner_id = ? AND status IN ('new','approved','needs_person')`
    ).bind(nowIso(), id, user.id).run();
    return json({ ok: true, replies: await listReplies(db, user),
      message: "Answer rejected. Nothing will be sent." });
  }
  if (action === "approve") {
    if (!["new", "approved"].includes(reply.status)) {
      return fail(400, reply.status === "needs_person"
        ? "A person must write this answer first. Edit the draft, then approve."
        : "That answer cannot be approved now.");
    }
    const text = body.draft_body !== undefined
      ? String(body.draft_body).slice(0, 5000) : reply.draft_body;
    if (!text.trim()) return fail(400, "The answer cannot be empty.");
    await db.prepare(
      `UPDATE replies SET status = 'approved', draft_body = ?, draft_subject = ?,
         updated_at = ? WHERE id = ? AND owner_id = ?`
    ).bind(text,
           body.draft_subject !== undefined
             ? cleanText(body.draft_subject, 200) : reply.draft_subject,
           nowIso(), id, user.id).run();
    return json({ ok: true, replies: await listReplies(db, user),
      message: "Answer approved. Tap Send when you are ready — nothing has been sent yet." });
  }
  // send
  if (reply.status !== "approved") {
    return fail(400, "Approve this answer first, then send.");
  }
  if (reply.intent === "stop" || reply.intent === "auto_reply") {
    return fail(403, "No answer is sent for this reply.");
  }
  const business = { id: reply.business_id, business_key: reply.business_key,
                     email: reply.business_email, domain: reply.domain };
  if (await stopRowFor(db, business)) {
    return fail(403, "This business is on the do-not-contact list, so no answer can be sent.");
  }
  const gmailId = cleanText(body.gmail_account_id, 80) || reply.gmail_account_id;
  const gate = await sendGate(db, user, gmailId);
  if (gate.failResponse) return gate.failResponse;
  const claim = await db.prepare(
    `UPDATE replies SET status = 'sending', updated_at = ?
     WHERE id = ? AND owner_id = ? AND status = 'approved'`
  ).bind(nowIso(), id, user.id).run();
  if (!claim.meta || claim.meta.changes === 0) {
    return fail(409, "That answer is already being sent or has been sent.");
  }
  const claimId = await claimSentRow(db, {
    businessId: reply.business_id, replyId: reply.id, senderId: user.id,
    gmailId: gate.gmail.id, kind: "reply", recipient: reply.from_email,
    subject: reply.draft_subject, body: reply.draft_body,
  });
  if (!claimId) return fail(409, "That answer has already been sent.");
  if (!(await claimDailySend(db, gate.gmail))) {
    await failSentRow(db, claimId, "daily limit");
    await db.prepare(
      "UPDATE replies SET status = 'approved', updated_at = ? WHERE id = ?"
    ).bind(nowIso(), id).run();
    return fail(429, "That Gmail has reached today's limit. Choose another Gmail or wait until tomorrow.");
  }
  let result;
  try {
    result = await gmailSendMessage(db, env, gate.gmail, {
      to: reply.from_email, subject: reply.draft_subject,
      body: reply.draft_body, threadId: reply.gmail_thread_id || "" });
  } catch (err) {
    await failSentRow(db, claimId, err.message);
    await releaseDailySend(db, gate.gmail);
    await db.prepare(
      "UPDATE replies SET status = 'approved', updated_at = ? WHERE id = ?"
    ).bind(nowIso(), id).run();
    return sendErrorResponse(err);
  }
  await finishSentRow(db, claimId, result);
  await db.prepare(
    "UPDATE replies SET status = 'sent', updated_at = ? WHERE id = ?"
  ).bind(nowIso(), id).run();
  return json({ ok: true, replies: await listReplies(db, user),
    message: `Answer sent to ${reply.from_email} from ${gate.gmail.email}.` });
}

// ---------- reports / dashboard ----------

async function countOne(db, sql, ...params) {
  const row = await db.prepare(sql).bind(...params).first();
  return row ? Number(row.n || 0) : 0;
}

async function reportsPayload(db, user) {
  const totalSent = await countOne(db,
    "SELECT COUNT(*) AS n FROM sent_emails WHERE status = 'sent'");
  const stillTesting = totalSent < 300;
  const members = await db.prepare(
    `SELECT u.id, u.name, u.role, u.status,
       (SELECT COUNT(*) FROM businesses b WHERE b.created_by = u.id) AS researched,
       (SELECT COUNT(*) FROM drafts d WHERE d.created_by = u.id AND d.status = 'approved') AS approved,
       (SELECT COUNT(*) FROM sent_emails s WHERE s.sender_id = u.id AND s.status = 'sent') AS sent,
       (SELECT COUNT(*) FROM replies r WHERE r.owner_id = u.id) AS replies,
       (SELECT COUNT(*) FROM replies r WHERE r.owner_id = u.id AND r.intent = 'interested') AS interested
     FROM users u WHERE u.status = 'approved' ORDER BY u.created_at ASC`
  ).all();
  const niches = await db.prepare(
    `SELECT b.niche,
       COUNT(DISTINCT b.id) AS researched,
       COUNT(DISTINCT CASE WHEN s.status = 'sent' THEN s.id END) AS sent,
       COUNT(DISTINCT r.id) AS replies,
       COUNT(DISTINCT CASE WHEN r.intent = 'interested' THEN r.id END) AS interested
     FROM businesses b
     LEFT JOIN sent_emails s ON s.business_id = b.id AND s.kind = 'first'
     LEFT JOIN replies r ON r.business_id = b.id
     GROUP BY b.niche ORDER BY researched DESC`
  ).all();
  const ideaRows = await db.prepare(
    `SELECT i.id, i.title, i.active,
       COUNT(DISTINCT CASE WHEN s.status = 'sent' THEN s.id END) AS sent,
       COUNT(DISTINCT CASE WHEN r.intent = 'interested' THEN r.id END) AS interested
     FROM ideas i
     LEFT JOIN businesses b ON b.problem_id = i.id
     LEFT JOIN sent_emails s ON s.business_id = b.id AND s.kind = 'first'
     LEFT JOIN replies r ON r.business_id = b.id
     GROUP BY i.id, i.title, i.active ORDER BY sent DESC, i.title ASC`
  ).all();
  const intents = await db.prepare(
    "SELECT intent, COUNT(*) AS n FROM replies GROUP BY intent ORDER BY n DESC"
  ).all();
  return {
    ok: true,
    totals: {
      researched: await countOne(db, "SELECT COUNT(*) AS n FROM businesses"),
      true_detail: await countOne(db,
        "SELECT COUNT(*) AS n FROM businesses WHERE label = 'True detail'"),
      general: await countOne(db,
        "SELECT COUNT(*) AS n FROM businesses WHERE label = 'General'"),
      drafts_approved: await countOne(db,
        "SELECT COUNT(*) AS n FROM drafts WHERE status = 'approved'"),
      sent: totalSent,
      first_sent: await countOne(db,
        "SELECT COUNT(*) AS n FROM sent_emails WHERE status = 'sent' AND kind = 'first'"),
      followups_due: await countOne(db,
        "SELECT COUNT(*) AS n FROM follow_ups WHERE status IN ('due','approved')"),
      followups_sent: await countOne(db,
        "SELECT COUNT(*) AS n FROM follow_ups WHERE status = 'sent'"),
      replies: await countOne(db, "SELECT COUNT(*) AS n FROM replies"),
      interested: await countOne(db,
        "SELECT COUNT(*) AS n FROM replies WHERE intent = 'interested'"),
      stops: await countOne(db, "SELECT COUNT(*) AS n FROM do_not_contact"),
    },
    mine: {
      researched: await countOne(db,
        "SELECT COUNT(*) AS n FROM businesses WHERE created_by = ?", user.id),
      sent: await countOne(db,
        "SELECT COUNT(*) AS n FROM sent_emails WHERE sender_id = ? AND status = 'sent'", user.id),
      replies: await countOne(db,
        "SELECT COUNT(*) AS n FROM replies WHERE owner_id = ?", user.id),
      followups_due: await countOne(db,
        `SELECT COUNT(*) AS n FROM follow_ups
         WHERE owner_id = ? AND status IN ('due','approved')`, user.id),
    },
    members: members.results,
    niches: niches.results,
    ideas: ideaRows.results.map((r) => ({
      ...r,
      status: stillTesting ? "Still testing" : "Proven by results",
      score_boost: stillTesting || !r.sent ? 0
        : Math.round((r.interested / r.sent) * 20),
    })),
    intents: intents.results,
    still_testing: stillTesting,
    testing_note: stillTesting
      ? `Ideas are Still testing until about 300 real emails are sent (${totalSent} sent so far).`
      : "300+ emails sent: ideas with more interested replies now score higher.",
  };
}

async function dashboardPayload(db, user) {
  const reports = await reportsPayload(db, user);
  return {
    ok: true,
    totals: reports.totals,
    mine: reports.mine,
    pending_team: isOwner(user) ? await countOne(db,
      "SELECT COUNT(*) AS n FROM users WHERE status = 'pending'") : 0,
    new_replies: await countOne(db,
      `SELECT COUNT(*) AS n FROM replies
       WHERE owner_id = ? AND status IN ('new','needs_person')`, user.id),
    followups_due: reports.mine.followups_due,
    approved_ready: await countOne(db,
      `SELECT COUNT(*) AS n FROM drafts d
       JOIN businesses b ON b.id = d.business_id
       WHERE d.created_by = ? AND d.status = 'approved'
         AND b.status NOT IN ('contacted','stopped','replied')`, user.id),
  };
}

// ---------- ideas library (DB) ----------

async function ideasPayloadDb(db) {
  const groups = [];
  for (const n of NICHES) {
    let g = groups.find((x) => x.group === n.group);
    if (!g) { g = { group: n.group, niches: [] }; groups.push(g); }
    g.niches.push(n.name);
  }
  const { results } = await db.prepare(
    "SELECT * FROM ideas ORDER BY is_custom ASC, weight DESC, title ASC"
  ).all();
  const totalSent = await countOne(db,
    "SELECT COUNT(*) AS n FROM sent_emails WHERE status = 'sent'");
  return {
    ok: true,
    niche_groups: groups,
    niche_count: NICHES.length,
    source: SOURCE_NAME,
    services: SERVICES,
    ideas: results.map((r) => ({
      id: r.id, title: r.title, niches: r.niches, sign: r.sign,
      cost: r.cost, service: r.service, question: r.question,
      weight: r.weight, active: !!r.active, is_custom: !!r.is_custom,
      created_by: r.created_by,
      status: totalSent < 300 ? "Still testing" : "Proven by results",
    })),
  };
}

async function handleIdeaWrite(db, user, request, id) {
  const body = await readBody(request);
  if (!body) return fail(400, "Please send valid details.");
  const now = nowIso();
  if (!id) {
    const title = cleanText(body.title, 120);
    if (!title) return fail(400, "Please write the idea title.");
    const newId = "custom-" + crypto.randomUUID().slice(0, 8);
    await db.prepare(
      `INSERT INTO ideas (id, title, niches, sign, cost, service, question,
         weight, active, is_custom, created_by, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 5, 1, 1, ?, ?, ?)`
    ).bind(newId, title, cleanText(body.niches, 80) || "all",
           cleanText(body.sign, 500), cleanText(body.cost, 500),
           cleanText(body.service, 200), cleanText(body.question, 500),
           user.id, now, now).run();
    return json({ ok: true, ...(await ideasPayloadDb(db)),
      message: "Idea added. It is Still testing like the others." }, 201);
  }
  const idea = await db.prepare("SELECT * FROM ideas WHERE id = ?").bind(id).first();
  if (!idea) return fail(404, "That idea was not found.");
  if (!isOwner(user) && idea.created_by !== user.id) {
    return fail(403, "Only the owner or the person who added this idea can change it.");
  }
  const sets = [], values = [];
  for (const field of ["title", "niches", "sign", "cost", "service", "question"]) {
    if (body[field] !== undefined) {
      sets.push(field + " = ?"); values.push(cleanText(body[field], 500));
    }
  }
  if (body.active !== undefined) {
    sets.push("active = ?"); values.push(body.active ? 1 : 0);
  }
  if (!sets.length) return fail(400, "Nothing to change.");
  sets.push("updated_at = ?"); values.push(now, id);
  await db.prepare(`UPDATE ideas SET ${sets.join(", ")} WHERE id = ?`)
    .bind(...values).run();
  return json({ ok: true, ...(await ideasPayloadDb(db)), message: "Idea saved." });
}

// ---------- free check + test the AI ----------

async function handleFreeCheck(db, user, request) {
  const body = await readBody(request) || {};
  let url = cleanText(body.url, 300);
  if (url && !/^https?:\/\//i.test(url)) url = "https://" + url;
  if (!url || !isPublicHttpUrl(url)) {
    return fail(400, "Please write a real public website address, like example.com.");
  }
  const name = cleanText(body.name, 120) || domainOf(url);
  const candidate = { name, website: url, city: cleanText(body.city, 120) };
  const checks = await researchWebsite(candidate);
  const { problemId, found } = pickProblem(candidate, checks,
    { booking: true }, "any");
  const checkedAt = nowIso();
  const findings = (found.length ? found : ["general"]).map((id) => {
    const idea = ideaById(id);
    const proof = proofFor(id, candidate, checks, checkedAt);
    return { id, title: idea.title, proof: proof.proof, page: proof.page,
             cost: idea.cost, service: idea.service, question: idea.question };
  });
  const first = findings[0];
  const reportText = [
    `Free website check for ${name}`,
    `Website: ${url}`,
    `Checked: ${checkedAt.slice(0, 10)}`,
    "",
    "What we found:",
    ...findings.map((f) => `- ${f.title}: ${f.proof}`),
    "",
    `What it may cost: ${first.cost}`,
    `Fix this first: ${first.service}.`,
    `One question: ${first.question}`,
    "",
    "This check is free, and we won't bill you for it. " +
    "If you want us to do any work after that, we agree on it first.",
  ].join("\n");
  return json({ ok: true, name, url, checked_at: checkedAt,
    website_opens: checks.websiteOpens, title: checks.title,
    description: checks.description, findings,
    research_signals: checks.signals,
    noticed: checks.signals ? checks.signals.noticed : [],
    fix_first: first.service, report_text: reportText });
}

async function handleTestAi(db, env, user, request) {
  const body = await readBody(request) || {};
  const nicheLabel = cleanText(body.niche, 80) || "Restaurants";
  const problemId = ideaById(cleanText(body.problem_id, 60)).id;
  const settings = await getSettings(db);
  const lessonRows = await db.prepare(
    "SELECT lesson FROM ai_lessons WHERE active = 1 ORDER BY created_at ASC").all();
  const b = {
    name: cleanText(body.business_name, 120) || "Sample Business",
    city: cleanText(body.city, 120) || "Lagos",
    nicheLabel,
    label: problemId === "general" ? "General" : "True detail",
    problemId,
    problemProof: cleanText(body.detail, 800) ||
      ideaById(problemId).sign,
    businessKey: "test:" + nicheLabel + ":" + problemId + ":" +
      cleanText(body.business_name, 60),
    websiteTitle: cleanText(body.website_title, 160),
    websiteDescription: cleanText(body.facts, 300),
    copyrightYear: null,
    address: cleanText(body.address, 200),
    phone: cleanText(body.phone, 60),
    openingHours: cleanText(body.opening_hours, 120),
    signals: {
      offerings: uniqueClean(String(body.offerings || "")
        .split(/[,;]/), 8, 80),
      headings: uniqueClean([cleanText(body.heading, 100)], 4, 100),
      location: { street: cleanText(body.street, 120),
                  city: cleanText(body.city, 120) || "Lagos",
                  address: cleanText(body.address, 200) },
      opening_hours: cleanText(body.opening_hours, 120),
      phone_present: !!cleanText(body.phone, 60),
      social_present: [], social_not_found: [],
      booking_present: false, contact_form_present: false,
      public_email_present: false, copyright_year: null,
      website_opens: true, phone_friendly: null,
      title: cleanText(body.website_title, 160),
      description: cleanText(body.facts, 300),
      pages_checked: [], page_types: [], snippets: [],
    },
  };
  b.signals.noticed = noticedFromSignals(b.signals, b);
  const requestedAngle = ["auto", "observation", "money_leak",
    "helpful", "shorter"].includes(String(body.angle || "auto"))
    ? String(body.angle || "auto") : "auto";
  const draft = await composeDraft(env, b, user, settings,
    lessonRows.results.map((r) => r.lesson), requestedAngle);
  return json({ ok: true, test: true,
    message: "Test only — nothing was saved and nothing was sent.",
    subject: draft.subject, body: draft.body,
    variants: draft.variants || [], angle: draft.angle || "",
    angle_label: ANGLE_LABELS[draft.angle] || "",
    quality_score: draft.quality_score || 0,
    quality_notes: draft.quality_notes || "",
    noticed: b.signals.noticed,
    label: b.label, problem_title: ideaById(problemId).title });
}

// ---------- feedback / lessons / account ----------

async function listFeedback(db, user) {
  const { results } = isOwner(user)
    ? await db.prepare(
        `SELECT f.*, u.name AS author_name FROM feedback f
         JOIN users u ON u.id = f.created_by
         ORDER BY f.status ASC, f.created_at DESC LIMIT 200`).all()
    : await db.prepare(
        `SELECT f.*, u.name AS author_name FROM feedback f
         JOIN users u ON u.id = f.created_by
         WHERE f.created_by = ? ORDER BY f.created_at DESC LIMIT 100`
      ).bind(user.id).all();
  return results.map((r) => ({
    id: r.id, message: r.message, status: r.status,
    author_name: r.author_name, created_at: r.created_at,
    mine: r.created_by === user.id,
  }));
}

async function listLessons(db) {
  const { results } = await db.prepare(
    "SELECT * FROM ai_lessons ORDER BY created_at DESC LIMIT 100").all();
  return results.map((r) => ({
    id: r.id, lesson: r.lesson, active: !!r.active,
    created_at: r.created_at,
  }));
}

async function setPassword(db, userId, password, mustChange) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPassword(password, salt, PBKDF2_ITERATIONS);
  await db.prepare(
    `UPDATE users SET password_hash = ?, password_salt = ?,
       password_iterations = ?, must_change_password = ?, updated_at = ?
     WHERE id = ?`
  ).bind(bytesToBase64(hash), bytesToBase64(salt), PBKDF2_ITERATIONS,
         mustChange ? 1 : 0, nowIso(), userId).run();
}

async function scheduledWork(env) {
  if (!env.DB) return;
  const db = env.DB;
  await ensureSchema(db);
  await prepareFollowUps(db);
  await checkAllReplies(db, env, null);
}

async function handleApi(request, env, url) {
  if (url.pathname === "/api/health") {
    return json({ ok: true, app: "resultora", step: "complete",
      realSendingDefault: false, gmailSetup: !!googleConfig(env),
      aiSetup: !!(env.AI && typeof env.AI.run === "function"),
      researchSource: SOURCE_NAME,
      researchSources: Object.values(RESEARCH_SOURCES) });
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
     "/api/ideas", "/api/businesses", "/api/research/run",
     "/api/overture/import",
     "/api/dashboard", "/api/reports", "/api/follow-ups",
     "/api/replies", "/api/replies/check", "/api/free-check",
     "/api/test-ai", "/api/feedback", "/api/lessons",
     "/api/me/password", "/api/me/sessions", "/api/me/logout-everywhere"]
      .includes(path) ||
    /^\/api\/businesses\/[^/]+\/my-draft$/.test(path) ||
    /^\/api\/drafts\/(approve-all|send-all)$/.test(path) ||
    /^\/api\/drafts\/[^/]+(\/(approve|reject|send|regenerate|paste|approve-and-send))?$/.test(path) ||
    /^\/api\/follow-ups\/[^/]+\/(approve|reject|send)$/.test(path) ||
    /^\/api\/follow-ups\/[^/]+$/.test(path) ||
    /^\/api\/replies\/[^/]+\/(approve|reject|send)$/.test(path) ||
    /^\/api\/replies\/[^/]+$/.test(path) ||
    /^\/api\/ideas\/[^/]+$/.test(path) ||
    /^\/api\/feedback\/[^/]+\/done$/.test(path) ||
    /^\/api\/lessons\/[^/]+\/(undo|restore)$/.test(path) ||
    /^\/api\/team\/[^/]+\/(approve|reject|remove|reset-password)$/.test(path) ||
    /^\/api\/gmail-accounts\/[^/]+$/.test(path) ||
    /^\/api\/gmail-accounts\/[^/]+\/(disconnect|test)$/.test(path);
  if (!knownPath) return fail(404, "Not built yet.");

  const user = await currentUser(db, request);
  if (!user) return fail(401, "Please log in first.");
  if (user.must_change_password &&
      !["/api/me", "/api/me/password"].includes(path)) {
    return fail(403, "Please change your temporary password first.");
  }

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

  // Approved-member features. Businesses are team-visible (so
  // two members never email the same business); drafts,
  // follow-ups, replies and Gmails belong to their creator.
  const approvedPaths = ["/api/ideas", "/api/businesses", "/api/research/run",
    "/api/overture/import",
    "/api/dashboard", "/api/reports", "/api/follow-ups", "/api/replies",
    "/api/replies/check", "/api/free-check", "/api/test-ai",
    "/api/feedback", "/api/lessons"];
  if (approvedPaths.includes(path) ||
      /^\/api\/businesses\/[^/]+\/my-draft$/.test(path) ||
      /^\/api\/drafts\/(approve-all|send-all)$/.test(path) ||
      /^\/api\/(drafts|follow-ups|replies|ideas|feedback|lessons)\/[^/]+(\/(approve|reject|send|regenerate|paste|approve-and-send|done|undo|restore))?$/.test(path)) {
    if (!isApproved(user)) return fail(403, "The owner must approve you first.");
    if (path === "/api/dashboard" && method === "GET") {
      return json(await dashboardPayload(db, user));
    }
    if (path === "/api/reports" && method === "GET") {
      return json(await reportsPayload(db, user));
    }
    if (path === "/api/follow-ups" && method === "GET") {
      await prepareFollowUps(db);
      return json({ ok: true, follow_ups: await listFollowUps(db, user) });
    }
    if (path === "/api/replies" && method === "GET") {
      return json({ ok: true, replies: await listReplies(db, user) });
    }
    if (path === "/api/replies/check" && method === "POST") {
      const result = await checkAllReplies(db, env, user.id);
      await prepareFollowUps(db);
      return json({ ok: true, ...result,
        replies: await listReplies(db, user),
        follow_ups: await listFollowUps(db, user),
        message: result.found
          ? `Found ${result.found} new repl${result.found === 1 ? "y" : "ies"}.`
          : "No new replies. Reply reading works for Gmails where you tapped Enable reply reading." });
    }
    if (path === "/api/free-check" && method === "POST") {
      return handleFreeCheck(db, user, request);
    }
    if (path === "/api/test-ai" && method === "POST") {
      return handleTestAi(db, env, user, request);
    }
    if (path === "/api/feedback" && method === "GET") {
      return json({ ok: true, feedback: await listFeedback(db, user) });
    }
    if (path === "/api/feedback" && method === "POST") {
      const body = await readBody(request) || {};
      const message = cleanText(body.message, 2000);
      if (!message) return fail(400, "Please write your feedback first.");
      await db.prepare(
        `INSERT INTO feedback (id, created_by, message, status, created_at, updated_at)
         VALUES (?, ?, ?, 'open', ?, ?)`
      ).bind(crypto.randomUUID(), user.id, message, nowIso(), nowIso()).run();
      return json({ ok: true, feedback: await listFeedback(db, user),
        message: "Thank you. Your feedback was saved for the owner." }, 201);
    }
    const feedbackDone = path.match(/^\/api\/feedback\/([^/]+)\/done$/);
    if (feedbackDone && method === "POST") {
      if (!isOwner(user)) return fail(403, "Only the owner can mark feedback done.");
      await db.prepare(
        "UPDATE feedback SET status = 'done', updated_at = ? WHERE id = ?"
      ).bind(nowIso(), decodeURIComponent(feedbackDone[1])).run();
      return json({ ok: true, feedback: await listFeedback(db, user) });
    }
    if (path === "/api/lessons" && method === "GET") {
      return json({ ok: true, lessons: await listLessons(db) });
    }
    if (path === "/api/lessons" && method === "POST") {
      if (!isOwner(user)) return fail(403, "Only the owner can approve AI lessons.");
      const body = await readBody(request) || {};
      const lesson = cleanText(body.lesson, 500);
      if (!lesson) return fail(400, "Please write the lesson first.");
      await db.prepare(
        `INSERT INTO ai_lessons (id, lesson, active, created_by, created_at, updated_at)
         VALUES (?, ?, 1, ?, ?, ?)`
      ).bind(crypto.randomUUID(), lesson, user.id, nowIso(), nowIso()).run();
      return json({ ok: true, lessons: await listLessons(db),
        message: "Lesson saved. The AI will follow it in new drafts." }, 201);
    }
    const lessonAction = path.match(/^\/api\/lessons\/([^/]+)\/(undo|restore)$/);
    if (lessonAction && method === "POST") {
      if (!isOwner(user)) return fail(403, "Only the owner can change AI lessons.");
      await db.prepare(
        "UPDATE ai_lessons SET active = ?, updated_at = ? WHERE id = ?"
      ).bind(lessonAction[2] === "undo" ? 0 : 1, nowIso(),
             decodeURIComponent(lessonAction[1])).run();
      return json({ ok: true, lessons: await listLessons(db) });
    }
    if (path === "/api/ideas" && method === "GET") {
      return json(await ideasPayloadDb(db));
    }
    if (path === "/api/ideas" && method === "POST") {
      return handleIdeaWrite(db, user, request, null);
    }
    const ideaPatch = path.match(/^\/api\/ideas\/([^/]+)$/);
    if (ideaPatch && method === "PATCH") {
      return handleIdeaWrite(db, user, request, decodeURIComponent(ideaPatch[1]));
    }
    const followAction = path.match(/^\/api\/follow-ups\/([^/]+)(?:\/(approve|reject|send))?$/);
    if (followAction) {
      const fid = decodeURIComponent(followAction[1]);
      if (!followAction[2] && method === "PATCH") {
        return handleFollowUpAction(db, env, user, request, fid, "patch");
      }
      if (followAction[2] && method === "POST") {
        return handleFollowUpAction(db, env, user, request, fid, followAction[2]);
      }
    }
    const replyAction = path.match(/^\/api\/replies\/([^/]+)(?:\/(approve|reject|send))?$/);
    if (replyAction && path !== "/api/replies/check") {
      const rid = decodeURIComponent(replyAction[1]);
      if (!replyAction[2] && method === "PATCH") {
        return handleReplyAction(db, env, user, request, rid, "patch");
      }
      if (replyAction[2] && method === "POST") {
        return handleReplyAction(db, env, user, request, rid, replyAction[2]);
      }
    }
    if (path === "/api/businesses" && method === "GET") {
      return json({ ok: true, ...(await listBusinesses(db, user)) });
    }
    const myDraftAction = path.match(/^\/api\/businesses\/([^/]+)\/my-draft$/);
    if (myDraftAction && method === "POST") {
      return handleMakeMyDraft(db, env, user,
        decodeURIComponent(myDraftAction[1]));
    }
    if (path === "/api/research/run" && method === "POST") {
      return handleResearchRun(db, env, user, request);
    }
    if (path === "/api/overture/import" && method === "POST") {
      return handleOvertureImport(db, user, request);
    }
    if (path === "/api/drafts/approve-all" && method === "POST") {
      return handleDraftApproveAll(db, user);
    }
    if (path === "/api/drafts/send-all" && method === "POST") {
      return handleDraftSendAll(db, env, user, request);
    }
    const draftAction = path.match(/^\/api\/drafts\/([^/]+)(?:\/(approve|reject|send|regenerate|paste|approve-and-send))?$/);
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
      if (draftAction[2] === "send" && method === "POST") {
        return handleDraftSend(db, env, user, request, id);
      }
      if (draftAction[2] === "approve-and-send" && method === "POST") {
        return handleDraftApproveAndSend(db, env, user, request, id);
      }
      if (draftAction[2] === "paste" && method === "POST") {
        return handleDraftPaste(db, user, request, id);
      }
      if (draftAction[2] === "regenerate" && method === "POST") {
        return handleDraftRegenerate(db, env, user, request, id);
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

  if (path === "/api/me/password" && method === "POST") {
    const body = await readBody(request) || {};
    const current = String(body.current_password ?? "");
    const next = String(body.new_password ?? "");
    if (next.length < 8 || next.length > 200) {
      return fail(400, "Please use a new password with at least 8 characters.");
    }
    if (!(await verifyPassword(current, user))) {
      return fail(401, "Your current password does not match. Please check and try again.");
    }
    await setPassword(db, user.id, next, false);
    const tokenHash = await sha256Hex(readSessionToken(request) || "");
    await db.prepare(
      "DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?"
    ).bind(user.id, tokenHash).run();
    return json({ ok: true, message: "Password changed. Other logins were signed out." });
  }
  if (path === "/api/me/sessions" && method === "GET") {
    const tokenHash = await sha256Hex(readSessionToken(request) || "");
    const { results } = await db.prepare(
      `SELECT token_hash, created_at, expires_at FROM sessions
       WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC`
    ).bind(user.id, nowIso()).all();
    return json({ ok: true, sessions: results.map((r) => ({
      created_at: r.created_at, expires_at: r.expires_at,
      current: r.token_hash === tokenHash })) });
  }
  if (path === "/api/me/logout-everywhere" && method === "POST") {
    const tokenHash = await sha256Hex(readSessionToken(request) || "");
    await db.prepare(
      "DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?"
    ).bind(user.id, tokenHash).run();
    return json({ ok: true, message: "All other logins were signed out." });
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

  const teamAction = path.match(/^\/api\/team\/([^/]+)\/(approve|reject|remove|reset-password)$/);
  if (teamAction && method === "POST") {
    if (!isOwner(user)) return fail(403, "Only the owner can do that.");
    const targetId = decodeURIComponent(teamAction[1]);
    const action = teamAction[2];
    const target = await db.prepare("SELECT * FROM users WHERE id = ?").bind(targetId).first();
    if (!target) return fail(404, "That person was not found.");
    if (target.role === "owner" && action !== "approve") {
      return fail(403, "The owner cannot be removed or rejected.");
    }
    if (action === "reset-password") {
      if (target.role === "owner") {
        return fail(403, "Change your own password on the Settings page.");
      }
      const body = await readBody(request) || {};
      const temporary = String(body.temporary_password ?? "");
      if (temporary.length < 8 || temporary.length > 200) {
        return fail(400, "Please give a temporary password with at least 8 characters.");
      }
      await setPassword(db, targetId, temporary, true);
      await db.prepare("DELETE FROM sessions WHERE user_id = ?").bind(targetId).run();
      return json({ ok: true,
        message: "Temporary password set. Give it to them safely; they must change it when they log in." });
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
    // happens on Google's page.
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

  if (path === "/api/settings" && method === "GET") {
    if (!isApproved(user)) return fail(403, "The owner must approve you first.");
    return json({ ok: true, settings: publicSettings(await getSettings(db)),
      services: SERVICES, lessons: await listLessons(db) });
  }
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
      "/api/ideas", "/api/businesses", "/api/research/run",
      "/api/dashboard", "/api/reports", "/api/follow-ups", "/api/replies",
      "/api/replies/check", "/api/free-check", "/api/test-ai",
      "/api/feedback", "/api/lessons", "/api/me/password",
      "/api/me/sessions", "/api/me/logout-everywhere"];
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
  // Cron (every 5 minutes): prepare due follow-up drafts and
  // check replies for Gmails with reply reading enabled.
  // This NEVER sends email; a person approves and taps Send.
  async scheduled(event, env, ctx) {
    ctx.waitUntil(scheduledWork(env));
  },
};
