// Resultora Step 3 local checks (accounts + Gmail connect).
// Google is faked with a stub fetch — no real Google calls.
// Run: node tests/check.mjs
// Static checks + real API behaviour tests against a fake
// in-memory D1 backed by node:sqlite. This does NOT touch
// Cloudflare, GitHub, Supabase, or any live account.
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let failures = 0;
function check(name, ok) {
  console.log((ok ? "PASS" : "FAIL") + "  " + name);
  if (!ok) failures += 1;
}
function read(rel) { return readFileSync(join(root, rel), "utf8"); }

// --- files ---------------------------------------------------
for (const rel of ["public/index.html", "public/styles.css", "public/app.js",
                   "d1-schema.sql", "worker.js", "wrangler.toml",
                   "README.md", ".gitignore"]) {
  check("exists: " + rel, existsSync(join(root, rel)));
}
check("supabase-setup.sql removed", !existsSync(join(root, "supabase-setup.sql")));
check("public/config.js removed", !existsSync(join(root, "public/config.js")));

const app = read("public/app.js");
const index = read("public/index.html");
const workerSrc = read("worker.js");
const wrangler = read("wrangler.toml");
const schema = read("d1-schema.sql");
const readme = read("README.md");

check("no Supabase anywhere in app/worker/index",
  !/supabase/i.test(app + workerSrc + index));
check("no CDN scripts (same-origin only)", !/https:\/\//.test(index));
check("frontend talks to /api/*", app.includes('"/api/me"') && app.includes('"/api/signup"'));
check("no setup-needed screen", !app.includes("Setup needed"));
for (const label of ["Dashboard", "Start here", "Gmail accounts", "Team",
                     "Replies", "Businesses", "Ideas library", "Free check",
                     "Reports", "Settings", "Feedback", "My page"]) {
  check("page in menu: " + label, app.includes('label: "' + label + '"'));
}
check("waiting-for-approval screen", app.includes("Waiting for approval"));
check("connect Gmail button links to Google sign-in start",
  app.includes('href="/api/gmail/connect"') && app.includes("Connect a Gmail"));
check("UI says plainly when Gmail connect is not set up",
  app.includes("Gmail connect is not set up yet"));
check("UI has test-to-myself + disconnect + pause explanation",
  app.includes("Send test to myself") && app.includes("gmail-disconnect") &&
  app.includes("even test emails to yourself wait"));
check("owner switches present", app.includes("Real sending") && app.includes("Pause everyone"));
check("wrangler serves only public/",
  wrangler.includes('directory = "./public"') && wrangler.includes('binding = "ASSETS"'));
check("wrangler D1 binding DB / database resultora (real id)",
  wrangler.includes("[[d1_databases]]") && wrangler.includes('binding = "DB"') &&
  wrangler.includes('database_name = "resultora"') &&
  /database_id = "[0-9a-f-]{36}"/.test(wrangler));
check("schema: one-owner index", schema.includes("users_one_owner_idx"));
check("schema: real sending defaults OFF", /real_sending INTEGER NOT NULL DEFAULT 0/.test(schema));
check("schema: daily limit 1..100", schema.includes("daily_limit <= 100"));
check("schema: gmail token only encrypted, no password column",
  schema.includes("refresh_token_encrypted") && schema.includes("token_iv") &&
  !/password/i.test(
    schema.match(/CREATE TABLE IF NOT EXISTS gmail_accounts \([\s\S]*?\n\);/)[0]));
check("schema: oauth_states + one connected Gmail per team",
  schema.includes("oauth_states") && schema.includes("gmail_connected_email_idx"));
check("worker: PBKDF2 + hashed sessions + HttpOnly cookie",
  workerSrc.includes("PBKDF2") && workerSrc.includes("SHA-256") &&
  workerSrc.includes("HttpOnly") && workerSrc.includes("SameSite=Lax"));
check("worker: CSP has no external origins",
  !/cdn\.jsdelivr|supabase\.co/.test(workerSrc));
check("README: D1 free, no Supabase setup, owner first",
  /Cloudflare D1/.test(readme) && /owner account first/i.test(readme));
check("worker: Google scopes (send only, NO readonly) + secret names + AES-GCM",
  workerSrc.includes("gmail.send") &&
  !workerSrc.includes("auth/gmail.readonly") &&
  workerSrc.includes("GOOGLE_CLIENT_ID") && workerSrc.includes("GOOGLE_CLIENT_SECRET") &&
  workerSrc.includes("TOKEN_ENCRYPTION_KEY") && workerSrc.includes("AES-GCM"));
check("README: Google setup, redirect URI, test users, honest limits",
  readme.includes("https://resultora.christfame.workers.dev/api/gmail/callback") &&
  /test users/i.test(readme) && /unverified app/i.test(readme) &&
  /7 days/.test(readme) && readme.includes("wrangler secret put GOOGLE_CLIENT_SECRET"));
check("README: readonly removed + verification note + privacy/homepage URLs",
  /gmail\.readonly.*removed/i.test(readme) &&
  /restricted/i.test(readme) && /security assessment/i.test(readme) &&
  readme.includes("https://resultora.christfame.workers.dev/privacy") &&
  /App homepage URL/.test(readme) && /In production/.test(readme));
check("UI: privacy links on login + Gmail page, warning instructions",
  (app.match(/href="\/privacy"/g) || []).length >= 2 &&
  app.includes("About the Google warning") &&
  app.includes("Go to resultora.christfame.workers.dev") &&
  app.includes("Never continue") &&
  app.includes("Back to safety"));
check("worker: public /privacy page with Limited Use statement",
  workerSrc.includes('url.pathname === "/privacy"') &&
  workerSrc.includes("Privacy Policy") &&
  workerSrc.includes("Limited Use") &&
  workerSrc.includes("never sell") &&
  workerSrc.includes("contact the team owner"));

// --- no secrets anywhere ------------------------------------
const allText = [app, index, workerSrc, wrangler, schema, readme].join("\n");
check("no JWT-looking secrets", !/eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}/.test(allText));

// --- fake D1 -------------------------------------------------
function makeFakeD1() {
  const db = new DatabaseSync(":memory:");
  db.exec("PRAGMA foreign_keys = ON");
  const wrap = (sql, params = []) => ({
    bind: (...values) => wrap(sql, values),
    async first() {
      const row = db.prepare(sql).get(...params);
      return row === undefined ? null : row;
    },
    async all() {
      return { results: db.prepare(sql).all(...params) };
    },
    async run() {
      const info = db.prepare(sql).run(...params);
      return { success: true, meta: { changes: Number(info.changes) } };
    },
    _sql: sql, _params: params,
  });
  return {
    prepare: (sql) => wrap(sql),
    async batch(statements) {
      const out = [];
      for (const st of statements) out.push(await st.run());
      return out;
    },
    _raw: db,
  };
}

const worker = (await import(join(root, "worker.js"))).default;
const DB = makeFakeD1();
const env = {
  DB,
  ASSETS: { fetch: async () => new Response("<html>app</html>",
    { headers: { "Content-Type": "text/html" } }) },
};
const base = "https://resultora.example";

async function call(path, { method = "GET", body, cookie } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (cookie) headers.Cookie = cookie;
  const res = await worker.fetch(new Request(base + path, {
    method, headers, body: body ? JSON.stringify(body) : undefined,
  }), env);
  const data = await res.json().catch(() => ({}));
  const setCookie = res.headers.get("Set-Cookie") || "";
  const session = (setCookie.match(/resultora_session=([^;]*)/) || [])[1];
  return { status: res.status, data, res,
           cookie: session ? "resultora_session=" + session : cookie };
}

// Health + headers + unknown route
const health = await call("/api/health");
check("worker /api/health ok, real sending default off",
  health.status === 200 && health.data.ok === true && health.data.realSendingDefault === false);
check("worker sets CSP same-origin",
  (health.res.headers.get("Content-Security-Policy") || "").includes("connect-src 'self'"));
check("unknown /api route is 404 (nothing sends)",
  (await call("/api/send", { method: "POST", body: {} })).status === 404);
const page = await worker.fetch(new Request(base + "/"), env);
check("worker serves app with security headers",
  page.status === 200 && page.res === undefined &&
  page.headers.get("X-Content-Type-Options") === "nosniff");
const privacy = await worker.fetch(new Request(base + "/privacy"), env);
const privacyHtml = await privacy.text();
check("GET /privacy is public (no login) with policy content",
  privacy.status === 200 &&
  (privacy.headers.get("Content-Type") || "").includes("text/html") &&
  privacyHtml.includes("Resultora") && privacyHtml.includes("Privacy Policy") &&
  privacyHtml.includes("encrypted") && privacyHtml.includes("never sell") &&
  privacyHtml.includes("Limited Use") &&
  privacyHtml.includes("Disconnect") &&
  privacyHtml.includes("the team owner"));
check("POST /privacy is 405",
  (await worker.fetch(new Request(base + "/privacy", { method: "POST" }), env)).status === 405);

// Logged out
check("me without login is 401", (await call("/api/me")).status === 401);

// First account = owner + approved, settings real sending Off
const owner = await call("/api/signup", { method: "POST",
  body: { name: "Owner One", email: "Owner@Example.com", password: "owner-pass-123" } });
check("first signup is owner+approved",
  owner.status === 201 && owner.data.profile.role === "owner" &&
  owner.data.profile.status === "approved");
check("real sending starts Off", owner.data.settings.real_sending === false);
check("session cookie HttpOnly+Secure+SameSite",
  /HttpOnly/.test(owner.res.headers.get("Set-Cookie")) &&
  /Secure/.test(owner.res.headers.get("Set-Cookie")) &&
  /SameSite=Lax/.test(owner.res.headers.get("Set-Cookie")));

// Password stored hashed, session stored hashed
const ownerRow = DB._raw.prepare("SELECT * FROM users WHERE role='owner'").get();
check("password not stored plain", !JSON.stringify(ownerRow).includes("owner-pass-123") &&
  ownerRow.password_salt.length > 10 && ownerRow.password_iterations === 100000);
const sessionRow = DB._raw.prepare("SELECT * FROM sessions").get();
check("session token stored only as hash",
  sessionRow.token_hash.length === 64 &&
  !owner.cookie.includes(sessionRow.token_hash));

// Duplicate email + wrong password (generic)
check("duplicate email rejected",
  (await call("/api/signup", { method: "POST",
    body: { name: "Copy", email: "owner@example.com", password: "whatever-123" } })).status === 409);
const badLogin = await call("/api/login", { method: "POST",
  body: { email: "owner@example.com", password: "wrong-password" } });
const ghostLogin = await call("/api/login", { method: "POST",
  body: { email: "nobody@example.com", password: "wrong-password" } });
check("login errors generic (same for wrong password / unknown email)",
  badLogin.status === 401 && ghostLogin.status === 401 &&
  badLogin.data.error === ghostLogin.data.error);

// Second signup = pending member, sees only own profile
const member = await call("/api/signup", { method: "POST",
  body: { name: "Member Two", email: "member@example.com", password: "member-pass-123",
          role: "owner", status: "approved" } });
check("second signup pending member (client role/status ignored)",
  member.status === 201 && member.data.profile.role === "member" &&
  member.data.profile.status === "pending" && member.data.settings === null);
const memberTeam = await call("/api/team", { cookie: member.cookie });
check("pending member team = only own profile",
  memberTeam.data.team.length === 1 && memberTeam.data.team[0].email === "member@example.com");
check("pending member cannot read gmails/settings/stop-list",
  (await call("/api/gmail-accounts", { cookie: member.cookie })).status === 403 &&
  (await call("/api/do-not-contact", { cookie: member.cookie })).status === 403 &&
  (await call("/api/settings", { method: "PATCH", cookie: member.cookie,
    body: { real_sending: true } })).status === 403);

// Owner approves; member then sees team
const memberId = member.data.profile.id;
const approved = await call(`/api/team/${memberId}/approve`,
  { method: "POST", cookie: owner.cookie });
check("owner approves member", approved.status === 200 &&
  approved.data.team.find((m) => m.id === memberId).status === "approved");
check("approved member sees whole team",
  (await call("/api/team", { cookie: member.cookie })).data.team.length === 2);
check("member cannot approve/reject others",
  (await call(`/api/team/${owner.data.profile.id}/reject`,
    { method: "POST", cookie: member.cookie })).status === 403);
check("owner cannot reject/remove self",
  (await call(`/api/team/${owner.data.profile.id}/reject`,
    { method: "POST", cookie: owner.cookie })).status === 403 &&
  (await call(`/api/team/${owner.data.profile.id}/remove`,
    { method: "POST", cookie: owner.cookie })).status === 403);

// Gmail accounts: own rows only, max 10, no faking connected
const g1 = await call("/api/gmail-accounts", { method: "POST", cookie: member.cookie,
  body: { email: "member.work@gmail.com" } });
check("member adds gmail shell (default limit 100, not_connected)",
  g1.status === 201 && g1.data.gmail_account.daily_limit === 100 &&
  g1.data.gmail_account.status === "not_connected");
check("owner cannot see member's gmails",
  (await call("/api/gmail-accounts", { cookie: owner.cookie })).data.gmail_accounts.length === 0);
check("owner cannot patch member's gmail (404)",
  (await call(`/api/gmail-accounts/${g1.data.gmail_account.id}`,
    { method: "PATCH", cookie: owner.cookie, body: { daily_limit: 5 } })).status === 404);
const patched = await call(`/api/gmail-accounts/${g1.data.gmail_account.id}`,
  { method: "PATCH", cookie: member.cookie, body: { daily_limit: 20, warmup_enabled: true, warmup_day: 3 } });
check("member patches own gmail limit/warm-up",
  patched.status === 200 && patched.data.gmail_account.daily_limit === 20 &&
  patched.data.gmail_account.warmup_enabled === true);
check("daily limit above 100 rejected",
  (await call(`/api/gmail-accounts/${g1.data.gmail_account.id}`,
    { method: "PATCH", cookie: member.cookie, body: { daily_limit: 101 } })).status === 400);
check("cannot fake connected status",
  (await call("/api/gmail-accounts", { method: "POST", cookie: member.cookie,
    body: { email: "fake@gmail.com", status: "connected" } })).status === 400);
for (let i = 2; i <= 10; i++) {
  await call("/api/gmail-accounts", { method: "POST", cookie: member.cookie,
    body: { email: `member${i}@gmail.com` } });
}
check("11th gmail rejected (max 10)",
  (await call("/api/gmail-accounts", { method: "POST", cookie: member.cookie,
    body: { email: "member11@gmail.com" } })).status === 403);

// Do-not-contact: add + read, permanent (no delete)
const stop = await call("/api/do-not-contact", { method: "POST", cookie: member.cookie,
  body: { email: "stop@business.example", reason: "said no thanks" } });
check("approved member adds stop", stop.status === 201);
check("owner reads stop list",
  (await call("/api/do-not-contact", { cookie: owner.cookie })).data.do_not_contact.length === 1);
check("stop list cannot be deleted/patched",
  (await call("/api/do-not-contact", { method: "DELETE", cookie: owner.cookie })).status === 405 &&
  (await call("/api/do-not-contact", { method: "PATCH", cookie: owner.cookie, body: {} })).status === 405);
check("duplicate stop stays blocked (409)",
  (await call("/api/do-not-contact", { method: "POST", cookie: owner.cookie,
    body: { email: "STOP@business.example" } })).status === 409);

// Settings: owner only
check("member cannot change settings",
  (await call("/api/settings", { method: "PATCH", cookie: member.cookie,
    body: { paused: true } })).status === 403);
const paused = await call("/api/settings", { method: "PATCH", cookie: owner.cookie,
  body: { paused: true, business_name: "Resultora", business_address: "Lagos, Nigeria" } });
check("owner pauses everyone + saves business details",
  paused.status === 200 && paused.data.settings.paused === true &&
  paused.data.settings.real_sending === false);
await call("/api/settings", { method: "PATCH", cookie: owner.cookie, body: { paused: false } });

// Name change (approved), no self-escalation via /api/me
const renamed = await call("/api/me", { method: "PATCH", cookie: member.cookie,
  body: { name: "Member Renamed", role: "owner", status: "approved" } });
check("member renames self, role unchanged",
  renamed.data.profile.name === "Member Renamed" && renamed.data.profile.role === "member");

// Reject + remove frees seat
const third = await call("/api/signup", { method: "POST",
  body: { name: "Third", email: "third@example.com", password: "third-pass-123" } });
await call(`/api/team/${third.data.profile.id}/reject`, { method: "POST", cookie: owner.cookie });
check("rejected person sees only own profile",
  (await call("/api/team", { cookie: third.cookie })).data.team.length === 1);
await call(`/api/team/${third.data.profile.id}/remove`, { method: "POST", cookie: owner.cookie });
check("removed person session no longer works",
  (await call("/api/me", { cookie: third.cookie })).status === 401);

// Max 9 people
for (let i = 4; i <= 10; i++) {
  await call("/api/signup", { method: "POST",
    body: { name: "Person " + i, email: `person${i}@example.com`, password: "person-pass-123" } });
}
const overflow = await call("/api/signup", { method: "POST",
  body: { name: "Overflow", email: "overflow@example.com", password: "overflow-pass-1" } });
check("10th person rejected (max 9)", overflow.status === 403 &&
  /9 people maximum/.test(overflow.data.error));

// Logout kills session; login again works
await call("/api/logout", { method: "POST", cookie: owner.cookie });
check("after logout, me is 401", (await call("/api/me", { cookie: owner.cookie })).status === 401);
const relogin = await call("/api/login", { method: "POST",
  body: { email: "owner@example.com", password: "owner-pass-123" } });
check("owner logs in again", relogin.status === 200 &&
  relogin.data.profile.role === "owner");

// Cross-origin change blocked
const csrf = await worker.fetch(new Request(base + "/api/settings", {
  method: "PATCH",
  headers: { "Content-Type": "application/json", Cookie: relogin.cookie,
             Origin: "https://evil.example" },
  body: JSON.stringify({ real_sending: true }),
}), env);
check("cross-origin change blocked", csrf.status === 403);


// --- Gmail connect (Step 3), Google faked --------------------
// Missing secrets: clear setup message, no crash.
const noSetup = await call("/api/gmail/connect", { cookie: relogin.cookie });
check("missing Google secrets = clear 503 setup message",
  noSetup.status === 503 && /not set up yet/.test(noSetup.data.error));
check("me/health report gmail_setup false without secrets",
  (await call("/api/me", { cookie: relogin.cookie })).data.gmail_setup === false &&
  (await call("/api/health")).data.gmailSetup === false);

// Fake Google: token, userinfo, send, revoke. Records everything.
const google = { email: "owner.work@gmail.com", refresh: "refresh-secret-1",
                 sent: [], revoked: [], tokenCalls: [] };
globalThis.fetch = async (input, init = {}) => {
  const url = String(input);
  const jsonRes = (body, status = 200) => new Response(JSON.stringify(body),
    { status, headers: { "Content-Type": "application/json" } });
  if (url === "https://oauth2.googleapis.com/token") {
    const fields = new URLSearchParams(init.body);
    google.tokenCalls.push(Object.fromEntries(fields));
    if (fields.get("grant_type") === "authorization_code") {
      const body = { access_token: "access-1", token_type: "Bearer", expires_in: 3600 };
      if (google.refresh) body.refresh_token = google.refresh;
      return jsonRes(body);
    }
    return jsonRes({ access_token: "access-2", token_type: "Bearer", expires_in: 3600 });
  }
  if (url === "https://openidconnect.googleapis.com/v1/userinfo") {
    return jsonRes({ email: google.email, email_verified: true });
  }
  if (url === "https://gmail.googleapis.com/gmail/v1/users/me/messages/send") {
    google.sent.push(JSON.parse(init.body));
    return jsonRes({ id: "msg-1" });
  }
  if (url === "https://oauth2.googleapis.com/revoke") {
    google.revoked.push(new URLSearchParams(init.body).get("token"));
    return jsonRes({});
  }
  throw new Error("Unexpected fetch in tests: " + url);
};
// Test-only fake secrets (never real values).
env.GOOGLE_CLIENT_ID = "test-client-id";
env.GOOGLE_CLIENT_SECRET = "test-client-secret";
env.TOKEN_ENCRYPTION_KEY = Buffer.alloc(32, 7).toString("base64");

async function rawCall(path, { method = "GET", cookie } = {}) {
  const headers = {};
  if (cookie) headers.Cookie = cookie;
  return worker.fetch(new Request(base + path, { method, headers }), env);
}
async function connectState(cookie) {
  const res = await rawCall("/api/gmail/connect", { cookie });
  const location = res.headers.get("Location") || "";
  return { res, location, state: new URL(location).searchParams.get("state") };
}

// Connect redirect: right Google URL and params.
const connect = await connectState(relogin.cookie);
const connectUrl = new URL(connect.location);
check("connect redirects to Google with offline consent + scopes",
  connect.res.status === 302 &&
  connectUrl.origin + connectUrl.pathname === "https://accounts.google.com/o/oauth2/v2/auth" &&
  connectUrl.searchParams.get("client_id") === "test-client-id" &&
  connectUrl.searchParams.get("redirect_uri") === base + "/api/gmail/callback" &&
  connectUrl.searchParams.get("response_type") === "code" &&
  connectUrl.searchParams.get("access_type") === "offline" &&
  connectUrl.searchParams.get("prompt") === "consent select_account" &&
  connectUrl.searchParams.get("scope") ===
    "openid email https://www.googleapis.com/auth/gmail.send" &&
  !!connect.state);

// Pending member cannot connect.
const pendingLogin = await call("/api/login", { method: "POST",
  body: { email: "person4@example.com", password: "person-pass-123" } });
check("pending member blocked from Gmail connect",
  (await rawCall("/api/gmail/connect", { cookie: pendingLogin.cookie })).status === 403);

// State mismatch rejected (and does not consume the real state).
const badState = await rawCall(
  "/api/gmail/callback?code=abc&state=not-the-real-state", { cookie: relogin.cookie });
check("callback state mismatch rejected",
  badState.status === 302 &&
  (badState.headers.get("Location") || "").includes("error=state"));

// Happy path callback: encrypted token stored, never plain/returned.
google.email = "Owner.Work@Gmail.com";
const callback = await rawCall(
  `/api/gmail/callback?code=auth-code&state=${connect.state}`,
  { cookie: relogin.cookie });
check("callback connects Gmail and redirects back with success flag",
  callback.status === 302 &&
  (callback.headers.get("Location") || "").includes("#gmail?connected=owner.work%40gmail.com"));
const connectedRow = DB._raw.prepare(
  "SELECT * FROM gmail_accounts WHERE email = 'owner.work@gmail.com'").get();
check("refresh token stored encrypted, not plain",
  connectedRow.status === "connected" &&
  connectedRow.refresh_token_encrypted &&
  !connectedRow.refresh_token_encrypted.includes("refresh-secret-1") &&
  !!connectedRow.token_iv && !!connectedRow.connected_at);
const ownerGmails = await call("/api/gmail-accounts", { cookie: relogin.cookie });
check("gmail list shows connected + sent_today, never tokens",
  ownerGmails.data.gmail_setup === true &&
  ownerGmails.data.gmail_accounts.length === 1 &&
  ownerGmails.data.gmail_accounts[0].status === "connected" &&
  ownerGmails.data.gmail_accounts[0].sent_today === 0 &&
  !JSON.stringify(ownerGmails.data).includes("refresh-secret") &&
  !JSON.stringify(ownerGmails.data).includes("token"));
const ownerGmailId = ownerGmails.data.gmail_accounts[0].id;

// State is single-use.
const replay = await rawCall(
  `/api/gmail/callback?code=auth-code&state=${connect.state}`,
  { cookie: relogin.cookie });
check("callback state cannot be replayed",
  (replay.headers.get("Location") || "").includes("error=state"));

// Same Gmail cannot be connected by a second member.
const memberConnect = await connectState(member.cookie);
google.email = "owner.work@gmail.com";
google.refresh = "refresh-secret-2";
const inUse = await rawCall(
  `/api/gmail/callback?code=auth-code&state=${memberConnect.state}`,
  { cookie: member.cookie });
check("same Gmail second member rejected (no who revealed)",
  (inUse.headers.get("Location") || "").includes("error=in_use"));

// 11th Gmail rejected (member already has 10 shell rows).
const memberConnect2 = await connectState(member.cookie);
google.email = "member.new@gmail.com";
const full = await rawCall(
  `/api/gmail/callback?code=auth-code&state=${memberConnect2.state}`,
  { cookie: member.cookie });
check("11th connected Gmail rejected (max 10)",
  (full.headers.get("Location") || "").includes("error=full"));

// Missing refresh token: friendly remove-access-and-retry error.
const ownerConnect2 = await connectState(relogin.cookie);
google.email = "owner.second@gmail.com";
google.refresh = null;
const noRefresh = await rawCall(
  `/api/gmail/callback?code=auth-code&state=${ownerConnect2.state}`,
  { cookie: relogin.cookie });
check("no refresh token = friendly retry error, nothing stored",
  (noRefresh.headers.get("Location") || "").includes("error=no_refresh") &&
  !DB._raw.prepare("SELECT id FROM gmail_accounts WHERE email='owner.second@gmail.com'").get());
google.refresh = "refresh-secret-1";

// Owner cannot see/disconnect/test a member's Gmail.
check("owner cannot disconnect/test member's gmail (404)",
  (await call(`/api/gmail-accounts/${g1.data.gmail_account.id}/disconnect`,
    { method: "POST", cookie: relogin.cookie })).status === 404 &&
  (await call(`/api/gmail-accounts/${g1.data.gmail_account.id}/test`,
    { method: "POST", cookie: relogin.cookie })).status === 404 &&
  !ownerGmails.data.gmail_accounts.some((g) => g.email === "member.work@gmail.com"));

// Test send: only to self, counts, works while Real sending Off.
const testSend = await call(`/api/gmail-accounts/${ownerGmailId}/test`,
  { method: "POST", cookie: relogin.cookie });
const rawSent = Buffer.from(google.sent[0].raw, "base64url").toString("utf8");
check("test email sent only to that same Gmail + counted",
  testSend.status === 200 && google.sent.length === 1 &&
  rawSent.includes("From: owner.work@gmail.com") &&
  rawSent.includes("To: owner.work@gmail.com") &&
  rawSent.includes("Subject: Resultora test") &&
  testSend.data.gmail_account.sent_today === 1 &&
  !!testSend.data.gmail_account.last_test_at);

// Pause everyone blocks even test emails.
await call("/api/settings", { method: "PATCH", cookie: relogin.cookie, body: { paused: true } });
const pausedTest = await call(`/api/gmail-accounts/${ownerGmailId}/test`,
  { method: "POST", cookie: relogin.cookie });
check("pause everyone blocks test email",
  pausedTest.status === 403 && /Paused for everyone/.test(pausedTest.data.error) &&
  google.sent.length === 1);
await call("/api/settings", { method: "PATCH", cookie: relogin.cookie, body: { paused: false } });

// Disconnect revokes at Google and wipes the stored token.
const disconnect = await call(`/api/gmail-accounts/${ownerGmailId}/disconnect`,
  { method: "POST", cookie: relogin.cookie });
const wipedRow = DB._raw.prepare(
  "SELECT * FROM gmail_accounts WHERE id = ?").get(ownerGmailId);
check("disconnect revokes + wipes token",
  disconnect.status === 200 &&
  disconnect.data.gmail_account.status === "not_connected" &&
  google.revoked.includes("refresh-secret-1") &&
  wipedRow.refresh_token_encrypted === null && wipedRow.token_iv === null);
check("test after disconnect refused",
  (await call(`/api/gmail-accounts/${ownerGmailId}/test`,
    { method: "POST", cookie: relogin.cookie })).status === 400);

console.log(failures === 0 ? "\nAll checks passed." : "\n" + failures + " check(s) FAILED.");
process.exit(failures === 0 ? 0 : 1);
