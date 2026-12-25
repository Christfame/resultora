// Resultora Step 4 local checks (accounts + Gmail + research).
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
check("worker: Google scopes (send-only default) + secret names + AES-GCM",
  workerSrc.includes("gmail.send") &&
  workerSrc.includes("GOOGLE_READONLY_SCOPES") &&
  workerSrc.includes("GOOGLE_CLIENT_ID") && workerSrc.includes("GOOGLE_CLIENT_SECRET") &&
  workerSrc.includes("TOKEN_ENCRYPTION_KEY") && workerSrc.includes("AES-GCM"));
check("README: Google setup, redirect URI, test users, honest limits",
  readme.includes("https://resultora.christfame.workers.dev/api/gmail/callback") &&
  /test users/i.test(readme) && /unverified app/i.test(readme) &&
  /7 days/.test(readme) && readme.includes("wrangler secret put GOOGLE_CLIENT_SECRET"));
check("README: readonly opt-in + verification note + privacy/homepage URLs",
  /gmail\.readonly.*opt-in/is.test(readme) &&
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
function makeFakeD1(existingDb) {
  const db = existingDb || new DatabaseSync(":memory:");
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

// Unlimited members: well past 9 sign up, owner approves >9.
// (person4 stays pending — later tests use them as pending.)
const extraPeople = [];
for (let i = 4; i <= 12; i++) {
  const r = await call("/api/signup", { method: "POST",
    body: { name: "Person " + i, email: `person${i}@example.com`, password: "person-pass-123" } });
  extraPeople.push(r);
}
const overflow = await call("/api/signup", { method: "POST",
  body: { name: "Overflow", email: "overflow@example.com", password: "overflow-pass-1" } });
check("unlimited members: 10th+ person can sign up (no cap)",
  overflow.status === 201 && overflow.data.profile.status === "pending" &&
  extraPeople.every((r) => r.status === 201));
for (const r of [...extraPeople.slice(1), overflow]) {
  await call(`/api/team/${r.data.profile.id}/approve`,
    { method: "POST", cookie: owner.cookie });
}
const bigTeam = await call("/api/team", { cookie: owner.cookie });
check("owner can approve more than 9 members",
  bigTeam.data.team.filter((m) => m.status === "approved").length > 9 &&
  bigTeam.data.team.length >= 12);
check("UI/README: no member cap, member autonomy stated",
  !/9 seats|9 people|maximum 9/.test(app + readme) &&
  /no member limit/i.test(app) && /unlimited members/i.test(readme) &&
  /does not approve members' messages/i.test(app + readme));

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


// --- Step 4 research, source + websites faked -----------------
// No live network: Nominatim, Overpass and business websites are
// all mocked. Google mock above stays for Gmail routes.
check("static: Businesses + Ideas pages are real (not soon)",
  app.includes('{ id: "businesses", label: "Businesses" }') &&
  app.includes('{ id: "ideas", label: "Ideas library" }') &&
  app.includes("Start research") && app.includes("True detail") &&
  app.includes("Check first") && app.includes("Still testing"));
check("static: UI honest about OpenStreetMap source + batches of 50",
  app.includes("OpenStreetMap") && app.includes("batches of 50") &&
  app.includes("never guess an email"));
check("static: worker has all 53 niches + SSRF guard + opt-out",
  ["Restaurants", "Cafés", "Short-term rentals", "Home care agencies",
   "Backflow testing companies", "Commercial refrigeration companies",
   "Churches", "Online stores"].every((n) => workerSrc.includes('"' + n + '"')) &&
  workerSrc.includes("metadata.google.internal") &&
  workerSrc.includes("169") &&
  workerSrc.includes("no thanks"));
check("schema: research tables + dedupe index",
  schema.includes("research_runs") && schema.includes("businesses_key_idx") &&
  schema.includes("CREATE TABLE IF NOT EXISTS drafts"));
check("wrangler: optional AI binding documented",
  wrangler.includes("[ai]") && wrangler.includes('binding = "AI"'));
check("schema/UI: overture cache/queue + source picker",
  schema.includes("overture_cache") && schema.includes("research_queue") &&
  app.includes("Overture Maps") && app.includes("Official registers") &&
  app.includes("source_overture") && app.includes("Found per source"));
check("schema/UI: signals + draft variants/quality + regenerate",
  schema.includes("research_signals") && schema.includes("variants_json") &&
  schema.includes("quality_score") && app.includes("What Resultora noticed") &&
  app.includes("Draft versions") && app.includes("Regenerate draft") &&
  app.includes("Why it may get a reply"));

const googleFetch = globalThis.fetch;
const fetchedUrls = [];
let lastCity = "";
let lastOverpassQuery = "";
const overpassUrls = [];
const year = new Date().getFullYear();
const el = (id, tags) => ({ type: "node", id, tags });
const citySets = {
  Leeds: [
    el(1, { name: "Alpha Eats", amenity: "restaurant",
      website: "https://alpha.example/", phone: "0113 496 0001",
      "addr:street": "High Street", "addr:city": "Leeds" }),
    el(2, { name: "Beta Bites", amenity: "restaurant",
      website: "https://beta.example/", "addr:city": "Leeds" }),
    el(3, { name: "Alpha Eats Two", amenity: "restaurant",
      website: "https://alpha.example/menu", "addr:city": "Leeds" }),
    el(4, { amenity: "restaurant", website: "https://noname.example/" }),
    el(5, { name: "Stop Cafe", amenity: "restaurant",
      website: "https://stop.example/", email: "stop@business.example" }),
    el(6, { name: "No Web Noodles", amenity: "restaurant",
      email: "orders@noweb.example", "addr:city": "Leeds" }),
    el(7, { name: "Ghost Grill", amenity: "restaurant" }),
    el(8, { name: "Private Diner", amenity: "restaurant",
      website: "http://127.0.0.1:8080/admin", email: "hi@private.example" }),
  ],
  York: [
    el(11, { name: "Member Cafe", amenity: "cafe",
      website: "https://membercafe.example/", "addr:city": "York" }),
  ],
  Hull: [
    el(21, { name: "Webby Diner", amenity: "restaurant",
      website: "https://webby.example/", "addr:city": "Hull" }),
    el(22, { name: "Hull Noodles", amenity: "restaurant",
      email: "hello@hullnoodles.example", "addr:city": "Hull" }),
  ],
  Bath: [
    el(31, { name: "Bath Buns", shop: "bakery",
      email: "buns@bathbuns.example", "addr:city": "Bath" }),
  ],
  Kent: [
    el(41, { name: "Kent Cakes", shop: "bakery",
      email: "cakes@kentcakes.example", "addr:city": "Kent" }),
  ],
  London: [
    el(61, { name: "Camden Jollof House", amenity: "restaurant",
      website: "https://camdenjollof.example/",
      phone: "020 7946 0958", cuisine: "nigerian",
      opening_hours: "Mo-Su 11:00-22:00",
      "addr:housenumber": "214", "addr:street": "Camden High Street",
      "addr:city": "London" }),
  ],
  Cambridge: [
    el(71, { name: "Cambridge Crumb", shop: "bakery",
      email: "hello@cambridgecrumb.example", "addr:city": "Cambridge" }),
  ],
  Bristol: [
    el(51, { name: "Bristol Wedding Cakes", craft: "caterer",
      email: "hello@bristolcakes.example", "addr:city": "Bristol" }),
  ],
};
const sitePages = {
  "alpha.example/": `<html><head><title>Alpha Eats Leeds</title>
    <meta name="description" content="We serve fresh Nigerian food in Leeds">
    <link rel="stylesheet" href="/wp-content/themes/alpha/style.css">
    <script src="https://www.googletagmanager.com/gtag/js?id=G-TEST"></script>
    <script type="application/ld+json">{"@type":"Restaurant","name":"Alpha Eats"}</script>
    </head><body><h1>Alpha Eats</h1><h2>Fresh Nigerian food daily</h2>
    <p>Open Monday to Saturday 11am to 10pm. Call 0113 496 0001.</p>
    <a href="/menu">Menu</a><a href="/about">About us</a>
    <a href="/contact">Contact us</a><p>Copyright 2019 Alpha Eats</p></body></html>`,
  "alpha.example/menu": `<html><head><title>Alpha Eats menu</title></head>
    <body><h1>Our menu</h1><ul><li>Jollof rice</li>
    <li>Grilled tilapia</li><li>Family platters</li></ul></body></html>`,
  "alpha.example/about": `<html><head><title>About Alpha Eats</title></head>
    <body><h1>Family recipes from Lagos</h1>
    <p>We serve fresh Nigerian food for families in Leeds.</p></body></html>`,
  "camdenjollof.example/": `<html><head><title>Camden Jollof House London</title>
    <meta name="description" content="Nigerian restaurant serving jollof rice and grilled tilapia in Camden">
    </head><body><h1>Camden Jollof House</h1>
    <h2>Jollof, suya and family platters</h2>
    <p>214 Camden High Street. Open Monday to Sunday 11:00 to 22:00.</p>
    <a href="/menu">Menu</a><a href="/about">About</a>
    <a href="/contact">Contact</a>
    <p>Copyright 2020 Camden Jollof House</p></body></html>`,
  "camdenjollof.example/menu": `<html><head><title>Camden menu</title></head>
    <body><h1>Menu favourites</h1><ul><li>Smoky jollof rice</li>
    <li>Suya skewers</li><li>Grilled tilapia</li>
    <li>Family platters</li></ul></body></html>`,
  "camdenjollof.example/about": `<html><head><title>About Camden Jollof</title></head>
    <body><h1>Family recipes, Camden energy</h1>
    <p>We serve Nigerian comfort food for lunch, dinner and family gatherings.</p></body></html>`,
  "camdenjollof.example/contact": `<html><head><title>Contact Camden Jollof</title></head>
    <body><p>For tables and parties, write to hello@camdenjollof.example.</p>
    <p>Call 020 7946 0958.</p></body></html>`,
  "alpha.example/contact": `<html><head><title>Contact Alpha Eats</title></head>
    <body><p>Write to hello@alpha.example and we will reply soon.</p></body></html>`,
  "beta.example/": `<html><head><title>Beta Bites Leeds</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="description" content="Beta Bites restaurant in Leeds">
    </head><body><h1>Beta Bites</h1>
    <a href="https://facebook.com/betabites">Facebook</a>
    <a href="/book">Book a table</a>
    <form action="/enquire"><input name="q"></form>
    <p>Email reservations@beta.example for parties.</p>
    <p>Copyright ${year} Beta Bites</p></body></html>`,
  "membercafe.example/": `<html><head><title>Member Cafe York</title></head>
    <body><h1>Member Cafe</h1><p>hello@membercafe.example</p></body></html>`,
  "webby.example/": `<html><head><title>Webby Diner Hull</title>
    <meta name="viewport" content="width=device-width">
    </head><body><form></form><p>hi@webby.example</p>
    <a href="https://instagram.com/webby">Instagram</a>
    <p>Copyright ${year}</p></body></html>`,
};
globalThis.fetch = async (input, init = {}) => {
  const url = String(input);
  fetchedUrls.push(url);
  const jsonRes = (body, status = 200) => new Response(JSON.stringify(body),
    { status, headers: { "Content-Type": "application/json" } });
  if (url.startsWith("https://nominatim.openstreetmap.org/")) {
    const q = decodeURIComponent(new URL(url).searchParams.get("q") || "");
    lastCity = Object.keys(citySets).find((c) => q.includes(c)) || "";
    if (q.includes("Failtown")) return jsonRes({ error: "boom" }, 500);
    if (q.includes("Nowhereville")) return jsonRes([]);
    return jsonRes([{ lat: "53.8", lon: "-1.55",
      boundingbox: ["53.0", "54.6", "-2.4", "-0.7"] }]);
  }
  if (url.includes("/api/interpreter") || url.includes("overpass")) {
    overpassUrls.push(url);
    lastOverpassQuery = decodeURIComponent(
      String(init.body).replace(/^data=/, ""));
    // First mirror always fails (timeout-style) to prove fallback works.
    if (url === "https://overpass.private.coffee/api/interpreter") {
      throw new Error("simulated mirror timeout");
    }
    return jsonRes({ elements: citySets[lastCity] || [] });
  }
  if (url.startsWith("https://api.ratings.food.gov.uk/")) {
    if (init.headers && init.headers["x-api-version"] !== "2") {
      return jsonRes({ error: "missing version" }, 400);
    }
    const address = new URL(url).searchParams.get("address") || "";
    if (address.includes("Leeds")) {
      return jsonRes({ establishments: [{
        FHRSID: 12345, BusinessName: "Alpha Eats",
        BusinessType: "Restaurant/Cafe/Canteen",
        RatingValue: "5", RatingDate: "2026-01-15T00:00:00",
        LocalAuthorityName: "Leeds", PostCode: "LS1 1AA",
        AddressLine1: "1 High Street", AddressLine3: "Leeds",
      }, {
        FHRSID: 999, BusinessName: "Leeds School Kitchen",
        BusinessType: "School/college/university",
        RatingValue: "4", RatingDate: "2026-01-01T00:00:00",
        LocalAuthorityName: "Leeds", PostCode: "LS2 2BB",
      }] });
    }
    return jsonRes({ establishments: [] });
  }
  if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
    const name = new URL(url).searchParams.get("name") || "";
    if (name === "nomx.example") return jsonRes({ Answer: [] });
    return jsonRes({ Answer: [
      { name, type: 15, TTL: 300, data: "10 mail." + name + "." }] });
  }
  const parsed = new URL(url);
  const page = sitePages[parsed.hostname + parsed.pathname];
  if (page) {
    return new Response(page,
      { status: 200, headers: { "Content-Type": "text/html" } });
  }
  if (url.includes("googleapis.com") || url.includes("google.com")) {
    return googleFetch(input, init);
  }
  return new Response("not found", { status: 404 });
};

// Ideas + niche list
const ideasRes = await call("/api/ideas", { cookie: relogin.cookie });
check("ideas endpoint: 53 niches grouped, ideas still testing",
  ideasRes.status === 200 && ideasRes.data.niche_count === 53 &&
  ideasRes.data.niche_groups.length === 10 &&
  ideasRes.data.ideas.every((i) => i.status === "Still testing") &&
  ideasRes.data.ideas.some((i) => i.id === "no_website" && i.question));
check("pending member blocked from research/businesses/ideas",
  (await call("/api/businesses", { cookie: pendingLogin.cookie })).status === 403 &&
  (await call("/api/ideas", { cookie: pendingLogin.cookie })).status === 403 &&
  (await call("/api/research/run", { method: "POST",
    cookie: pendingLogin.cookie,
    body: { niche: "Restaurants", city: "Leeds", count: 5 } })).status === 403);
check("research validation: bad niche / bad count / no city",
  (await call("/api/research/run", { method: "POST", cookie: relogin.cookie,
    body: { niche: "Spaceships", city: "Leeds", count: 5 } })).status === 400 &&
  (await call("/api/research/run", { method: "POST", cookie: relogin.cookie,
    body: { niche: "Restaurants", city: "Leeds", count: 7 } })).status === 400 &&
  (await call("/api/research/run", { method: "POST", cookie: relogin.cookie,
    body: { niche: "Restaurants", city: "", count: 5 } })).status === 400);

// Main run: Leeds restaurants
const run = await call("/api/research/run", { method: "POST",
  cookie: relogin.cookie,
  body: { niche: "Restaurants", city: "Leeds", country: "United Kingdom",
          count: 10, need: "any" } });
check("research run maps niche to OSM tags (amenity=restaurant)",
  run.status === 200 && lastOverpassQuery.includes('["amenity"="restaurant"]'));
check("overpass fallback: private.coffee fails, maps.mail.ru answers",
  overpassUrls[0] === "https://overpass.private.coffee/api/interpreter" &&
  overpassUrls[1] === "https://maps.mail.ru/osm/tools/overpass/api/interpreter" &&
  run.status === 200);
check("bbox clamped to 0.18 degrees around city centre in query",
  lastOverpassQuery.includes("(53.62,-1.73,53.98,-1.37)"));
check("run summary: found 7 after merge, kept 4, excluded 3 with reasons",
  run.data.run.found_count === 7 && run.data.run.kept_count === 4 &&
  run.data.run.excluded_count === 3 &&
  run.data.run.excluded_reasons.no_name === 1 &&
  run.data.run.excluded_reasons.do_not_contact === 1 &&
  run.data.run.excluded_reasons.no_contact === 1 &&
  run.data.run.source.includes("OpenStreetMap") &&
  run.data.run.source_counts["OpenStreetMap"] === 8 &&
  run.data.run.source_counts["Official registers"] === 1 &&
  run.data.run.source_counts["Overture Maps"] === 0 &&
  run.data.run.source_notes.some((n) => /Overture data for Leeds/.test(n)));
const byName = Object.fromEntries(
  run.data.businesses.map((b) => [b.name, b]));
const alpha = byName["Alpha Eats"], beta = byName["Beta Bites"],
      noweb = byName["No Web Noodles"], priv = byName["Private Diner"];
check("stop-listed + duplicate + no-contact businesses never kept",
  !byName["Stop Cafe"] && !byName["Alpha Eats Two"] && !byName["Ghost Grill"]);
check("Alpha: True detail, phone problem, email proof from contact page",
  alpha.label === "True detail" && alpha.problem_id === "not_phone_friendly" &&
  alpha.email === "hello@alpha.example" &&
  alpha.email_source === "Found on the business website" &&
  alpha.email_proof_page === "https://alpha.example/contact" &&
  alpha.email_proof_snippet.includes("hello@alpha.example") &&
  alpha.problem_proof.includes("viewport") && !!alpha.checked_at &&
  alpha.score > 50 && alpha.score_reasons.length >= 2);
check("Beta: General, score capped at 50, draft only asks a question",
  beta.label === "General" && beta.score <= 50 &&
  beta.draft.body.includes("?") &&
  !/not set up for phones|could not find a website/i.test(beta.draft.body));
check("No Web: True detail no-website, email labelled from open data",
  noweb.label === "True detail" && noweb.problem_id === "no_website" &&
  noweb.email === "orders@noweb.example" &&
  /open-data listing/.test(noweb.email_source));
check("SSRF guard: private-IP website never fetched, kept as website-down",
  priv.problem_id === "website_down" && priv.check_first === true &&
  !fetchedUrls.some((u) => u.includes("127.0.0.1")));
check("drafts unique per business, specific detail, opt-out, sign-off",
  alpha.draft.body !== noweb.draft.body &&
  alpha.draft.body.includes("not set up for phones") &&
  noweb.draft.body.includes("could not find a website") &&
  alpha.draft.body.includes("Leeds") && noweb.draft.body.includes("Leeds") &&
  alpha.draft.body.includes('Reply "no thanks"') &&
  alpha.draft.body.includes("Owner") &&
  !/https?:\/\/|\$\d|£\d/.test(alpha.draft.body) &&
  alpha.draft.status === "draft");

check("deeper signals: offerings/headings/hours/phone/pages + noticed bullets",
  alpha.research_signals.offerings.some((x) => /jollof rice/i.test(x)) &&
  alpha.research_signals.offerings.some((x) => /grilled tilapia/i.test(x)) &&
  alpha.research_signals.headings.some((x) => /family recipes/i.test(x)) &&
  /11am to 10pm/i.test(alpha.research_signals.opening_hours) &&
  alpha.research_signals.phone_present === true &&
  alpha.research_signals.pages_checked.length >= 4 &&
  alpha.noticed.some((x) => /Mentions:/.test(x)) &&
  alpha.noticed.some((x) => /not found on pages checked/i.test(x)));
check("multi-source merge: Alpha found in OSM + register, deduped once",
  alpha.sources.includes("OpenStreetMap") &&
  alpha.sources.includes("Official registers") &&
  run.data.businesses.filter((b) => b.name === "Alpha Eats").length === 1 &&
  alpha.research_signals.register.rating === "5" &&
  alpha.research_signals.register.local_authority === "Leeds" &&
  alpha.noticed.some((x) => /Food hygiene rating 5\/5/.test(x)) &&
  alpha.noticed.some((x) => /Found in: .*Official registers/.test(x)));
check("tech + MX signals: WordPress/GA/schema/HTTPS/weight + MX found",
  alpha.research_signals.tech.platform_hints.includes("WordPress") &&
  alpha.research_signals.tech.analytics.includes("Google Analytics") &&
  alpha.research_signals.tech.schema_local_business === true &&
  alpha.research_signals.tech.https === true &&
  alpha.research_signals.tech.page_weight_kb > 0 &&
  alpha.research_signals.email_mx.has_mx === true &&
  alpha.noticed.some((x) => /Email domain accepts mail/.test(x)));
check("draft engine v2: 3 scored variants, personal subjects, why notes",
  alpha.draft.variants.length === 3 &&
  new Set(alpha.draft.variants.map((v) => v.angle)).size === 3 &&
  alpha.draft.variants.every((v) => v.score > 0 && v.why &&
    v.subject.split(/\s+/).length <= 7 &&
    !/^A quick question for/i.test(v.subject)) &&
  alpha.draft.quality_score === Math.max(...alpha.draft.variants.map((v) => v.score)) &&
  /specific proven detail|open loop|easy yes\/no/i.test(alpha.draft.quality_notes));
check("fallback draft uses niche money language + specific offering",
  /table bookings|orders|guests/i.test(alpha.draft.body) &&
  /jollof|tilapia|family platters|High Street|Nigerian/i.test(alpha.draft.body) &&
  alpha.draft.body.split(/\s+/).length >= 50);

// 3-tick enforcement + approval = ready, nothing sent
const alphaDraftId = alpha.draft.id;
check("approve without all 3 ticks refused",
  (await call(`/api/drafts/${alphaDraftId}/approve`, { method: "POST",
    cookie: relogin.cookie,
    body: { still_open: true, independent: true, right_person: false } }))
    .status === 400);
const approvedDraft = await call(`/api/drafts/${alphaDraftId}/approve`,
  { method: "POST", cookie: relogin.cookie,
    body: { still_open: true, independent: true, right_person: true } });
check("approve with 3 ticks = approved, ready-to-send message",
  approvedDraft.status === 200 &&
  /Ready to send/.test(approvedDraft.data.message) &&
  approvedDraft.data.businesses.find((b) => b.name === "Alpha Eats")
    .draft.status === "approved" && google.sent.length === 1);
const edited = await call(`/api/drafts/${alphaDraftId}`,
  { method: "PATCH", cookie: relogin.cookie,
    body: { body: alpha.draft.body + "\n\nOne more line." } });
check("editing an approved draft sends it back to draft",
  edited.data.businesses.find((b) => b.name === "Alpha Eats")
    .draft.status === "draft");
await call(`/api/drafts/${alphaDraftId}/approve`, { method: "POST",
  cookie: relogin.cookie,
  body: { still_open: true, independent: true, right_person: true } });
const regenApproved = await call(`/api/drafts/${alphaDraftId}/regenerate`,
  { method: "POST", cookie: relogin.cookie, body: { angle: "shorter" } });
check("regenerating an approved draft returns it to draft",
  regenApproved.status === 200 &&
  regenApproved.data.businesses.find((b) => b.name === "Alpha Eats")
    .draft.status === "draft" &&
  regenApproved.data.draft.angle === "shorter");
await call(`/api/drafts/${alphaDraftId}/approve`, { method: "POST",
  cookie: relogin.cookie,
  body: { still_open: true, independent: true, right_person: true } });

// Draft ownership: member sees business, not owner's draft text
const memberView = await call("/api/businesses", { cookie: member.cookie });
const alphaForMember = memberView.data.businesses
  .find((b) => b.name === "Alpha Eats");
check("business team-visible, member has no draft yet, owner's text private",
  !!alphaForMember && alphaForMember.draft === null &&
  alphaForMember.other_drafts.some((o) =>
    o.owner_name === "Owner One") &&
  !JSON.stringify(alphaForMember).includes(alpha.draft.body.slice(0, 40)));
check("member cannot edit/approve owner's draft (404)",
  (await call(`/api/drafts/${alphaDraftId}`, { method: "PATCH",
    cookie: member.cookie, body: { body: "hacked" } })).status === 404 &&
  (await call(`/api/drafts/${alphaDraftId}/approve`, { method: "POST",
    cookie: member.cookie,
    body: { still_open: true, independent: true, right_person: true } }))
    .status === 404);

// Member's own run; owner cannot edit member's draft
const memberRun = await call("/api/research/run", { method: "POST",
  cookie: member.cookie,
  body: { niche: "Cafés", city: "York", country: "United Kingdom", count: 5 } });
const memberCafe = memberRun.data.businesses
  .find((b) => b.name === "Member Cafe");
check("member research run works (amenity=cafe), draft is theirs",
  memberRun.status === 200 &&
  lastOverpassQuery.includes('["amenity"="cafe"]') &&
  memberCafe.draft.mine === true &&
  memberCafe.email === "hello@membercafe.example");
check("owner cannot edit member's draft (404)",
  (await call(`/api/drafts/${memberCafe.draft.id}`, { method: "PATCH",
    cookie: relogin.cookie, body: { body: "owner edit" } })).status === 404);
const rejected = await call(`/api/drafts/${memberCafe.draft.id}/reject`,
  { method: "POST", cookie: member.cookie, body: {} });
check("creator can reject own draft",
  rejected.data.businesses.find((b) => b.name === "Member Cafe")
    .draft.status === "rejected");

// Regenerate: owner-of-draft only, angle choice, variant switching.
const regenBeta = await call(`/api/drafts/${beta.draft.id}/regenerate`,
  { method: "POST", cookie: relogin.cookie, body: { angle: "money_leak" } });
const betaAfterRegen = regenBeta.data.businesses.find((b) => b.name === "Beta Bites");
check("regenerate money-leak: fresh scored variants, still draft, nothing sent",
  regenBeta.status === 200 && betaAfterRegen.draft.status === "draft" &&
  betaAfterRegen.draft.variants.length === 3 &&
  betaAfterRegen.draft.variants.every((v) => v.angle === "money_leak") &&
  betaAfterRegen.draft.quality_score > 0);
check("member cannot regenerate owner's draft (404)",
  (await call(`/api/drafts/${beta.draft.id}/regenerate`,
    { method: "POST", cookie: member.cookie, body: { angle: "auto" } }))
    .status === 404);
const switched = await call(`/api/drafts/${beta.draft.id}`,
  { method: "PATCH", cookie: relogin.cookie, body: { variant_index: 1 } });
const betaSwitched = switched.data.businesses.find((b) => b.name === "Beta Bites");
check("variant picker switches subject/body/angle/quality server-side",
  switched.status === 200 &&
  betaSwitched.draft.subject === betaAfterRegen.draft.variants[1].subject &&
  betaSwitched.draft.body === betaAfterRegen.draft.variants[1].body &&
  betaSwitched.draft.quality_score === betaAfterRegen.draft.variants[1].score);
check("rejected draft cannot be regenerated",
  (await call(`/api/drafts/${memberCafe.draft.id}/regenerate`,
    { method: "POST", cookie: member.cookie, body: { angle: "auto" } }))
    .status === 400);

// Need filter
const needRun = await call("/api/research/run", { method: "POST",
  cookie: relogin.cookie,
  body: { niche: "Restaurants", city: "Hull", count: 5, need: "no_website" } });
check("need filter: only no-website kept, other excluded with reason",
  needRun.data.run.kept_count === 1 &&
  needRun.data.run.excluded_reasons.does_not_match_need === 1 &&
  needRun.data.businesses.some((b) => b.name === "Hull Noodles") &&
  !needRun.data.businesses.some((b) => b.name === "Webby Diner"));

// Own niche
const ownRun = await call("/api/research/run", { method: "POST",
  cookie: relogin.cookie,
  body: { own_niche: "wedding cake makers", city: "Bristol", count: 5 } });
check("own niche searches by name/tags, kept with draft",
  ownRun.status === 200 && lastOverpassQuery.includes("wedding.*cake") &&
  ownRun.data.businesses.some((b) => b.name === "Bristol Wedding Cakes" &&
    b.niche === "wedding cake makers"));

// Rich London restaurant fixture: deeper signals + solid fallback.
const londonRun = await call("/api/research/run", { method: "POST",
  cookie: relogin.cookie,
  body: { niche: "Restaurants", city: "London", country: "United Kingdom", count: 5 } });
const camden = londonRun.data.businesses.find((b) => b.name === "Camden Jollof House");
check("London fixture: menu/about/contact signals proven and shown",
  londonRun.status === 200 && !!camden &&
  camden.research_signals.offerings.some((x) => /smoky jollof/i.test(x)) &&
  camden.research_signals.location.street === "214 Camden High Street" &&
  /11:00 to 22:00/.test(camden.research_signals.opening_hours) &&
  camden.research_signals.pages_checked.length >= 4 &&
  camden.noticed.some((x) => /Camden High Street/.test(x)));
check("London fixture: personalized subject/body, variants, quality",
  camden.draft.variants.length === 3 &&
  camden.draft.quality_score >= 70 &&
  !/^A quick question for/i.test(camden.draft.subject) &&
  /jollof|suya|tilapia|Camden/i.test(camden.draft.subject + " " + camden.draft.body) &&
  /table bookings|orders|guests/i.test(camden.draft.body));
check("detail panel: about/have/missing/pitch/proof from proven signals",
  !!camden.detail &&
  camden.detail.about.niche === "Restaurants" &&
  /11:00 to 22:00/.test(camden.detail.about.opening_hours) &&
  camden.detail.have.some((x) => /jollof|tilapia|offer/i.test(x)) &&
  camden.detail.have.some((x) => /Public email/.test(x)) &&
  camden.detail.missing.some((x) => /not found on pages checked|not set up for phones/i.test(x)) &&
  !!camden.detail.pitch.service &&
  /may/.test(camden.detail.pitch.why) &&
  !!camden.detail.pitch.first_question &&
  /free one-page check/i.test(camden.detail.pitch.free_offer) &&
  camden.detail.proof.label === camden.label &&
  camden.detail.proof.score === camden.score &&
  camden.detail.proof.score_reasons.length > 0);
check("static: detail panel + Make my message + contacted state in UI",
  app.includes("Full details &amp; pitch") &&
  app.includes("What they HAVE (proven)") &&
  app.includes("What they DON'T have (not found on pages checked)") &&
  app.includes("Pitch this") &&
  app.includes("Make my message") &&
  app.includes("make-my-message") &&
  app.includes("Another member already contacted") &&
  app.includes("What they HAVE (proven):") &&
  workerSrc.includes("/my-draft") &&
  schema.includes("UNIQUE (business_id, created_by)"));
console.log("EXAMPLE_DRAFT_SUBJECT: " + camden.draft.subject);
console.log("EXAMPLE_DRAFT_BODY:\n" + camden.draft.body);

// AI drafting when env.AI exists; fallback when it fails
const aiModelsUsed = [];
env.AI = { run: async (model) => {
  aiModelsUsed.push(model);
  return { response: JSON.stringify({ variants: [
    { angle: "observation", subject: "A quick question for Bath Buns",
      body: "Hello Bath Buns team, guaranteed results at https://spam.example. " +
        "Buy now and double your sales today with this amazing offer for Bath bakeries everywhere now please?" },
    { angle: "observation", subject: "Bath Buns orders?",
      body: "Hello Bath Buns team — I checked bakeries in Bath and could not find a website for Bath Buns in the listing. " +
        "That may mean people who want cakes or bread check a rival first, especially when they search on phones. " +
        "I can show the one simple page I would start with, using only what I found. " +
        "Want me to send the one-page check for Bath Buns?" },
    { angle: "money_leak", subject: "Bath cake orders?",
      body: "Hello Bath Buns team, one possible leak is simple: I could not find a website for you when I checked Bath bakeries. " +
        "Orders often start with a quick phone search, and no page to check may send some buyers elsewhere. " +
        "A small page with your bakes, location and contact path may help. " +
        "Shall I show you where an order enquiry may be leaking?" },
  ] }) };
} };
const aiRun = await call("/api/research/run", { method: "POST",
  cookie: relogin.cookie,
  body: { niche: "Bakeries", city: "Bath", count: 5 } });
const bathBuns = aiRun.data.businesses.find((b) => b.name === "Bath Buns");
check("Workers AI JSON variants: primary 70B model, invalid rejected, best scored chosen",
  aiModelsUsed[0] === "@cf/meta/llama-3.3-70b-instruct-fp8-fast" &&
  bathBuns.draft.variants.length === 3 &&
  bathBuns.draft.variants.some((v) => v.source === "ai") &&
  !bathBuns.draft.body.includes("guaranteed") &&
  !bathBuns.draft.body.includes("spam.example") &&
  bathBuns.draft.body.includes('Reply "no thanks"') &&
  bathBuns.draft.quality_score > 0);
const modelFallbacks = [];
env.AI = { run: async (model) => {
  modelFallbacks.push(model);
  if (model.includes("llama-3.3")) throw new Error("primary down");
  return { response: JSON.stringify({ variants: [
    { angle: "helpful", subject: "Kent Cakes orders?",
      body: "Hello Kent Cakes team — a helpful thought from checking bakeries in Kent. " +
        "I could not find a website for Kent Cakes in the listing I checked. " +
        "That may mean cake buyers who search on phones choose a bakery they can check first. " +
        "I can map one simple page with your bakes and contact path. " +
        "Would a short sample page help you judge it?" },
  ] }) };
} };
const fallbackRun = await call("/api/research/run", { method: "POST",
  cookie: relogin.cookie,
  body: { niche: "Bakeries", city: "Kent", count: 5 } });
const kentCakes = fallbackRun.data.businesses
  .find((b) => b.name === "Kent Cakes");
check("AI model fallback: Llama fails, Gemma answers, variants filled + scored",
  modelFallbacks[0].includes("llama-3.3") &&
  modelFallbacks[1] === "@cf/google/gemma-4-26b-a4b-it" &&
  kentCakes.draft.variants.length === 3 &&
  kentCakes.draft.variants.some((v) => v.source === "ai") &&
  kentCakes.draft.body.includes('Reply "no thanks"'));
env.AI = { run: async () => { throw new Error("ai down"); } };
const deterministicRun = await call("/api/research/run", { method: "POST",
  cookie: relogin.cookie,
  body: { niche: "Bakeries", city: "Cambridge", count: 5 } });
const cambridgeCrumb = deterministicRun.data.businesses
  .find((b) => b.name === "Cambridge Crumb");
check("all AI fails: deterministic niche-smart fallback still scored",
  cambridgeCrumb.draft.variants.length === 3 &&
  cambridgeCrumb.draft.variants.every((v) => v.source === "fallback") &&
  cambridgeCrumb.draft.body.includes("could not find a website") &&
  /orders|customers|bakes/i.test(cambridgeCrumb.draft.body));
delete env.AI;

// Large count batches at 50, duplicates excluded on re-run
const batchRun = await call("/api/research/run", { method: "POST",
  cookie: relogin.cookie,
  body: { niche: "Restaurants", city: "Leeds", count: 1000 } });
check("count 1000 runs in batches of 50, re-run dedupes team-wide",
  batchRun.data.run.processed_count <= 50 &&
  /batches of 50/.test(batchRun.data.run.batch_note) &&
  batchRun.data.run.kept_count === 0 &&
  batchRun.data.run.excluded_reasons.duplicate >= 4);

// Source failure = clear simple error, no crash, run recorded
const failRunRes = await call("/api/research/run", { method: "POST",
  cookie: relogin.cookie,
  body: { niche: "Restaurants", city: "Failtown", count: 5 } });
check("source failure = clear 502, nothing saved",
  failRunRes.status === 502 &&
  /busy right now/.test(failRunRes.data.error) && /smaller city/.test(failRunRes.data.error));
const afterFail = await call("/api/businesses", { cookie: relogin.cookie });
check("failed run recorded honestly",
  afterFail.data.runs[0].status === "failed" &&
  afterFail.data.runs[0].city === "Failtown");
const noCity = await call("/api/research/run", { method: "POST",
  cookie: relogin.cookie,
  body: { niche: "Restaurants", city: "Nowhereville", count: 5 } });
check("unknown city = clear message",
  noCity.status === 502 && /could not find/.test(noCity.data.error));
check("health reports research source",
  ["4-research", "complete"].includes((await call("/api/health")).data.step) &&
  (await call("/api/health")).data.researchSource === "OpenStreetMap");


// --- Complete app: sending, follow-ups, replies, tools -------
check("static: no placeholder pages remain",
  !app.includes("Coming soon") && !app.includes("pageSoon") &&
  !app.includes("later step") && app.includes('label: "Test the AI"') &&
  app.includes("Enable reply reading") && app.includes("Send this email") &&
  app.includes("Check now") && app.includes("Free check"));
check("static: cron trigger + scheduled handler, never auto-sends",
  wrangler.includes('crons = ["*/5 * * * *"]') &&
  workerSrc.includes("async scheduled") &&
  workerSrc.includes("NEVER sends email"));
check("schema: complete-app tables + claim indexes",
  ["sent_emails", "follow_ups", "replies", "feedback", "ideas",
   "ai_lessons", "sent_first_business_idx", "must_change_password",
   "scopes"].every((x) => schema.includes(x)));
check("worker: default scope send-only, readonly only on explicit reconnect",
  workerSrc.includes('mode === "readonly" ? GOOGLE_READONLY_SCOPES : GOOGLE_SCOPES'));

// Reconnect owner Gmail (send-only default).
google.email = "owner.work@gmail.com";
google.refresh = "refresh-secret-1";
const reconnect = await connectState(relogin.cookie);
check("default reconnect scope is still send-only (no readonly)",
  !new URL(reconnect.location).searchParams.get("scope").includes("readonly"));
await rawCall(`/api/gmail/callback?code=auth-code&state=${reconnect.state}`,
  { cookie: relogin.cookie });
const ownerGmails2 = await call("/api/gmail-accounts", { cookie: relogin.cookie });
const ownerGmail = ownerGmails2.data.gmail_accounts[0];
check("reconnected Gmail is send-only, reply_reading false",
  ownerGmail.status === "connected" && ownerGmail.reply_reading === false &&
  ownerGmail.effective_limit === 100);
const alphaBiz = DB._raw.prepare(
  "SELECT * FROM businesses WHERE name = 'Alpha Eats'").get();

// Send gates: missing business address, pause, real sending off.
await call("/api/settings", { method: "PATCH", cookie: relogin.cookie,
  body: { real_sending: true, paused: false, business_address: "" } });
const noAddress = await call(`/api/drafts/${alphaDraftId}/send`,
  { method: "POST", cookie: relogin.cookie,
    body: { gmail_account_id: ownerGmail.id } });
check("send blocked without real business address",
  noAddress.status === 400 && /business address/.test(noAddress.data.error));
await call("/api/settings", { method: "PATCH", cookie: relogin.cookie,
  body: { business_address: "1 Test Street, Lagos, Nigeria", paused: true } });
check("send blocked while paused",
  (await call(`/api/drafts/${alphaDraftId}/send`, { method: "POST",
    cookie: relogin.cookie, body: { gmail_account_id: ownerGmail.id } }))
    .status === 403);
await call("/api/settings", { method: "PATCH", cookie: relogin.cookie,
  body: { paused: false, real_sending: false } });
check("send blocked while Real sending Off",
  (await call(`/api/drafts/${alphaDraftId}/send`, { method: "POST",
    cookie: relogin.cookie, body: { gmail_account_id: ownerGmail.id } }))
    .status === 403);
await call("/api/settings", { method: "PATCH", cookie: relogin.cookie,
  body: { real_sending: true } });
check("member cannot send owner's draft (404)",
  (await call(`/api/drafts/${alphaDraftId}/send`, { method: "POST",
    cookie: member.cookie, body: { gmail_account_id: ownerGmail.id } }))
    .status === 404);

// Warm-up limit gate: warm-up day 0 = 5 today.
await call(`/api/gmail-accounts/${ownerGmail.id}`,
  { method: "PATCH", cookie: relogin.cookie,
    body: { warmup_enabled: true, warmup_day: 0, daily_limit: 100 } });
const warmList = await call("/api/gmail-accounts", { cookie: relogin.cookie });
check("warm-up day 0 effective limit is 5",
  warmList.data.gmail_accounts[0].effective_limit === 5 &&
  /warm-up day 0 of 21/.test(warmList.data.gmail_accounts[0].warmup_label));
const lagosToday = new Intl.DateTimeFormat("en-CA",
  { timeZone: "Africa/Lagos", year: "numeric", month: "2-digit", day: "2-digit" })
  .format(new Date());
DB._raw.prepare(
  "UPDATE gmail_accounts SET sent_today = 5, sent_date = ? WHERE id = ?"
).run(lagosToday, ownerGmail.id);
const sentBefore = google.sent.length;
check("send blocked at warm-up daily limit",
  (await call(`/api/drafts/${alphaDraftId}/send`, { method: "POST",
    cookie: relogin.cookie, body: { gmail_account_id: ownerGmail.id } }))
    .status === 429 && google.sent.length === sentBefore);
DB._raw.prepare(
  "UPDATE gmail_accounts SET sent_today = 0, sent_date = ?, warmup_enabled = 0 WHERE id = ?"
).run(lagosToday, ownerGmail.id);

// Happy-path send + idempotency + follow-ups scheduled.
const sendAlpha = await call(`/api/drafts/${alphaDraftId}/send`,
  { method: "POST", cookie: relogin.cookie,
    body: { gmail_account_id: ownerGmail.id } });
const alphaRaw = Buffer.from(
  google.sent[google.sent.length - 1].raw, "base64url").toString("utf8");
check("approved draft sends via chosen Gmail to business email",
  sendAlpha.status === 200 && /Sent to hello@alpha\.example/.test(sendAlpha.data.message) &&
  alphaRaw.includes("To: hello@alpha.example") &&
  alphaRaw.includes("From: owner.work@gmail.com"));
check("follow-ups scheduled at 3/7/14, business contacted",
  DB._raw.prepare(
    "SELECT COUNT(*) AS n FROM follow_ups WHERE business_id = ? AND status = 'scheduled'"
  ).get(alphaBiz.id).n === 3 &&
  DB._raw.prepare("SELECT status FROM businesses WHERE id = ?")
    .get(alphaBiz.id).status === "contacted");
const resend = await call(`/api/drafts/${alphaDraftId}/send`,
  { method: "POST", cookie: relogin.cookie,
    body: { gmail_account_id: ownerGmail.id } });
check("double-send prevented (already emailed team-wide)",
  resend.status === 409 &&
  DB._raw.prepare(
    "SELECT COUNT(*) AS n FROM sent_emails WHERE business_id = ? AND kind = 'first' AND status = 'sent'"
  ).get(alphaBiz.id).n === 1);

// Stop list blocks an approved draft.
const betaBiz = DB._raw.prepare(
  "SELECT * FROM businesses WHERE name = 'Beta Bites'").get();
const betaDraft = DB._raw.prepare(
  "SELECT * FROM drafts WHERE business_id = ?").get(betaBiz.id);
await call(`/api/drafts/${betaDraft.id}/approve`, { method: "POST",
  cookie: relogin.cookie,
  body: { still_open: true, independent: true, right_person: true } });
await call("/api/do-not-contact", { method: "POST", cookie: relogin.cookie,
  body: { email: "reservations@beta.example", reason: "test stop" } });
check("send blocked for stop-listed business",
  (await call(`/api/drafts/${betaDraft.id}/send`, { method: "POST",
    cookie: relogin.cookie, body: { gmail_account_id: ownerGmail.id } }))
    .status === 403);

// Follow-up due -> prepared draft -> approve -> send.
DB._raw.prepare(
  "UPDATE follow_ups SET due_at = ? WHERE business_id = ? AND stage = 3"
).run(new Date(Date.now() - 1000).toISOString(), alphaBiz.id);
const fuList = await call("/api/follow-ups", { cookie: relogin.cookie });
const fu3 = fuList.data.follow_ups.find((f) => f.stage === 3);
check("due follow-up prepared with unique draft, not auto-sent",
  !!fu3 && fu3.status === "due" && fu3.body.includes("Alpha Eats") &&
  fu3.body.includes("no thanks"));
check("follow-up send before approval refused",
  (await call(`/api/follow-ups/${fu3.id}/send`, { method: "POST",
    cookie: relogin.cookie, body: { gmail_account_id: ownerGmail.id } }))
    .status === 400);
await call(`/api/follow-ups/${fu3.id}/approve`,
  { method: "POST", cookie: relogin.cookie, body: {} });
const fuSend = await call(`/api/follow-ups/${fu3.id}/send`,
  { method: "POST", cookie: relogin.cookie,
    body: { gmail_account_id: ownerGmail.id } });
check("follow-up day 3: observation/value angle, original subject thread",
  /useful detail/i.test(fu3.body) && !/^Hello .*just checking in/i.test(fu3.body) &&
  fu3.subject.startsWith("Re: ") && /Alpha Eats|jollof|tilapia/i.test(fu3.body));
check("approved follow-up sends via chosen Gmail",
  fuSend.status === 200 && /Follow-up sent/.test(fuSend.data.message) &&
  DB._raw.prepare("SELECT status FROM follow_ups WHERE id = ?")
    .get(fu3.id).status === "sent");

// Enable reply reading: explicit reconnect with readonly scope.
const prevFetch = globalThis.fetch;
const threadMessages = {};
globalThis.fetch = async (input, init = {}) => {
  const url = String(input);
  const jsonRes = (body, status = 200) => new Response(JSON.stringify(body),
    { status, headers: { "Content-Type": "application/json" } });
  if (url === "https://oauth2.googleapis.com/token") {
    const fields = new URLSearchParams(init.body);
    if (fields.get("grant_type") === "authorization_code") {
      return jsonRes({ access_token: "access-1", refresh_token: "refresh-secret-1",
        scope: "openid email https://www.googleapis.com/auth/gmail.send " +
               "https://www.googleapis.com/auth/gmail.readonly" });
    }
    return jsonRes({ access_token: "access-1" });
  }
  if (url.includes("/gmail/v1/users/me/threads/")) {
    const tid = decodeURIComponent(url.split("/threads/")[1].split("?")[0]);
    return jsonRes({ messages: threadMessages[tid] || [] });
  }
  if (url === "https://gmail.googleapis.com/gmail/v1/users/me/messages/send") {
    google.sent.push(JSON.parse(init.body));
    return jsonRes({ id: "msg-" + google.sent.length, threadId: "thread-alpha" });
  }
  return prevFetch(input, init);
};
// Give the Alpha send a thread id, as Gmail would.
DB._raw.prepare(
  "UPDATE sent_emails SET gmail_thread_id = 'thread-alpha', gmail_message_id = 'sent-alpha' WHERE business_id = ? AND kind = 'first'"
).run(alphaBiz.id);
const b64url = (text) => Buffer.from(text, "utf8").toString("base64url");
const gmailMsg = (id, from, subject, body) => ({
  id, threadId: "thread-alpha", snippet: body.slice(0, 60),
  internalDate: String(Date.now()),
  payload: { mimeType: "text/plain",
    headers: [{ name: "From", value: from }, { name: "Subject", value: subject }],
    body: { data: b64url(body) } },
});
threadMessages["thread-alpha"] = [
  gmailMsg("sent-alpha", "owner.work@gmail.com", "A quick question", "our sent mail"),
  gmailMsg("reply-alpha", "hello@alpha.example", "Re: A quick question",
    "Hello, this sounds good. I am interested, please tell me more."),
  gmailMsg("reply-stranger", "someone@else.example", "Re: A quick question",
    "I am interested too but I am not the business you emailed."),
];
const readonlyConnect = await rawCall(
  `/api/gmail/connect?mode=readonly&gmail_id=${ownerGmail.id}`,
  { cookie: relogin.cookie });
const readonlyUrl = new URL(readonlyConnect.headers.get("Location"));
check("enable reply reading requests readonly for that Gmail only",
  readonlyConnect.status === 302 &&
  readonlyUrl.searchParams.get("scope").includes("gmail.readonly") &&
  readonlyUrl.searchParams.get("login_hint") === "owner.work@gmail.com");
google.email = "owner.work@gmail.com";
await rawCall(
  `/api/gmail/callback?code=auth-code&state=${readonlyUrl.searchParams.get("state")}`,
  { cookie: relogin.cookie });
const afterReadonly = await call("/api/gmail-accounts", { cookie: relogin.cookie });
check("reply_reading stored per Gmail after reconnect",
  afterReadonly.data.gmail_accounts[0].reply_reading === true);

const checkNow = await call("/api/replies/check",
  { method: "POST", cookie: relogin.cookie });
const alphaReply = checkNow.data.replies
  .find((r) => r.business_name === "Alpha Eats");
check("check now finds only the emailed business reply, interested + draft",
  checkNow.status === 200 && checkNow.data.found === 1 &&
  alphaReply.intent === "interested" &&
  /free one-page check/.test(alphaReply.draft_body) &&
  !checkNow.data.replies.some((r) => r.from_email === "someone@else.example"));
check("real reply cancels remaining follow-ups",
  DB._raw.prepare(
    `SELECT COUNT(*) AS n FROM follow_ups WHERE business_id = ?
       AND status IN ('scheduled','due','approved')`
  ).get(alphaBiz.id).n === 0);
await call(`/api/replies/${alphaReply.id}/approve`,
  { method: "POST", cookie: relogin.cookie, body: {} });
const replySend = await call(`/api/replies/${alphaReply.id}/send`,
  { method: "POST", cookie: relogin.cookie,
    body: { gmail_account_id: ownerGmail.id } });
check("approved reply answer sends",
  replySend.status === 200 && /Answer sent/.test(replySend.data.message));

// Classification + spec answers across intents.
function seedSent(businessName, threadId) {
  const biz = DB._raw.prepare(
    "SELECT * FROM businesses WHERE name = ?").get(businessName);
  const id = "sent-" + threadId;
  DB._raw.prepare(
    `INSERT OR IGNORE INTO sent_emails
       (id, business_id, sender_id, gmail_account_id, kind, recipient,
        subject, body, gmail_message_id, gmail_thread_id, status, sent_at,
        created_at, updated_at)
     VALUES (?, ?, ?, ?, 'first', ?, 'A quick question', 'hello', ?, ?, 'sent', ?, ?, ?)`
  ).run(id, biz.id, owner.data.profile.id, ownerGmail.id, biz.email,
        "sentmsg-" + threadId, threadId,
        new Date().toISOString(), new Date().toISOString(),
        new Date().toISOString());
  return biz;
}
const seedCases = [
  ["No Web Noodles", "thread-price", "orders@noweb.example",
   "How much does this cost? What is your price?"],
  ["Kent Cakes", "thread-stop", "cakes@kentcakes.example",
   "No thanks, please stop emailing us."],
  ["Bath Buns", "thread-angry", "buns@bathbuns.example",
   "This is harassment. I will speak to my lawyer about legal action."],
  ["Bristol Wedding Cakes", "thread-notnow", "hello@bristolcakes.example",
   "Not now, we are busy. Try again next month please."],
  ["Hull Noodles", "thread-robot", "hello@hullnoodles.example",
   "Are you a robot or a real person?"],
];
for (const [name, tid, from, body] of seedCases) {
  seedSent(name, tid);
  threadMessages[tid] = [gmailMsg("reply-" + tid, from, "Re: A quick question", body)];
}
const check2 = await call("/api/replies/check",
  { method: "POST", cookie: relogin.cookie });
const byIntent = Object.fromEntries(
  check2.data.replies.map((r) => [r.business_name, r]));
check("price reply gets exact spec answer",
  byIntent["No Web Noodles"].intent === "price" &&
  byIntent["No Web Noodles"].draft_body.includes(
    "It depends on what you need, so I don't want to guess. Can I ask what you'd like to change first?"));
check("robot reply gets exact spec answer",
  byIntent["Hull Noodles"].intent === "robot" &&
  byIntent["Hull Noodles"].draft_body.includes(
    "Software helps write our messages, and a person reads and approves each one."));
check("stop reply: no answer, permanent team stop, business stopped",
  byIntent["Kent Cakes"].intent === "stop" &&
  byIntent["Kent Cakes"].status === "no_reply_needed" &&
  byIntent["Kent Cakes"].draft_body === "" &&
  !!DB._raw.prepare(
    "SELECT id FROM do_not_contact WHERE email = 'cakes@kentcakes.example'").get() &&
  DB._raw.prepare("SELECT status FROM businesses WHERE name = 'Kent Cakes'")
    .get().status === "stopped");
check("angry/legal reply: nothing drafted, person flagged",
  byIntent["Bath Buns"].intent === "angry_legal_sad" &&
  byIntent["Bath Buns"].status === "needs_person" &&
  byIntent["Bath Buns"].draft_body === "");
check("not-now reply snoozed with a date",
  byIntent["Bristol Wedding Cakes"].intent === "not_now" &&
  !!byIntent["Bristol Wedding Cakes"].snooze_until);

// Reports, dashboard, free check, test AI.
const reports = await call("/api/reports", { cookie: relogin.cookie });
check("reports: totals, members, niches, ideas still testing",
  reports.status === 200 && reports.data.totals.sent >= 3 &&
  reports.data.totals.interested >= 1 && reports.data.totals.stops >= 2 &&
  reports.data.still_testing === true &&
  reports.data.members.length >= 2 && reports.data.niches.length >= 1 &&
  reports.data.ideas.every((i) => i.status === "Still testing"));
const dash = await call("/api/dashboard", { cookie: relogin.cookie });
check("dashboard: real counts",
  dash.status === 200 && dash.data.totals.researched >= 4 &&
  typeof dash.data.new_replies === "number");
const freeCheck = await call("/api/free-check", { method: "POST",
  cookie: relogin.cookie,
  body: { name: "Alpha Eats", url: "alpha.example", city: "Leeds" } });
check("free check runs website checks + one-page report",
  freeCheck.status === 200 && freeCheck.data.website_opens === true &&
  freeCheck.data.findings.some((f) => f.id === "not_phone_friendly") &&
  /won't bill you/.test(freeCheck.data.report_text));
check("free check SSRF guard blocks localhost",
  (await call("/api/free-check", { method: "POST", cookie: relogin.cookie,
    body: { url: "http://127.0.0.1/admin" } })).status === 400);
const draftsBefore = DB._raw.prepare(
  "SELECT COUNT(*) AS n FROM drafts").get().n;
const testAi = await call("/api/test-ai", { method: "POST",
  cookie: relogin.cookie,
  body: { niche: "Restaurants", business_name: "Sample Eats", city: "London",
          problem_id: "not_phone_friendly",
          detail: "Homepage has no mobile viewport.",
          facts: "serves fresh Nigerian food",
          offerings: "smoky jollof rice, suya skewers, family platters",
          street: "214 Camden High Street", angle: "auto" } });
check("test the AI drafts a labelled test, saves nothing",
  testAi.status === 200 && testAi.data.test === true &&
  /nothing was saved/.test(testAi.data.message) &&
  testAi.data.body.includes("Sample Eats") &&
  DB._raw.prepare("SELECT COUNT(*) AS n FROM drafts").get().n === draftsBefore);
check("test the AI shows variants, scores, why + noticed signals",
  testAi.data.variants.length === 3 &&
  testAi.data.variants.every((v) => v.score > 0 && v.why) &&
  testAi.data.quality_score > 0 && !!testAi.data.quality_notes &&
  testAi.data.noticed.some((x) => /jollof|Camden/i.test(x)) &&
  /jollof|suya|Camden|Sample Eats/i.test(testAi.data.subject + " " + testAi.data.body));

// Feedback, ideas CRUD, lessons.
const fb = await call("/api/feedback", { method: "POST", cookie: member.cookie,
  body: { message: "The Businesses page is clear." } });
check("member submits feedback, owner sees it",
  fb.status === 201 &&
  (await call("/api/feedback", { cookie: relogin.cookie }))
    .data.feedback.some((f) => f.message.includes("clear")));
const fbId = fb.data.feedback[0].id;
check("member cannot mark feedback done, owner can",
  (await call(`/api/feedback/${fbId}/done`,
    { method: "POST", cookie: member.cookie })).status === 403 &&
  (await call(`/api/feedback/${fbId}/done`,
    { method: "POST", cookie: relogin.cookie })).status === 200);
const newIdea = await call("/api/ideas", { method: "POST", cookie: member.cookie,
  body: { title: "No online menu", sign: "No menu on site",
          cost: "Hungry people may leave", service: "Online menu",
          question: "Can people see your menu online?" } });
const customIdea = newIdea.data.ideas.find((i) => i.title === "No online menu");
check("team can add an idea (still testing)",
  newIdea.status === 201 && !!customIdea && customIdea.is_custom === true);
check("creator edits own idea; member cannot edit built-in idea",
  (await call(`/api/ideas/${customIdea.id}`, { method: "PATCH",
    cookie: member.cookie, body: { title: "No online menu v2" } })).status === 200 &&
  (await call("/api/ideas/no_website", { method: "PATCH",
    cookie: member.cookie, body: { active: false } })).status === 403);
check("owner can switch an idea off and on",
  (await call(`/api/ideas/${customIdea.id}`, { method: "PATCH",
    cookie: relogin.cookie, body: { active: false } })).status === 200 &&
  (await call(`/api/ideas/${customIdea.id}`, { method: "PATCH",
    cookie: relogin.cookie, body: { active: true } })).status === 200);
check("only owner approves AI lessons; lesson can be undone",
  (await call("/api/lessons", { method: "POST", cookie: member.cookie,
    body: { lesson: "Be brief" } })).status === 403);
const lesson = await call("/api/lessons", { method: "POST",
  cookie: relogin.cookie, body: { lesson: "Always keep emails under 120 words." } });
const lessonId = lesson.data.lessons[0].id;
check("owner lesson saved + undo works",
  lesson.status === 201 &&
  (await call(`/api/lessons/${lessonId}/undo`,
    { method: "POST", cookie: relogin.cookie }))
    .data.lessons.find((l) => l.id === lessonId).active === false);

// Password change, owner reset + forced change, sessions.
check("password change needs current password",
  (await call("/api/me/password", { method: "POST", cookie: member.cookie,
    body: { current_password: "wrong", new_password: "new-member-pass-1" } }))
    .status === 401);
check("member changes own password",
  (await call("/api/me/password", { method: "POST", cookie: member.cookie,
    body: { current_password: "member-pass-123",
            new_password: "new-member-pass-1" } })).status === 200);
const memberRelogin = await call("/api/login", { method: "POST",
  body: { email: "member@example.com", password: "new-member-pass-1" } });
check("member logs in with new password", memberRelogin.status === 200);
await call(`/api/team/${memberId}/reset-password`, { method: "POST",
  cookie: relogin.cookie, body: { temporary_password: "temp-pass-1234" } });
const tempLogin = await call("/api/login", { method: "POST",
  body: { email: "member@example.com", password: "temp-pass-1234" } });
check("owner temporary password forces change + blocks app",
  tempLogin.status === 200 &&
  tempLogin.data.profile.must_change_password === true &&
  (await call("/api/dashboard", { cookie: tempLogin.cookie })).status === 403);
await call("/api/me/password", { method: "POST", cookie: tempLogin.cookie,
  body: { current_password: "temp-pass-1234",
          new_password: "member-final-pass-1" } });
check("after forced change, app opens again",
  (await call("/api/dashboard", { cookie: tempLogin.cookie })).status === 200);
const sessions = await call("/api/me/sessions", { cookie: relogin.cookie });
check("session list shows current login",
  sessions.status === 200 &&
  sessions.data.sessions.some((x) => x.current === true));
check("logout everywhere else works",
  (await call("/api/me/logout-everywhere",
    { method: "POST", cookie: relogin.cookie })).status === 200);

// Multi-source research: validation, Overture queue/cache/import.
check("source picker validation: empty/invalid sources refused",
  (await call("/api/research/run", { method: "POST", cookie: relogin.cookie,
    body: { niche: "Restaurants", city: "Leeds", count: 5,
            sources: [] } })).status === 400 &&
  (await call("/api/research/run", { method: "POST", cookie: relogin.cookie,
    body: { niche: "Restaurants", city: "Leeds", count: 5,
            sources: ["google"] } })).status === 400);
const overtureOnly = await call("/api/research/run", { method: "POST",
  cookie: relogin.cookie,
  body: { niche: "Restaurants", city: "Sheffield",
          country: "United Kingdom", count: 5, sources: ["overture"] } });
check("Overture cache miss queues prep, honest empty run, no fake results",
  overtureOnly.status === 200 &&
  overtureOnly.data.run.found_count === 0 &&
  overtureOnly.data.run.kept_count === 0 &&
  overtureOnly.data.run.source_notes.some((n) =>
    /Overture data for Sheffield.*being prepared/.test(n)));
check("member cannot import Overture data (owner only)",
  (await call("/api/overture/import", { method: "POST",
    cookie: tempLogin.cookie,
    body: { niche: "Restaurants", city: "London", places: [] } }))
    .status === 403);
const importRes = await call("/api/overture/import", { method: "POST",
  cookie: relogin.cookie,
  body: { niche: "Restaurants", city: "London",
          country: "United Kingdom", places: [
    { overture_id: "ov-camden-1", name: "Camden Jollof House",
      categories: ["restaurant"], website: "https://camdenjollof.example/",
      email: "hello@camdenjollof.example", phone: "020 7946 0958",
      address: "214 Camden High Street", city: "London",
      postcode: "NW1 8AF", confidence: 0.92 },
    { overture_id: "ov-eats-1", name: "Overture Only Eats",
      categories: ["restaurant"],
      website: "https://overtureeats.example/",
      email: "hi@overtureeats.example",
      address: "9 Camden Road", city: "London", confidence: 0.88 },
    { overture_id: "ov-noname", name: "", categories: ["restaurant"] },
  ] } });
check("owner Overture import: imported 2, skipped nameless 1",
  importRes.status === 200 && importRes.data.imported === 2 &&
  importRes.data.skipped === 1);
const mergedRun = await call("/api/research/run", { method: "POST",
  cookie: relogin.cookie,
  body: { niche: "Restaurants", city: "London",
          country: "United Kingdom", count: 10,
          sources: ["overture", "openstreetmap"] } });
const overtureEats = mergedRun.data.businesses
  .find((b) => b.name === "Overture Only Eats");
check("Overture cache hit + cross-source dedupe (2+1 found, merged to 2)",
  mergedRun.status === 200 &&
  mergedRun.data.run.source_counts["Overture Maps"] === 2 &&
  mergedRun.data.run.source_counts["OpenStreetMap"] === 1 &&
  mergedRun.data.run.found_count === 2 &&
  !!overtureEats &&
  overtureEats.sources.includes("Overture Maps") &&
  overtureEats.email === "hi@overtureeats.example");


// --- Approve/send flow fix: checklist, bulk, copy, paste -----
check("static: send-ready checklist + inline address form + blockers",
  app.includes("Send-ready checklist") &&
  app.includes("send-ready-business-form") &&
  app.includes("Google and the law need a real business address") &&
  app.includes("Sending is blocked") &&
  app.includes("Ask the owner to save the business name"));
check("static: approve all + send all + copy research + paste auto-fill",
  app.includes("Tick all 3 checks + Approve all drafts with email") &&
  app.includes("Send all approved") &&
  app.includes("Copy research for AI") &&
  app.includes("Copy all research") &&
  app.includes("Paste message from another AI") &&
  app.includes("Auto-fill draft") &&
  app.includes("Approve &amp; send"));
check("static: copy text builder markers + external AI prompt",
  app.includes("researchTextForBusiness") &&
  app.includes("allResearchText") &&
  app.includes("expert cold outreach writer") &&
  app.includes("Subject: <short personalised subject>") &&
  app.includes("Proven problem:") &&
  app.includes("What Resultora noticed:") &&
  app.includes("Current Resultora draft") &&
  app.includes("navigator.clipboard.writeText") &&
  app.includes('document.execCommand("copy")'));
check("static: draft steps 1-4 with current highlight",
  app.includes("1 Check ticks") && app.includes("2 Approve") &&
  app.includes("3 Choose Gmail") && app.includes("4 Send") &&
  app.includes("draftStepsHtml"));

// Fresh fixtures for exact bulk counts.
const ownerId = ownerRow.id;
const memberRow = DB._raw.prepare(
  "SELECT id FROM users WHERE email = 'member@example.com'").get() ||
  DB._raw.prepare("SELECT id FROM users WHERE role = 'member' AND status = 'approved'").get();
DB._raw.prepare(
  "UPDATE drafts SET status = 'rejected' WHERE created_by = ?").run(ownerId);
await call("/api/settings", { method: "PATCH", cookie: relogin.cookie,
  body: { real_sending: true, paused: false,
          business_name: "Resultora",
          business_address: "1 Test Street, Lagos, Nigeria" } });
DB._raw.prepare(
  "UPDATE gmail_accounts SET sent_today = 0, warmup_enabled = 0, daily_limit = 100 WHERE id = ?"
).run(ownerGmail.id);
let fixtureN = 0;
function makeFixture(name, email, draftStatus, creatorId, bizStatus) {
  fixtureN += 1;
  const bizId = "fixture-biz-" + fixtureN;
  const draftId = "fixture-draft-" + fixtureN;
  const now = new Date().toISOString();
  DB._raw.prepare(
    `INSERT INTO businesses
       (id, created_by, business_key, niche, name, city, country, address,
        phone, website, domain, email, source, label, problem_id,
        problem_title, problem_proof, proof_page, checked_at, score,
        confidence, status, created_at, updated_at)
     VALUES (?, ?, ?, 'Restaurants', ?, 'London', 'United Kingdom',
        '1 Fixture Street', '020 7946 0000', 'https://fixture.example/',
        'fixture.example', ?, 'OpenStreetMap', 'True detail',
        'not_phone_friendly', 'Website not phone-friendly',
        'Homepage has no mobile viewport.', 'https://fixture.example/',
        ?, 80, 'high', ?, ?, ?)`
  ).run(bizId, creatorId, "fixture:" + fixtureN, name, email,
        now, bizStatus || "new", now, now);
  DB._raw.prepare(
    `INSERT INTO drafts
       (id, business_id, created_by, subject, body, status,
        still_open, independent, right_person, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, 0, 0, 0, ?, ?)`
  ).run(draftId, bizId, creatorId, "Old subject for " + name,
        "Hello " + name + " team, old draft body. One question?",
        draftStatus, now, now);
  return { bizId, draftId };
}
const bulkA = makeFixture("Bulk Alpha", "a@bulk.example", "draft", ownerId);
const bulkB = makeFixture("Bulk Beta", "b@bulk.example", "draft", ownerId);
makeFixture("Bulk NoEmail", "", "draft", ownerId);
makeFixture("Bulk Rejected", "r@bulk.example", "rejected", ownerId);
const bulkStopped = makeFixture("Bulk Stopped", "stop@bulk.example", "draft", ownerId);
DB._raw.prepare(
  `INSERT INTO do_not_contact (id, email, reason, created_by, created_at)
   VALUES ('fixture-stop', 'stop@bulk.example', 'test', ?, ?)`
).run(ownerId, new Date().toISOString());
const memberFixture = makeFixture("Member Only", "m@bulk.example", "draft", memberRow.id);
const bulkG = makeFixture("Bulk Gamma", "g@bulk.example", "approved", ownerId);
DB._raw.prepare(
  "UPDATE drafts SET still_open = 1, independent = 1, right_person = 1 WHERE id = ?"
).run(bulkG.draftId);

// Paste: Subject line + markdown stripped + warnings + sign-off.
const pasteA = await call(`/api/drafts/${bulkA.draftId}/paste`,
  { method: "POST", cookie: relogin.cookie, body: { text:
    "```\nSubject: **Bulk Alpha phone bookings?**\n\n" +
    "Hello Bulk Alpha team, I saw your menu. See https://example.com " +
    "for £50, guaranteed results. Want the free check?\n```" } });
const pasteABiz = pasteA.data.businesses.find((b) => b.id === bulkA.bizId);
check("paste parses Subject, strips markdown, auto-fills draft",
  pasteA.status === 200 &&
  pasteABiz.draft.subject === "Bulk Alpha phone bookings?" &&
  !pasteABiz.draft.body.includes("**") &&
  !pasteABiz.draft.body.includes("```") &&
  pasteABiz.draft.status === "draft");
check("paste appends sign-off + address + opt-out when missing",
  pasteABiz.draft.body.includes("1 Test Street, Lagos, Nigeria") &&
  pasteABiz.draft.body.includes('Reply "no thanks"'));
check("paste warns on link, price and guarantee (not silently sent)",
  pasteA.data.warnings.length === 3 &&
  /link/i.test(pasteA.data.warnings.join(" ")) &&
  /price/i.test(pasteA.data.warnings.join(" ")) &&
  /guarantee/i.test(pasteA.data.warnings.join(" ")));
// Paste without subject: title-like first line becomes subject.
const pasteB = await call(`/api/drafts/${bulkB.draftId}/paste`,
  { method: "POST", cookie: relogin.cookie, body: { text:
    "Bulk Beta quiet nights\n\nHello Bulk Beta team, one quick question " +
    "about bookings. Shall I send the free check?" } });
const pasteBBiz = pasteB.data.businesses.find((b) => b.id === bulkB.bizId);
check("paste no-subject: title-like first line becomes subject",
  pasteB.status === 200 &&
  pasteBBiz.draft.subject === "Bulk Beta quiet nights" &&
  pasteBBiz.draft.body.startsWith("Hello Bulk Beta team"));
// Paste greeting-only keeps existing subject.
const pasteB2 = await call(`/api/drafts/${bulkB.draftId}/paste`,
  { method: "POST", cookie: relogin.cookie, body: { text:
    "Hello Bulk Beta team, I noticed your menu page. " +
    "Would a free one-page check help?" } });
const pasteB2Biz = pasteB2.data.businesses.find((b) => b.id === bulkB.bizId);
check("paste greeting keeps existing subject",
  pasteB2Biz.draft.subject === "Bulk Beta quiet nights");
check("paste empty rejected + member cannot paste owner's draft",
  (await call(`/api/drafts/${bulkA.draftId}/paste`, { method: "POST",
    cookie: relogin.cookie, body: { text: "  " } })).status === 400 &&
  (await call(`/api/drafts/${bulkA.draftId}/paste`, { method: "POST",
    cookie: member.cookie, body: { text: "Subject: X\n\nHello?" } }))
    .status !== 200);

// Approve all: exact counts, skips, ownership.
const approveAll = await call("/api/drafts/approve-all",
  { method: "POST", cookie: relogin.cookie });
check("approve-all approves own email drafts, counts skips",
  approveAll.status === 200 && approveAll.data.approved === 2 &&
  approveAll.data.already_approved === 1 &&
  approveAll.data.skipped.no_email === 1 &&
  approveAll.data.skipped.rejected >= 1 &&
  approveAll.data.skipped.do_not_contact === 1);
check("approve-all ticks all three checks",
  DB._raw.prepare(
    "SELECT COUNT(*) AS n FROM drafts WHERE id IN (?, ?) AND status = 'approved' " +
    "AND still_open = 1 AND independent = 1 AND right_person = 1"
  ).get(bulkA.draftId, bulkB.draftId).n === 2);
check("approve-all does not touch another member's draft",
  DB._raw.prepare("SELECT status FROM drafts WHERE id = ?")
    .get(memberFixture.draftId).status === "draft");

// Approve & send blocked by missing address, then success.
const bulkH = makeFixture("Bulk Hotel", "h@bulk.example", "draft", ownerId);
await call("/api/settings", { method: "PATCH", cookie: relogin.cookie,
  body: { business_address: "" } });
const sentBeforeApproveSend = google.sent.length;
const blockedApproveSend = await call(
  `/api/drafts/${bulkH.draftId}/approve-and-send`,
  { method: "POST", cookie: relogin.cookie, body: {
      gmail_account_id: ownerGmail.id, still_open: true,
      independent: true, right_person: true } });
check("approve-and-send blocked plainly when address missing, nothing sent",
  blockedApproveSend.status === 400 &&
  /Approved, but not sent/.test(blockedApproveSend.data.error) &&
  /business address/.test(blockedApproveSend.data.error) &&
  google.sent.length === sentBeforeApproveSend);
await call("/api/settings", { method: "PATCH", cookie: relogin.cookie,
  body: { business_address: "1 Test Street, Lagos, Nigeria" } });
const okApproveSend = await call(
  `/api/drafts/${bulkH.draftId}/approve-and-send`,
  { method: "POST", cookie: relogin.cookie, body: {
      gmail_account_id: ownerGmail.id, still_open: true,
      independent: true, right_person: true } });
check("approve-and-send approves and sends in one action (mocked Gmail)",
  okApproveSend.status === 200 &&
  /Approved and sent to h@bulk\.example/.test(okApproveSend.data.message) &&
  google.sent.length === sentBeforeApproveSend + 1 &&
  DB._raw.prepare("SELECT status FROM businesses WHERE id = ?")
    .get(bulkH.bizId).status === "contacted");

// Send all approved: summary sent/skipped/failed.
makeFixture("Bulk NoEmail Approved", "", "approved", ownerId);
makeFixture("Bulk Contacted Approved", "c@bulk.example", "approved",
  ownerId, "contacted");
const sentBeforeSendAll = google.sent.length;
const sendAll = await call("/api/drafts/send-all",
  { method: "POST", cookie: relogin.cookie,
    body: { gmail_account_id: ownerGmail.id } });
check("send-all sends approved with email one by one, summary counts",
  sendAll.status === 200 && sendAll.data.sent === 3 &&
  sendAll.data.skipped === 3 && sendAll.data.failed === 0 &&
  google.sent.length === sentBeforeSendAll + 3 &&
  /3 sent, 3 skipped, 0 failed/.test(sendAll.data.message));
check("send-all results carry per-business reasons",
  sendAll.data.results.length === 6 &&
  sendAll.data.results.some((r) => r.skipped && /No public email/.test(r.reason)) &&
  sendAll.data.results.some((r) => r.ok && /Sent to/.test(r.reason)));


// --- Member autonomy: make my message, approve-all, send-all ---
// Owner researched it; member makes THEIR OWN draft and sends it
// themselves. Owner never approves the member's message.
const sharedBiz = makeFixture("Shared Table", "shared@bulk.example",
  "draft", ownerId);
const memberMake = await call(`/api/businesses/${sharedBiz.bizId}/my-draft`,
  { method: "POST", cookie: tempLogin.cookie });
const sharedForMember = (memberMake.data.businesses||[])
  .find((b) => b.id === sharedBiz.bizId);
check("member make-my-message on owner-researched business",
  memberMake.status === 200 && !!sharedForMember.draft &&
  sharedForMember.draft.mine === true &&
  sharedForMember.draft.id !== sharedBiz.draftId &&
  sharedForMember.draft.body.includes("Shared Table") &&
  sharedForMember.other_drafts.some((o) => o.owner_name === "Owner One"));
check("own drafts isolated: owner still sees only own draft text",
  DB._raw.prepare(
    "SELECT COUNT(*) AS n FROM drafts WHERE business_id = ?")
    .get(sharedBiz.bizId).n === 2 &&
  DB._raw.prepare("SELECT status FROM drafts WHERE id = ?")
    .get(sharedBiz.draftId).status === "draft");
const memberMakeAgain = await call(
  `/api/businesses/${sharedBiz.bizId}/my-draft`,
  { method: "POST", cookie: tempLogin.cookie });
check("make-my-message again returns existing own draft, no duplicate",
  memberMakeAgain.status === 200 &&
  DB._raw.prepare(
    "SELECT COUNT(*) AS n FROM drafts WHERE business_id = ? AND created_by = ?")
    .get(sharedBiz.bizId, memberRow.id).n === 1);
// Member connects own Gmail (existing shell row) and sends themselves.
google.email = "member.work@gmail.com";
google.refresh = "refresh-secret-member";
const memberGmailConnect = await connectState(tempLogin.cookie);
await rawCall(
  `/api/gmail/callback?code=auth-code&state=${memberGmailConnect.state}`,
  { cookie: tempLogin.cookie });
const memberGmails = await call("/api/gmail-accounts",
  { cookie: tempLogin.cookie });
const memberGmail = memberGmails.data.gmail_accounts
  .find((g) => g.email === "member.work@gmail.com");
check("member connects own Gmail for own sending",
  !!memberGmail && memberGmail.status === "connected");
await call(`/api/gmail-accounts/${memberGmail.id}`,
  { method: "PATCH", cookie: tempLogin.cookie,
    body: { daily_limit: 100, warmup_enabled: false } });
const memberApproveAll = await call("/api/drafts/approve-all",
  { method: "POST", cookie: tempLogin.cookie });
check("member approve-all approves own drafts without owner",
  memberApproveAll.status === 200 && memberApproveAll.data.approved >= 2 &&
  DB._raw.prepare("SELECT status FROM drafts WHERE id = ?")
    .get(sharedForMember.draft.id).status === "approved" &&
  DB._raw.prepare("SELECT status FROM drafts WHERE id = ?")
    .get(sharedBiz.draftId).status === "draft");
const sentBeforeMemberSendAll = google.sent.length;
const memberSendAll = await call("/api/drafts/send-all",
  { method: "POST", cookie: tempLogin.cookie,
    body: { gmail_account_id: memberGmail.id } });
const memberSentRaw = google.sent.slice(sentBeforeMemberSendAll)
  .map((m) => Buffer.from(m.raw, "base64url").toString("utf8"));
check("member send-all sends own approved from own Gmail",
  memberSendAll.status === 200 && memberSendAll.data.sent >= 2 &&
  memberSentRaw.some((raw) =>
    raw.includes("From: member.work@gmail.com") &&
    raw.includes("To: shared@bulk.example")) &&
  DB._raw.prepare("SELECT status FROM businesses WHERE id = ?")
    .get(sharedBiz.bizId).status === "contacted");
// Already contacted: a third approved member is blocked.
const person5Login = await call("/api/login", { method: "POST",
  body: { email: "person5@example.com", password: "person-pass-123" } });
const blockedMake = await call(`/api/businesses/${sharedBiz.bizId}/my-draft`,
  { method: "POST", cookie: person5Login.cookie });
check("already-contacted business blocked for other members",
  blockedMake.status === 409 &&
  /already contacted/i.test(blockedMake.data.error));
const sharedForPerson5 = (await call("/api/businesses",
  { cookie: person5Login.cookie })).data.businesses
  .find((b) => b.id === sharedBiz.bizId);
check("contacted state shown with sender name, no draft offered",
  sharedForPerson5.contacted === true &&
  sharedForPerson5.contacted_by_name === "Member Renamed" &&
  sharedForPerson5.draft === null);
// Pending member cannot make a message.
check("pending member cannot make-my-message",
  (await call(`/api/businesses/${sharedBiz.bizId}/my-draft`,
    { method: "POST", cookie: pendingLogin.cookie })).status === 403);

// Scheduled handler runs without sending anything.
const sentCountBeforeCron = google.sent.length;
let cronPromise = null;
await worker.scheduled({}, env, { waitUntil: (p) => { cronPromise = p; } });
await cronPromise;
check("scheduled job prepares/checks but never sends",
  google.sent.length === sentCountBeforeCron);
check("health reports complete app",
  (await call("/api/health")).data.step === "complete");



// --- Migration: old drafts.business_id UNIQUE -> per-member ---
{
  const migDb = makeFakeD1();
  const migEnv = { ...env, DB: migDb };
  await worker.fetch(new Request(base + "/api/me"), migEnv);
  const raw = migDb._raw;
  const now = new Date().toISOString();
  raw.prepare(
    `INSERT INTO users (id, name, email, password_hash, password_salt,
       password_iterations, role, status, created_at, updated_at)
     VALUES ('mig-owner','Mig Owner','mig@example.com','h','s',100000,
             'owner','approved',?,?)`).run(now, now);
  raw.prepare(
    `INSERT INTO users (id, name, email, password_hash, password_salt,
       password_iterations, role, status, created_at, updated_at)
     VALUES ('mig-member','Mig Member','mig2@example.com','h','s',100000,
             'member','approved',?,?)`).run(now, now);
  raw.prepare(
    `INSERT INTO businesses (id, created_by, business_key, niche, name,
       city, email, checked_at, created_at, updated_at)
     VALUES ('mig-biz','mig-owner','mig:1','Restaurants','Mig Eats',
             'London','mig@eats.example',?,?,?)`).run(now, now, now);
  raw.prepare(
    `INSERT INTO gmail_accounts (id, owner_id, email, status,
       created_at, updated_at)
     VALUES ('mig-gmail','mig-owner','mig@gmail.com','connected',?,?)`)
    .run(now, now);
  // Rebuild drafts into the OLD one-draft-per-business shape.
  raw.exec(`
    CREATE TABLE drafts_old_shape (
      id TEXT PRIMARY KEY,
      business_id TEXT NOT NULL UNIQUE REFERENCES businesses (id) ON DELETE CASCADE,
      created_by TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
      subject TEXT NOT NULL DEFAULT '', body TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'draft'
        CHECK (status IN ('draft','approved','rejected')),
      variants_json TEXT NOT NULL DEFAULT '[]',
      angle TEXT NOT NULL DEFAULT '',
      quality_score INTEGER NOT NULL DEFAULT 0,
      quality_notes TEXT NOT NULL DEFAULT '',
      still_open INTEGER NOT NULL DEFAULT 0,
      independent INTEGER NOT NULL DEFAULT 0,
      right_person INTEGER NOT NULL DEFAULT 0,
      approved_at TEXT, created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      idea_id TEXT NOT NULL DEFAULT '',
      idea_test INTEGER NOT NULL DEFAULT 0);
    INSERT INTO drafts_old_shape
      (id, business_id, created_by, subject, body, status,
       created_at, updated_at)
      VALUES ('mig-draft','mig-biz','mig-owner','Keep me',
              'Hello Mig Eats team, keep this draft. One question?',
              'approved','${now}','${now}');
    DROP TABLE drafts;
    ALTER TABLE drafts_old_shape RENAME TO drafts;
  `);
  raw.prepare(
    `INSERT INTO sent_emails (id, business_id, draft_id, sender_id,
       gmail_account_id, kind, recipient, subject, body, status,
       created_at, updated_at)
     VALUES ('mig-sent','mig-biz','mig-draft','mig-owner','mig-gmail',
             'first','mig@eats.example','Keep me','body','sent',?,?)`)
    .run(now, now);
  // Fresh wrapper = schemaReady cache miss = migration runs.
  const migDb2 = makeFakeD1(raw);
  const migHealth = await worker.fetch(
    new Request(base + "/api/me"), { ...env, DB: migDb2 });
  const migDraft = raw.prepare(
    "SELECT * FROM drafts WHERE id = 'mig-draft'").get();
  const migSent = raw.prepare(
    "SELECT * FROM sent_emails WHERE id = 'mig-sent'").get();
  let secondDraftOk = true;
  try {
    raw.prepare(
      `INSERT INTO drafts (id, business_id, created_by, subject, body,
         status, created_at, updated_at)
       VALUES ('mig-draft-2','mig-biz','mig-member','Mine',
               'Hello Mig Eats team, my own draft. One question?',
               'draft',?,?)`).run(now, now);
  } catch { secondDraftOk = false; }
  check("migration preserves drafts + sent links, allows per-member draft",
    migHealth.status === 401 && !!migDraft &&
    migDraft.subject === "Keep me" && migDraft.status === "approved" &&
    migSent.draft_id === "mig-draft" && secondDraftOk &&
    !/business_id\\s+TEXT[^,]*UNIQUE/i.test(
      raw.prepare(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='drafts'")
        .get().sql));
}

console.log(failures === 0 ? "\nAll checks passed." : "\n" + failures + " check(s) FAILED.");
process.exit(failures === 0 ? 0 : 1);
