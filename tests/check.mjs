// Resultora Step 2 local checks (Cloudflare D1 version).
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
check("connect Gmail disabled / next step",
  app.includes("Connect a Gmail — next step") && app.includes("disabled"));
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
check("schema: no gmail token/password columns",
  !/(token|password|secret)/i.test(
    schema.match(/CREATE TABLE IF NOT EXISTS gmail_accounts \([\s\S]*?\n\);/)[0]));
check("worker: PBKDF2 + hashed sessions + HttpOnly cookie",
  workerSrc.includes("PBKDF2") && workerSrc.includes("SHA-256") &&
  workerSrc.includes("HttpOnly") && workerSrc.includes("SameSite=Lax"));
check("worker: CSP has no external origins",
  !/cdn\.jsdelivr|supabase\.co/.test(workerSrc));
check("README: D1 free, no Supabase setup, owner first",
  /Cloudflare D1/.test(readme) && /owner account first/i.test(readme));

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

console.log(failures === 0 ? "\nAll checks passed." : "\n" + failures + " check(s) FAILED.");
process.exit(failures === 0 ? 0 : 1);
