// Resultora Step 2 local checks.
// Run: node tests/check.mjs
// Checks files exist, SQL safety rules are present, config still
// holds placeholders, no secrets are committed, and the Worker
// health route + security headers behave. This does NOT test
// against a live Supabase project.
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let failures = 0;

function check(name, ok) {
  console.log((ok ? "PASS" : "FAIL") + "  " + name);
  if (!ok) failures += 1;
}
function read(rel) {
  return readFileSync(join(root, rel), "utf8");
}

// --- files ---------------------------------------------------
for (const rel of [
  "public/index.html",
  "public/styles.css",
  "public/app.js",
  "public/config.js",
  "supabase-setup.sql",
  "worker.js",
  "wrangler.toml",
  "README.md",
  ".gitignore",
]) {
  check("exists: " + rel, existsSync(join(root, rel)));
}

const sql = read("supabase-setup.sql");
const app = read("public/app.js");
const config = read("public/config.js");
const wrangler = read("wrangler.toml");

// --- SQL rules ----------------------------------------------
for (const table of ["profiles", "team_settings", "gmail_accounts", "do_not_contact"]) {
  check("RLS enabled: " + table,
    sql.includes("alter table public." + table) &&
    sql.includes("enable row level security"));
}
check("helper is_approved_member (security definer, empty search_path)",
  /function public\.is_approved_member\(\)[\s\S]*?security definer[\s\S]*?set search_path = ''/.test(sql));
check("helper is_owner (security definer, empty search_path)",
  /function public\.is_owner\(\)[\s\S]*?security definer[\s\S]*?set search_path = ''/.test(sql));
check("max 9 people trigger", sql.includes("9 people maximum"));
check("max 10 Gmails trigger", sql.includes("Maximum 10 Gmails per member"));
check("only one owner index", sql.includes("profiles_one_owner_idx"));
check("first account becomes owner+approved",
  sql.includes("v_is_first") && sql.includes("'owner'") && sql.includes("'pending'"));
check("sign-up trigger on auth.users", sql.includes("after insert on auth.users"));
check("pending sees only own profile (select policy)",
  sql.includes("id = auth.uid() or public.is_approved_member()"));
check("gmail rows strictly own (no owner exception)",
  (sql.match(/owner_id = auth\.uid\(\) and public\.is_approved_member\(\)/g) || []).length >= 4);
check("owner cannot demote self guard",
  sql.includes("The owner cannot demote or remove themselves"));
check("self-escalation guard",
  sql.includes("Only the owner can change roles or approval status"));
check("real sending defaults OFF", /real_sending\s+boolean not null default false/.test(sql));
check("daily limit check 1..100", sql.includes("daily_limit <= 100"));
check("no tokens/passwords columns in gmail_accounts",
  !/create table if not exists public\.gmail_accounts \([\s\S]*?\);/.test(sql) ||
  !/(token|password|secret)/i.test(
    sql.match(/create table if not exists public\.gmail_accounts \([\s\S]*?\n\);/)[0]));
check("stop list has no update/delete policy",
  !sql.includes('create policy "do_not_contact_update"') &&
  !sql.includes('create policy "do_not_contact_delete"'));
check("anon revoked", (sql.match(/revoke all on public\./g) || []).length === 4);

// --- frontend -----------------------------------------------
for (const label of ["Dashboard", "Start here", "Gmail accounts", "Team",
                     "Replies", "Businesses", "Ideas library", "Free check",
                     "Reports", "Settings", "Feedback", "My page"]) {
  check("page in menu: " + label, app.includes('label: "' + label + '"'));
}
check("waiting-for-approval screen", app.includes("Waiting for approval"));
check("connect Gmail disabled / next step",
  app.includes("Connect a Gmail — next step") && app.includes("disabled"));
check("owner switches present",
  app.includes("Real sending") && app.includes("Pause everyone"));
check("approve/reject actions", app.includes('data-action="approve"') && app.includes('data-action="reject"'));
check("config still placeholders (no real keys committed)",
  config.includes("PASTE_SUPABASE_PROJECT_URL_HERE") &&
  config.includes("PASTE_SUPABASE_ANON_PUBLIC_KEY_HERE"));
check("wrangler serves only public/",
  wrangler.includes('directory = "./public"') && wrangler.includes('binding = "ASSETS"'));

// --- no secrets anywhere ------------------------------------
const allText = [sql, app, config, wrangler, read("worker.js"), read("README.md")].join("\n");
check("no JWT-looking secrets", !/eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}/.test(allText));
check("no service_role key value (word only in warnings)",
  !/service_role[^a-z]*[:=]\s*["'][^"']+["']/.test(allText));

// --- worker behaviour ---------------------------------------
const worker = (await import(join(root, "worker.js"))).default;
const env = {
  ASSETS: {
    fetch: async () => new Response("<html>app</html>", {
      headers: { "Content-Type": "text/html" },
    }),
  },
};

const health = await worker.fetch(new Request("https://resultora.example/api/health"), env);
const healthBody = await health.json();
check("worker /api/health ok", health.status === 200 && healthBody.ok === true &&
  healthBody.realSendingDefault === false);
check("worker sets CSP", (health.headers.get("Content-Security-Policy") || "").includes("default-src 'self'"));

const missing = await worker.fetch(new Request("https://resultora.example/api/send"), env);
check("worker unknown /api route is 404 (nothing sends)", missing.status === 404);

const page = await worker.fetch(new Request("https://resultora.example/"), env);
check("worker serves app with security headers",
  page.status === 200 && page.headers.get("X-Content-Type-Options") === "nosniff");

console.log(failures === 0 ? "\nAll checks passed." : "\n" + failures + " check(s) FAILED.");
process.exit(failures === 0 ? 0 : 1);
