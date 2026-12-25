# Resultora

Resultora helps a small team find real businesses, spot one thing each
business may be missing, and start a friendly, honest conversation by
email. Conversation comes first, never a sales pitch. The goal is to
help businesses earn more in 2027 and after.

**This is Step 2: real accounts.** The preview (made-up data) was
approved first. This step adds sign-up / log-in, owner approval, the
team list, each member's private Gmail list (shell only), and the
owner's **Real sending On/Off** + **Pause everyone** switches.
**Nothing in this step can email a real business.**

Everything runs on **Cloudflare's free plan** — Workers for hosting
and the API, **Cloudflare D1** for the database. **No Supabase**, and
Resultora never touches any other project or database. It only uses
its own D1 database, named `resultora`.

## How it works

```
Browser (public/, vanilla JS, no build step)
  -> same-origin JSON API (/api/*) in worker.js
  -> Cloudflare D1 database (bound as DB) — all rules enforced
     on the server, on every request
Cloudflare Worker (worker.js)
  -> serves public/ only, adds security headers
  -> /api/health, /api/signup, /api/login, /api/logout,
     /api/me, /api/team, /api/gmail-accounts,
     /api/do-not-contact, /api/settings
```

| File | What it is |
| --- | --- |
| `public/index.html`, `public/styles.css`, `public/app.js` | The app. Dark background, green side menu, large text, simple English, phone + computer. |
| `worker.js` | Cloudflare Worker: serves `public/`, runs the accounts API, enforces every rule. |
| `d1-schema.sql` | Readable copy of the D1 tables. The Worker also creates them itself on the first API call, so deploy is one step. |
| `wrangler.toml` | Hosting + D1 binding config. |
| `tests/check.mjs` | Local checks: files, no secrets, and real API tests against a fake in-memory D1. |

## Accounts and safety rules (enforced on the server)

- One owner, **maximum 9 people in total**.
- The **first account created becomes owner + approved**. Everyone
  after that is member + **pending** and sees only a
  "Waiting for approval" screen until the owner approves them.
  Pending/rejected people can read **only their own profile**.
- Approved members can read the team list, team settings, and the
  do-not-contact list.
- Each member's Gmail list is **strictly their own rows** — not even
  the team owner can see or use another member's Gmails. Maximum
  **10 Gmails per member**. Daily limit 1–100 (default 100), warm-up
  fields, status shell. No passwords or tokens are stored, and
  nobody can fake a "connected" Gmail through the API — connecting
  happens on Google's own page in a later step.
- Only the owner can approve / reject / remove people and change
  Real sending / Pause everyone. The owner **cannot be removed or
  rejected**, there can only ever be **one owner**, and role/status
  are never taken from the browser, so nobody can promote themselves.
- The do-not-contact list is **permanent**: approved members can read
  and add, but there is no update or delete.
- **Real sending starts OFF.**
- Passwords are hashed with PBKDF2 and a per-user salt — never stored
  plain. Sessions use a random token in an HttpOnly cookie; only the
  token's SHA-256 hash is stored. Log-in errors are generic, and
  sign-up/log-in are rate-limited.

**Honest limits of this step:** there is no email verification and no
password-reset email yet. The owner's approval is the gate: a new
account sees nothing until the owner approves it. If someone forgets
their password, the owner removes them and they sign up again (a
proper reset flow comes with the Gmail step).

## Deploy (owner, in this order)

> ⚠️ **Owner first:** deploy, then create **your owner account first**, before
> sharing the team link. The first account becomes the owner. If a
> team member signs up first, they become the owner.

1. **Create Resultora's own D1 database** (free):
   `npx wrangler d1 create resultora`
   It prints a `database_id`. Paste it into `wrangler.toml` where it
   says `PASTE_D1_DATABASE_ID_HERE`. (The ID is not a secret.)
2. **Deploy the Worker** with the `DB` binding and the `public/`
   assets: `npx wrangler deploy` from this folder. Or connect this
   public GitHub repo in the Cloudflare dashboard (Workers & Pages →
   Create → Import a repository; deploy command `npx wrangler deploy`)
   after putting the `database_id` in `wrangler.toml`.
   The tables are created automatically on the first API call —
   no SQL step needed (`d1-schema.sql` is just the readable copy).
3. **Create the owner account** — open the deployed link
   (https://resultora.christfame.workers.dev), create your account
   with your name, email and password. You are the owner.
4. **Share the team link** — Team page → Copy link. Each person
   creates an account; approve them on the Team page.

## Run locally

```sh
npx wrangler dev   # serves the app + API with a local D1
```

Local checks (no Cloudflare/GitHub/Supabase calls):

```sh
node --check public/app.js
node --check worker.js
node tests/check.mjs
```

## Security notes

- No secrets in this repo. Later secrets (Google OAuth, etc.) go in
  Cloudflare Worker secrets (`npx wrangler secret put <NAME>`).
- Members will sign in to Gmail on **Google's own page** (later step).
  Resultora never sees a Gmail password.
- Only replies to emails the app sent will be opened (later step).
- The Worker sets a same-origin Content-Security-Policy and other
  security headers, and serves only `public/` — the schema file and
  this README are not reachable from the web.

## Not built yet

- Gmail connection (Google sign-in / OAuth) — the Gmail accounts page
  shows your rows and a disabled "Connect a Gmail — next step" button.
- Business research (Overture Maps first; never copied lists from
  Google Maps, Yelp, LinkedIn or Facebook).
- The niche AI agents, message drafting, sending, follow-ups
  (3 / 7 / 14 days), reply handling, free check, reports, feedback.
- Pages for those exist in the menu, clearly labelled "soon".
