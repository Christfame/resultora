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

## How it works

```
Browser (public/, vanilla JS, no build step)
  -> Supabase Auth (email + password accounts)
  -> Supabase Postgres with Row Level Security (all rules)
Cloudflare Worker (worker.js)
  -> serves public/ only, adds security headers
  -> /api/health now; Gmail/research/sending API routes later
```

| File | What it is |
| --- | --- |
| `public/index.html`, `public/styles.css`, `public/app.js` | The app. Dark background, green side menu, large text, simple English, phone + computer. |
| `public/config.js` | Supabase Project URL + anon public key (placeholders until the owner pastes real values). |
| `supabase-setup.sql` | Whole database setup. Safe to run more than once. |
| `worker.js`, `wrangler.toml` | Cloudflare Workers hosting. Only `public/` is served to browsers. |
| `tests/check.mjs` | Local checks: files, JS syntax hooks, SQL rules present, no secrets. |

## Accounts and safety rules (enforced in the database)

- One owner, **maximum 9 people in total** (database trigger).
- The **first account created becomes owner + approved**. Everyone
  after that is member + **pending** and sees only a
  "Waiting for approval" screen until the owner approves them.
- Pending/rejected people can read **only their own profile row**.
- Approved members can read the team list, team settings, and the
  do-not-contact list.
- `gmail_accounts` is **strictly your own rows** — not even the team
  owner can see or use another member's Gmails. Maximum **10 Gmails
  per member** (database trigger). No passwords or tokens are stored
  in this step.
- Only the owner can approve / reject / remove people and change
  Real sending / Pause everyone. The owner **cannot demote or remove
  themselves**, and there can only ever be **one owner**.
- Nobody can promote themselves: profile rows are created only by the
  sign-up trigger, and a guard trigger blocks role/status changes by
  non-owners.
- The do-not-contact list is **permanent**: approved members can read
  and add, but there is no update or delete through the API.
- **Real sending starts OFF** in the database.

## Setup (owner, in this order)

> ⚠️ **Owner first:** run the SQL first, deploy, then create **your**
> account before sharing the team link. The first account becomes the
> owner. If a team member signs up first, they become the owner.

1. **Supabase project** — create a free project named `resultora`.
   Save the database password somewhere safe (you will not need it
   day to day, and never paste it into this repo).
2. **Run the SQL** — Supabase dashboard → SQL Editor → New query →
   paste all of `supabase-setup.sql` → Run.
3. **Auth settings** — Supabase dashboard → Authentication:
   - Turn **off** "Confirm email" (Providers → Email), so team members
     can log in straight away and wait for your approval instead.
     Approval is the real gate.
   - Set the Site URL to your deployed Resultora link (step 5), and
     add the same link under Redirect URLs.
4. **Config values** — Project Settings → API: copy the **Project
   URL** and the **anon public key** into `public/config.js`.
   The anon key is public by design; RLS protects the data.
   **Never** paste the `service_role` key anywhere in this repo.
5. **Deploy on Cloudflare** — either:
   - `npx wrangler deploy` from this folder, or
   - Cloudflare dashboard → Workers & Pages → Create → connect this
     **private** GitHub repo (build command: none; deploy command:
     `npx wrangler deploy`).
6. **Create the owner account** — open the deployed link, create your
   account with your name, email and password. You are the owner.
7. **Share the team link** — Team page → Copy link. Each person
   creates an account; approve them on the Team page.

Until step 4 is done, the deployed app shows a "Setup needed" screen
and nobody can log in.

## Run locally

Any static server works for the screens (accounts need real config
values in `public/config.js`):

```sh
cd public && python3 -m http.server 8000
# open http://localhost:8000
```

Local checks:

```sh
node --check public/app.js
node --check public/config.js
node --check worker.js
node tests/check.mjs
```

## Security notes

- Secrets stay on the server. The browser only ever gets the Supabase
  Project URL + anon public key. Later secrets (Google OAuth, etc.)
  go in Cloudflare Worker secrets (`npx wrangler secret put <NAME>`),
  never in this repo.
- Members will sign in to Gmail on **Google's own page** (later step).
  Resultora never sees a Gmail password.
- Only replies to emails the app sent will be opened (later step).
- The Worker sets a Content-Security-Policy and other security
  headers, and serves only `public/` — the SQL file and this README
  are not reachable from the web.

## Not built yet

- Gmail connection (Google sign-in / OAuth) — the Gmail accounts page
  shows your rows and a disabled "Connect a Gmail — next step" button.
- Business research (Overture Maps first; never copied lists from
  Google Maps, Yelp, LinkedIn or Facebook).
- The niche AI agents, message drafting, sending, follow-ups
  (3 / 7 / 14 days), reply handling, free check, reports, feedback.
- Pages for those exist in the menu, clearly labelled "soon".
