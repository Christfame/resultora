# Resultora

Resultora helps a small team find real businesses, spot one thing each
business may be missing, and start a friendly, honest conversation by
email. Conversation comes first, never a sales pitch. The goal is to
help businesses earn more in 2027 and after.

**This is Step 3: accounts + Gmail connect.** The preview (made-up
data) was approved first, then real accounts (Step 2). This step adds
connecting each member's own Gmails with Google sign-in, plus a
test email from a member's Gmail **to that same Gmail only**.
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
     /api/gmail/connect, /api/gmail/callback,
     /api/do-not-contact, /api/settings
  -> Google OAuth + Gmail API (server-side only)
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
  **10 Gmails per member**, and the **same Gmail cannot be connected
  by two different members**. Daily limit 1–100 (default 100),
  warm-up fields, sent-today count (Africa/Lagos day). Sign-in
  happens on **Google's own page**; Resultora never sees a Gmail
  password, and nobody can fake a "connected" Gmail through the API.
  Google refresh tokens are stored only **AES-GCM-encrypted** with
  the `TOKEN_ENCRYPTION_KEY` Worker secret, and are never returned
  to the browser or logged. Disconnecting revokes the token at
  Google (best effort) and wipes the stored copy.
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

- The only email this step can send is **"Send test to myself"**:
  from a member's connected Gmail **to that same Gmail**, max 5 per
  hour per Gmail. It works while Real sending is Off (no business
  can receive it), but **Pause everyone blocks even test emails**.

**Honest limits of this step:** there is no email verification and no
password-reset email yet. The owner's approval is the gate: a new
account sees nothing until the owner approves it. If someone forgets
their password, the owner removes them and they sign up again.
Google sign-in also has testing-mode limits — see the Google setup
section below.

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

## Google setup for Gmail connect (owner, one time)

Gmail connect needs three Worker secrets. Until they are set, the app
still works and the Gmail accounts page clearly says Gmail connect is
not set up yet — nothing crashes.

1. Go to [Google Cloud Console](https://console.cloud.google.com/)
   and create a project, e.g. **Resultora**.
2. **APIs & Services → Library**: search for **Gmail API** and enable it.
3. **APIs & Services → OAuth consent screen**:
   - User type: **External**. Fill in the app name (Resultora) and
     your email where asked.
   - App homepage URL: `https://resultora.christfame.workers.dev`
   - Privacy policy URL:
     `https://resultora.christfame.workers.dev/privacy`
     (the Worker serves this page publicly, no login needed).
   - Add the scopes Resultora asks for (below). If
     `gmail.readonly` was added earlier, **remove it** from
     Data access — Resultora no longer asks for it (see below).
   - **Test users**: add every Gmail your team will connect
     (up to 10 per member). In Testing status, only these test
     users can connect.
   - Leave the publishing status as **Testing** for now.
4. **APIs & Services → Credentials → Create credentials → OAuth
   client ID**:
   - Application type: **Web application**.
   - Authorized redirect URI (exact):
     `https://resultora.christfame.workers.dev/api/gmail/callback`
   - Create it and copy the **Client ID** and **Client secret**.
5. Make an encryption key (32 random bytes, base64) on your computer:
   `openssl rand -base64 32`
6. Put all three values in as **Worker secrets** — never in this repo:
   ```sh
   npx wrangler secret put GOOGLE_CLIENT_ID
   npx wrangler secret put GOOGLE_CLIENT_SECRET
   npx wrangler secret put TOKEN_ENCRYPTION_KEY
   ```
   (Or Cloudflare dashboard → Workers → resultora → Settings →
   Variables and Secrets → add each as a **Secret**.)
7. Deploy the Worker again, log in, open **Gmail accounts**, and tap
   **Connect a Gmail**. You sign in on Google's page and approve.
   Then tap **Send test to myself** and check that inbox.

**Scopes Resultora asks Google for, and why:**

| Scope | Why |
| --- | --- |
| `openid`, `email` | Know which Gmail was connected. |
| `https://www.googleapis.com/auth/gmail.send` | Send email from that Gmail (test to self now; approved outreach later). |

> **`gmail.readonly` was removed on purpose.** Reply-reading is not
> built yet, and `gmail.readonly` is a Google **restricted** scope:
> asking for it during verification can trigger a paid third-party
> security assessment. Resultora therefore does not request it now.
> Re-adding it later (to show replies) requires Google verification
> first — do not re-add it to the consent screen or the code until
> that verification step is done.

**Honest Google limits — the unverified-app warning:**

- Google shows an **"unverified app" warning** during sign-in
  until Google **verifies** Resultora. Publishing alone does not
  remove the warning. Team members tap **Advanced → Go to
  resultora.christfame.workers.dev (unsafe)** to continue, and
  only when the developer email shown is the owner's and the
  domain is exactly `resultora.christfame.workers.dev` — the
  Gmail accounts page explains this in simple words. Never
  continue for a different app name or domain.
- While the consent screen is in **Testing**, only the **test
  users** you listed can connect (anyone else is refused), and
  refresh tokens **expire after 7 days**, so a connected Gmail
  may need reconnecting about once a week.
- When the owner approves, **publish the app (In production)** in
  the consent screen. That removes the test-user-only limit
  (unverified apps are capped at 100 users, plenty for a team
  of 9) and the 7-day token expiry — but the warning stays
  until Google verification passes.
- Google verification (homepage + privacy policy above, a demo
  video, and scope justification) is the step that removes the
  warning. With only `gmail.send` requested, it should not need
  the restricted-scope security assessment.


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

- No secrets in this repo. `GOOGLE_CLIENT_ID`,
  `GOOGLE_CLIENT_SECRET` and `TOKEN_ENCRYPTION_KEY` live only as
  Cloudflare Worker secrets (`npx wrangler secret put <NAME>`).
  If `TOKEN_ENCRYPTION_KEY` is ever changed, already-connected
  Gmails must be disconnected and connected again.
- Members sign in to Gmail on **Google's own page**. Resultora never
  sees a Gmail password. OAuth state is random, hashed, tied to the
  member, single-use, and expires in 10 minutes.
- Resultora does not request `gmail.readonly`, so it cannot read
  any inbox email. When reply-reading is built later, only
  replies to emails the app sent will be opened, and only after
  Google verification for that scope.
- The public privacy policy lives at `/privacy` on the Worker
  (Google consent privacy policy URL:
  `https://resultora.christfame.workers.dev/privacy`).
- The Worker sets a same-origin Content-Security-Policy and other
  security headers, and serves only `public/` — the schema file and
  this README are not reachable from the web.

## Not built yet

- Business research (Overture Maps first; never copied lists from
  Google Maps, Yelp, LinkedIn or Facebook).
- The niche AI agents, message drafting, sending, follow-ups
  (3 / 7 / 14 days), reply handling, free check, reports, feedback.
- Pages for those exist in the menu, clearly labelled "soon".
