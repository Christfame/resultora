# Resultora

Resultora helps a small team find real businesses, spot one thing each
business may be missing, and start a friendly, honest conversation by
email. Conversation comes first, never a sales pitch. The goal is to
help businesses earn more in 2027 and after.

**This is Step 4: accounts + Gmail connect + business research.**
The preview (made-up data) was approved first, then real accounts
(Step 2), then Gmail connect (Step 3). This step adds research:
pick a niche and city, find real businesses, check each one's own
website, prove one real problem where possible, and draft a unique
message for human approval. **Nothing in this step can email a
real business** — approved drafts wait for the sending step. The
only email the app can send is still a test from a member's Gmail
**to that same Gmail only**.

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
     /api/do-not-contact, /api/settings,
     /api/ideas, /api/businesses, /api/research/run,
     /api/drafts/:id (edit), /api/drafts/:id/approve|reject
  -> Google OAuth + Gmail API (server-side only)
  -> OpenStreetMap (Nominatim + Overpass) + business websites
     (research, server-side only, SSRF-guarded)
  -> Workers AI if the AI binding exists (drafting only;
     built-in draft writer otherwise)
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
- **Real sending starts OFF.** Even when the owner turns it On,
  Step 4 research cannot send anything to a business.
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


## Step 4: business research + approval queue

**Source honesty:** businesses come from **OpenStreetMap** free open
data for now (Nominatim finds the city, one Overpass request per run
finds the businesses). Overture Maps places are published as large
GeoParquet files on S3/Azure and are normally queried with
DuckDB/Athena — there is no free live query API, and that does not
fit inside a Cloudflare Worker request, so the **Overture pipeline
(offline extract into D1) is the next step**. The source is labelled
on every business and run. Lists are **never** copied from Google
Maps, Yelp, LinkedIn or Facebook.

How a run works:

1. Pick one of the **53 niches** (grouped) or write **your own
   niche**, a city and country, how many businesses
   (5/10/20/50/100/500/1,000), and an optional need filter
   (no website / not phone-friendly / outdated / no social links).
   **One run researches up to 50 businesses** (Worker time limits);
   larger counts run in batches of 50 and the app says so plainly.
2. Each candidate is checked: no name, duplicate (team-wide, by
   website domain or name+city), on the permanent do-not-contact
   list, or no email and no website — each exclusion is counted
   with its reason in the run summary (found / kept / left out).
3. The business's **own website** (homepage + a linked contact page)
   is checked with timeouts, capped size, and an SSRF guard (only
   public http/https; localhost/private/metadata hosts and unsafe
   redirects are never fetched): website missing or not opening, no
   mobile viewport (not phone-friendly), no contact form and no
   public email, no social links, no booking/order link where the
   niche needs one, old copyright year.
4. A public email is taken **only** from the business's website
   (shown with the page and the words around it) or from the
   open-data listing (labelled as such). **Emails are never guessed.**
5. One problem per business. Proven = **"True detail"** with proof,
   proof page and date checked. Nothing proven = **"General"** —
   the draft only asks a question and the score can never pass 50.
   Scores come with plain-English reasons; proven problems sort
   first. **"Check first"** flags likely chains, several places with
   one name, unconfirmed identity, or no email yet. Identity
   confidence comes from name/city matching between listing and
   website.
6. Each kept business gets a **unique draft** built from its own
   proven detail, city, niche and what it does (website
   title/description): short, warm, simple English, cost framed
   with "may", one easy closing question, no price/service
   list/buy links/false praise, sign-off with the sender's first
   name, business name/address, and the opt-out line
   `Not interested? Reply "no thanks" and I won't write again.`
   If the Workers AI binding (`AI`) exists, the model drafts from
   the proven facts only under a strict prompt, with the built-in
   draft writer as fallback if AI is absent, fails, or breaks the
   rules. The fallback still varies by detail/niche/city/facts —
   it is never a name-swap template.
7. Drafts are editable. **Approve requires ticking still open,
   independent, and right person** — enforced on the server.
   Approved = **"Ready to send (sending step next)"**; nothing is
   sent in this step, whatever Real sending says. Editing an
   approved draft sends it back to draft. Businesses are
   team-visible so two members never email the same business;
   drafts belong to their creator — not even the owner can read or
   edit another member's draft text. A stop-list entry added after
   research still blocks approval.

The **Ideas library** page lists every check/idea (sign to look
for, what it may cost them, service that helps, one first
question), all labelled **"Still testing"** until about 300 real
emails show what works.

**Deploy notes for Step 4:** no manual database migration — the
Worker creates `research_runs`, `businesses` and `drafts` itself on
the first API call (additive only). Optional: add the Workers AI
binding (`[ai] binding = "AI"` in `wrangler.toml`, already added)
for AI drafting; if deploying through the Cloudflare API instead of
wrangler, add an `ai` binding named `AI` to the Worker metadata and
keep the existing D1 + secret bindings. Without the AI binding,
research and drafting still work with the built-in writer.
`GET /api/health` reports `step: "4-research"`, `aiSetup`, and
`researchSource`.

**Honest limits:** OpenStreetMap coverage varies by city and niche —
some niches (e.g. authors, backflow testing) are thin in OSM and
may return few or no businesses until the Overture pipeline lands.
Website checks read only the homepage and one contact page, so
"no booking/social/contact" means "not found on the pages checked"
(the proof says exactly that). One run researches at most 50
businesses and may keep fewer after exclusions/need filtering.
Reply-reading, sending, follow-ups, free check and reports are
still later steps.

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

- The Overture Maps pipeline (offline extract into D1) to replace
  or supplement OpenStreetMap research.
- Sending approved drafts, follow-ups (3 / 7 / 14 days), reply
  handling (needs Google verification for `gmail.readonly`), free
  check, reports, feedback.
- Pages for those exist in the menu, clearly labelled "soon".
