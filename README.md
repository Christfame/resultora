# Resultora

Resultora helps a small team find real businesses, spot one thing each
business may be missing, and start a friendly, honest conversation by
email. Conversation comes first, never a sales pitch. The goal is to
help businesses earn more in 2027 and after.

**Resultora is complete:** accounts, Gmail connect, business
research, approved sending, follow-ups (3/7/14 days), reply
handling, reports, free check, Test the AI, feedback, ideas
library management, AI lessons, and account security. A person
must approve **and tap Send** for every email, follow-up and
reply answer — nothing is ever auto-sent. The scheduled job
only prepares due follow-up drafts and checks for replies.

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
     /api/drafts/:id (edit), /api/drafts/:id/approve|reject|send|regenerate,
     /api/businesses/:id/my-draft (make my own message),
     /api/follow-ups, /api/replies, /api/replies/check,
     /api/reports, /api/dashboard, /api/free-check, /api/test-ai,
     /api/feedback, /api/lessons, /api/me/password|sessions
  -> Cron trigger (every 5 minutes): prepare due follow-ups +
     check replies. NEVER sends email.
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

- One owner, **unlimited members** — as many people can join as
  the owner approves. There is no member cap.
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
  Real sending / Pause everyone (and the business name/address).
  **Every approved member sends themselves:** each member can
  research, craft/regenerate/paste, tick, approve their own
  drafts, **Approve & send**, **Approve all** and **Send all
  approved** from their own connected Gmail. The owner does
  **not** approve members' messages. The owner **cannot be removed or
  rejected**, there can only ever be **one owner**, and role/status
  are never taken from the browser, so nobody can promote themselves.
- The do-not-contact list is **permanent**: approved members can read
  and add, but there is no update or delete.
- **Real sending starts OFF** in code; the owner controls it.
  Sending also requires: approved draft + all 3 ticks, business
  not on the stop list, business never emailed before by anyone
  on the team, Pause off, the chosen Gmail connected, today's
  daily/warm-up limit not reached, a real recipient email, and
  the owner's business name + real business address saved.
  A claim row is written before Gmail is called, so a
  double-click or retry cannot send twice.
- Passwords are hashed with PBKDF2 and a per-user salt — never stored
  plain. Sessions use a random token in an HttpOnly cookie; only the
  token's SHA-256 hash is stored. Log-in errors are generic, and
  sign-up/log-in are rate-limited.

- **"Send test to myself"** sends from a member's connected Gmail
  **to that same Gmail**, max 5 per hour per Gmail. It works while
  Real sending is Off, but **Pause everyone blocks even test emails**.
- Members can change their own password (current password
  required), see their logins, and sign out everywhere else. The
  owner can set a **temporary password** for a member; that member
  must change it at next login before using the app.

**Honest limits:** there is still no email verification and no
password-reset email. The owner's approval is the gate, and the
owner-set temporary password covers forgotten passwords.


## Business research + approval queue

**Source honesty:** tick any mix of three research sources on the
Businesses page (all on by default; at least one is required).
Results are merged and deduped across sources (website domain, or
name+city/postcode); each business and run shows which source(s)
found it, the run summary counts found per source, and plain-English
notes explain anything skipped or still being prepared. Lists are
**never** copied from Google Maps, Yelp, LinkedIn or Facebook.

- **OpenStreetMap** — connected and live (Nominatim finds the city,
  Overpass mirrors find the businesses).
- **Overture Maps** — places ship as GeoParquet on S3/Azure with no
  free live query API a Worker can call, so Overture data is
  prepared offline and cached in D1 (`overture_cache`). Research
  uses cached rows for that city/niche when present. If none are
  cached yet, the run queues the city/niche in `research_queue`
  and tells the user plainly that Overture data is being prepared
  while other selected sources show now — it never fakes Overture
  results. To populate the cache, the parent/owner runs
  `scripts/overture-import.py` (free `overturemaps` CLI, no keys):
  download a city bbox, filter to the niche, then push the
  normalized JSON to the owner-only `POST /api/overture/import`
  endpoint (validated, max 1,000 places per push, upserts by
  Overture ID). Example for London restaurants:

      python3 -m venv .venv && .venv/bin/pip install overturemaps
      .venv/bin/python scripts/overture-import.py \
          --bbox=-0.25,51.45,-0.02,51.58 --niche Restaurants \
          --city London --country "United Kingdom" \
          --out london-restaurants.json
      RESULTORA_COOKIE='resultora_session=...' \
      .venv/bin/python scripts/overture-import.py \
          --push london-restaurants.json \
          --url https://resultora.christfame.workers.dev

  The session cookie comes from the owner's logged-in browser;
  never commit or share it. Category mapping for all 53 niches is
  best-effort substring matching on Overture categories.
- **Official registers** — connected: the UK Food Standards
  Agency FHRS API (free, no key, `x-api-version: 2`) for food
  niches (restaurants, cafés, bakeries, caterers, hotels) in the
  UK. Hygiene rating, rating date, local authority, business type
  and postcode become proven signals; register rows merge with
  matching businesses by name+city/postcode or join as candidates
  labelled "Official registers". Other registers plug into the
  same adapter later; the app says "more registers coming" and
  fakes nothing meanwhile. Register failure skips with a note.

Extra free research tools run on every kept business: an **email
domain MX check** via Cloudflare DNS-over-HTTPS (proves the domain
accepts mail routing, never that a mailbox exists) and **website
tech signals** from the fetched HTML/headers — HTTPS or not,
measured homepage weight/response time, platform hints
(WordPress/Wix/Shopify/Squarespace/Webflow), analytics presence
(Google Analytics/Meta Pixel/Hotjar), and local-business schema
markup. These show in "What Resultora noticed" and drafts may use
them only as proven signals.

How a run works:

1. Pick one of the **53 niches** (grouped) or write **your own
   niche**, a city and country, tick **research sources**
   (Overture Maps / OpenStreetMap / Official registers), how many businesses
   (5/10/20/50/100/500/1,000), and an optional need filter
   (no website / not phone-friendly / outdated / no social links).
   **One run researches up to 50 businesses** (Worker time limits);
   larger counts run in batches of 50 and the app says so plainly.
2. Each candidate is checked: no name, duplicate (team-wide, by
   website domain or name+city), on the permanent do-not-contact
   list, or no email and no website — each exclusion is counted
   with its reason in the run summary (found / kept / left out).
3. The business's **own website** (homepage + up to four linked
   contact/menu/services/about/booking/pricing/proof pages on the
   same site) is checked with timeouts, capped size, and an SSRF
   guard (only public http/https; localhost/private/metadata hosts
   and unsafe redirects are never fetched): website missing or not
   opening, no mobile viewport (not phone-friendly), no contact
   form and no public email, no social links, no booking/order
   link where the niche needs one, old copyright year. It also
   stores compact **proven research signals** — specific
   offerings/services/menu items mentioned, headings, street/city,
   opening hours, phone presence, social links present/not found,
   booking/order and contact paths, copyright year, title,
   description and snippets — shown on the card as **“What
   Resultora noticed.”** Absence always means “not found on pages
   checked,” never a claim about everywhere.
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
6. Each kept business gets **draft engine v2**: a niche agent with
   knowledge for all 10 niche groups (how that niche makes money,
   where enquiries leak, what the owner cares about, believable
   first offer, words to use/avoid, subject patterns and
   low-friction CTA questions) plus per-problem angles. It writes
   up to **3 variants** — Observation-led, Money-leak and
   Helpful-question — in one Workers AI JSON call when the `AI`
   binding exists. Default model is
   `@cf/meta/llama-3.3-70b-instruct-fp8-fast`, falling back to
   `@cf/google/gemma-4-26b-a4b-it`, then to the deterministic
   built-in writer; `AI_MODEL` still overrides the first model
   tried. Every variant is validated (50–110 words before
   sign-off, exactly one question, personalised subject of at
   most 7 words, business name + one specific proven signal, no
   links/prices/guarantees/false praise/jargon/invented numbers;
   General drafts claim nothing unproven) and scored with a
   rubric: specific personalisation, curiosity/open loop,
   clarity, low-friction CTA and credibility, minus spam-trigger
   penalties. The best variant becomes the draft; all variants,
   scores and “why it may get a reply” notes are stored and shown,
   with a **variant picker** and **Regenerate** (Auto /
   Observation-led / Money-leak / Helpful-question / Shorter).
   Structure: specific observation opening, one proven problem,
   possible cost in niche money language framed with “may”, a
   tiny next step (free one-page check/sample) or one easy
   question, optional honest P.S., then the unchanged sign-off
   and opt-out. The deterministic fallback uses the same niche
   knowledge, signals, subjects and scoring, so quality does not
   collapse without AI. Follow-ups use new angles by stage
   (observation/value, money-leak, close-the-loop) and reply
   drafts keep the spec-exact answers while using niche context.
7. Drafts are editable. **Approve requires ticking still open,
   independent, and right person** — enforced on the server.
   Approved = ready to send. The sender then chooses which of
   their connected Gmails sends it (the picker shows sent today,
   today's limit and warm-up status), confirms the exact
   recipient/subject/body, and taps Send. Editing an
   approved draft sends it back to draft. Businesses are
   team-visible (research dedupe is team-wide) and **each member
   has their own draft per business** (`UNIQUE (business_id,
   created_by)`): on any uncontacted business a member without a
   draft taps **Make my message** and Draft Engine v2 crafts
   their own draft from the stored research/signals. Drafts
   belong to their creator — not even the owner can read or edit
   another member's draft text; other members see only who is
   working on it. Once **any** member sends, the business is
   contacted for the whole team (“Another member already
   contacted”) and nobody can email it again; the permanent stop
   list blocks everyone. A stop-list entry added after research
   still blocks approval.
8. Every business card has an expandable **Full details & pitch**
   panel in simple sections: **About** (niche, city/address,
   website, email, phone, source, checked date, opening hours if
   found), **What they HAVE** (proven signals present), **What
   they DON'T have** (not found on pages checked), **Pitch this**
   (service/idea, why it may earn them more, first question, free
   check offer) and **Proof** (problem, page, date, label, score
   reasons). Built only from stored proven signals — nothing is
   invented, and “not found” never claims it exists nowhere.
   Copy research includes have / missing / pitch.

The **Ideas library** page lists every check/idea (sign to look
for, what it may cost them, service that helps, one first
question), labelled **"Still testing"** until about 300 real
emails show what works; after that, ideas with more interested
replies score higher in Reports. The team can add ideas; the
owner or the creator can edit or switch an idea off. About
1 business in 5 gets a newer-idea test draft, labelled as such.

**Deploy notes:** no manual database migration — the Worker
creates all tables itself on the first API call (additive only;
older databases whose `drafts` table has `business_id UNIQUE`
are rebuilt in one batch to `UNIQUE (business_id, created_by)`,
preserving every draft row and restoring `sent_emails.draft_id`
links),
including `sent_emails`, `follow_ups`, `replies`, `feedback`,
`ideas`, `ai_lessons` and the extra columns). Keep the D1, AI
and secret bindings. **Cron:** `wrangler.toml` declares
`crons = ["*/5 * * * *"]`; if deploying through the Cloudflare
API instead of wrangler, the cron must ALSO be added through
the Worker schedules endpoint
(`PUT /accounts/{account_id}/workers/scripts/resultora/schedules`
with `[{"cron":"*/5 * * * *"}]`), or follow-up preparation and
reply checking only happen when someone taps Check now / opens
Follow-ups. `GET /api/health` reports `step: "complete"`,
`gmailSetup`, `aiSetup`, and `researchSource`.

**Honest limits:** OpenStreetMap coverage varies by city and niche —
some niches (e.g. authors, backflow testing) are thin in OSM.
Overture coverage depends on which cities/niches have been
imported into the cache; until then those runs queue preparation
and rely on the other sources. FHRS covers UK food businesses
only. MX checks prove domain mail routing, not a real mailbox;
platform hints are hints from page markup, and page weight/time
are what this check measured, not a lab speed score.
Website checks read the homepage and up to four useful linked
same-site pages, so "no booking/social/contact" means "not found
on the pages checked" (the proof and signals say exactly that).
Draft quality scores are a writing rubric, not a promise of
replies; a person must still read, tick the three checks, approve
and tap Send. One run researches at most 50
businesses and may keep fewer after exclusions/need filtering.


## Sending, follow-ups and replies

- **Send-ready checklist (top of Businesses):** Gmail connected?
  Business name + real address saved? Real sending On? Not
  paused? Each item shows Ready/Blocked with its fix right there —
  the owner can save the business name/address inline (Google and
  the law need a real address in the sign-off; sending is blocked
  until saved), turn Real sending On, or lift the pause.
  Non-owners see an ask-the-owner note.
- **Copy research / paste back:** **Copy research for AI** (per
  business) and **Copy all research** (top, businesses with email
  first, capped) copy clean plain text — business, niche,
  city/address, website, email, phone, source, label, proven
  problem + proof + page + date, noticed signals, full details
  (have / missing / pitch), current draft —
  plus a ready prompt for another AI (solid personalised cold
  outreach, simple English, one question, no invented
  facts/prices/links, return `Subject:` then body). Paste that
  AI's message into **Paste message from another AI** and tap
  **Auto-fill draft**: the Subject line is parsed (or kept /
  taken from a title-like first line), markdown is stripped, the
  sign-off/opt-out is appended if missing, links/prices/
  guarantees are warned about (never silently sent), and the
  draft returns to draft status for approval.
- **Approve all / Send all:** **Tick all 3 checks + Approve all
  drafts with email** (confirm first) approves only your own
  drafts with an email that are not contacted/stop-listed, and
  reports approved/already-approved/skipped with reasons.
  **Send all approved** sends your approved drafts with email one
  by one from the chosen Gmail, respecting every gate, and
  reports sent/skipped/failed with per-business reasons.
- **Approve & send (per draft):** draft cards show steps
  **1 Check ticks → 2 Approve → 3 Choose Gmail → 4 Send** with
  the current step highlighted. **Approve & send** approves and
  sends in one action after confirming the exact From/To/
  subject/body; if a gate blocks it (address missing, paused,
  limit, no email, already sent) the error says so in plain
  English and the draft stays approved and ready.
- **Sending:** approved draft → choose which own connected Gmail
  sends (picker shows sent today / today's limit / warm-up) →
  confirm the exact recipient, subject and body → Send. The
  server enforces every gate listed above, records the sent
  email with Gmail message/thread IDs, counts it against the
  Gmail's day, marks the business contacted, and schedules
  follow-ups at **3, 7 and 14 days**. Warm-up, when on, starts
  at **5/day and grows to the daily limit over 21 days**.
  Two members can never email the same business.
- **Follow-ups:** the 5-minute cron (and opening Replies)
  prepares due follow-up drafts — each one unique to the
  business, detail and stage. Any real reply, stop, or Pause
  stops them. Each follow-up must be approved, then sent from
  a chosen Gmail under the same limits. **The cron never sends.**
- **Reply reading is opt-in per Gmail.** Normal connect is
  **send-only**. Tapping **Enable reply reading** reconnects
  that one Gmail and additionally requests `gmail.readonly`;
  granted scopes are stored per Gmail. Only then does Resultora
  check replies — every 5 minutes via cron, plus **Check now** —
  and it only opens **threads Resultora sent**, matching the
  business it emailed. Unrelated inbox mail is never read.
- **Reply answers** follow the spec exactly (price, free check,
  robot, where, real, interested, not-now snooze, wrong person,
  already-has-someone, wants-call 3pm–8pm Lagos Mon–Fri,
  no-calls, and more). **Stop / clear no:** no answer is sent and
  the business is blocked team-wide permanently. **Angry, legal
  or sad:** nothing is drafted, follow-ups stop, a person is
  flagged. **Automatic reply:** wait. **Unsure / other
  language:** a person writes it. Every answer needs
  approve/edit/reject, then a human Send.
- **Reports:** researched, True detail vs General, approved,
  sent, follow-ups due/sent, replies by type, interested,
  stops, per-member, per-niche and per-idea performance
  ("Still testing" until 300 sent, then score boosts).
  Counts only — no member sees another's Gmails.
- **Free check:** enter a website, get the same checks as a
  simple one-page report to copy or print.
- **Test the AI:** sample niche/detail/offerings/street/angle →
  all draft variants with quality scores, why-it-may-get-a-reply
  notes and noticed signals, clearly labelled test; nothing saved
  or sent.
- **Feedback:** members submit; the owner sees all and marks done.
- **Settings:** services list, owner-approved AI lessons
  (add/undo, used in AI draft prompts), password change,
  session list, sign out everywhere else.
- **My page (owner):** overview counts, pending approvals,
  Real sending / Pause switches, business name + address.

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
   - Add the scopes Resultora asks for (below). The default
     connect is send-only; `gmail.readonly` is only requested
     when a member explicitly enables reply reading (below).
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
| `https://www.googleapis.com/auth/gmail.send` | Send email from that Gmail (test to self, approved outreach, follow-ups, reply answers). |
| `https://www.googleapis.com/auth/gmail.readonly` | **Only** when a member taps "Enable reply reading" and reconnects that Gmail: show replies in threads Resultora sent. |

> **`gmail.readonly` is opt-in on purpose.** It is a Google
> **restricted** scope: asking for it during verification can
> trigger a paid third-party security assessment. That is why
> the default connect flow stays send-only and existing
> connections are never silently upgraded. Members who enable
> reply reading will see Google's unverified-app warning again
> until verification passes. Plan Google verification before
> asking the whole team to enable reply reading.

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
- Default Gmail connect is send-only and cannot read inbox
  email. Reply reading is enabled per Gmail by explicit
  reconnect with `gmail.readonly`; Resultora then only opens
  threads it sent, from the business it emailed.
- The public privacy policy lives at `/privacy` on the Worker
  (Google consent privacy policy URL:
  `https://resultora.christfame.workers.dev/privacy`).
- The Worker sets a same-origin Content-Security-Policy and other
  security headers, and serves only `public/` — the schema file and
  this README are not reachable from the web.

## Not built yet / honest limits

- More official registers beyond UK FHRS, and Overture imports
  for more cities/niches as the team expands.
- Google verification (removes the unverified-app warning;
  `gmail.readonly` may need a security assessment).
- Live Gmail sending/reply reading is tested locally with mocked
  Google APIs; the first real send and first real reply should
  be checked by the owner before the team relies on them.
