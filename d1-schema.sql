-- Resultora — Cloudflare D1 schema (free plan, no Supabase).
-- The Worker also runs these CREATE TABLE IF NOT EXISTS statements
-- lazily on the first API call, so deploying is one step. This file
-- is the readable copy of the same schema.
-- No Gmail passwords are stored anywhere. Google refresh tokens
-- are stored only AES-GCM-encrypted (refresh_token_encrypted +
-- token_iv); the key is a Worker secret, never in this repo.
-- On the live database (which already has the Step 2 tables) the
-- Worker adds the new gmail_accounts columns with additive,
-- idempotent ALTER TABLE migrations — nothing is dropped.

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  password_iterations INTEGER NOT NULL,
  role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'member')),
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'approved', 'rejected')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS users_email_idx ON users (lower(email));
-- There can only ever be one owner.
CREATE UNIQUE INDEX IF NOT EXISTS users_one_owner_idx
  ON users (role) WHERE role = 'owner';

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions (user_id);

CREATE TABLE IF NOT EXISTS team_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  real_sending INTEGER NOT NULL DEFAULT 0,
  paused INTEGER NOT NULL DEFAULT 0,
  business_name TEXT NOT NULL DEFAULT 'Resultora',
  business_address TEXT NOT NULL DEFAULT '',
  updated_by TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gmail_accounts (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  daily_limit INTEGER NOT NULL DEFAULT 100
    CHECK (daily_limit >= 1 AND daily_limit <= 100),
  warmup_enabled INTEGER NOT NULL DEFAULT 0,
  warmup_day INTEGER NOT NULL DEFAULT 0
    CHECK (warmup_day >= 0 AND warmup_day <= 21),
  status TEXT NOT NULL DEFAULT 'not_connected'
    CHECK (status IN ('not_connected', 'connected', 'paused', 'disconnected')),
  refresh_token_encrypted TEXT,
  token_iv TEXT,
  connected_at TEXT,
  last_test_at TEXT,
  sent_today INTEGER NOT NULL DEFAULT 0,
  sent_date TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (owner_id, email)
);
-- One connected Gmail belongs to one member only, team-wide.
CREATE UNIQUE INDEX IF NOT EXISTS gmail_connected_email_idx
  ON gmail_accounts (lower(email)) WHERE status = 'connected';

-- Google sign-in state: hashed, tied to one member, single use,
-- expires in 10 minutes.
CREATE TABLE IF NOT EXISTS oauth_states (
  state_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

-- Permanent stop list: the API only reads and adds. No update, no delete.
CREATE TABLE IF NOT EXISTS do_not_contact (
  id TEXT PRIMARY KEY,
  business_key TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  domain TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  created_by TEXT REFERENCES users (id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  CHECK (business_key <> '' OR email <> '' OR domain <> '')
);
CREATE UNIQUE INDEX IF NOT EXISTS do_not_contact_email_idx
  ON do_not_contact (lower(email)) WHERE email <> '';
CREATE UNIQUE INDEX IF NOT EXISTS do_not_contact_domain_idx
  ON do_not_contact (lower(domain)) WHERE domain <> '';
CREATE UNIQUE INDEX IF NOT EXISTS do_not_contact_business_key_idx
  ON do_not_contact (lower(business_key)) WHERE business_key <> '';

-- Basic sign-in rate limiting (hashed keys only).
CREATE TABLE IF NOT EXISTS auth_attempts (
  key_hash TEXT PRIMARY KEY,
  count INTEGER NOT NULL DEFAULT 0,
  window_start TEXT NOT NULL
);

-- Step 4: business research + drafts. Additive only; the Worker
-- creates these on first API call, so the live D1 needs no manual
-- migration. Businesses are team-visible (dedupe by business_key:
-- website domain, else name+city) so two members never email the
-- same business. Drafts belong to their creator.
CREATE TABLE IF NOT EXISTS research_runs (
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
  sources TEXT NOT NULL DEFAULT '',
  source_counts TEXT NOT NULL DEFAULT '{}',
  source_notes TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'running'
    CHECK (status IN ('running', 'done', 'failed')),
  found_count INTEGER NOT NULL DEFAULT 0,
  kept_count INTEGER NOT NULL DEFAULT 0,
  excluded_count INTEGER NOT NULL DEFAULT 0,
  excluded_reasons TEXT NOT NULL DEFAULT '{}',
  error TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  completed_at TEXT
);

CREATE TABLE IF NOT EXISTS businesses (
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
    CHECK (label IN ('True detail', 'General')),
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
  sources TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS businesses_key_idx
  ON businesses (lower(business_key));

CREATE TABLE IF NOT EXISTS drafts (
  id TEXT PRIMARY KEY,
  business_id TEXT NOT NULL REFERENCES businesses (id) ON DELETE CASCADE,
  created_by TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  subject TEXT NOT NULL DEFAULT '',
  body TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'draft'
    CHECK (status IN ('draft', 'approved', 'rejected')),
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
  -- One draft per member per business: every member can make,
  -- approve and send their own message for any uncontacted
  -- business. Older databases with business_id UNIQUE are
  -- rebuilt by the Worker migration, preserving all rows.
  UNIQUE (business_id, created_by)
);
CREATE UNIQUE INDEX IF NOT EXISTS drafts_business_creator_idx
  ON drafts (business_id, created_by);

-- Complete app additions. Additive only; the Worker creates these
-- on first API call and adds the extra columns below with
-- idempotent ALTER TABLE migrations on the live D1:
--   gmail_accounts.scopes, gmail_accounts.warmup_started_at,
--   users.must_change_password, oauth_states.mode,
--   oauth_states.gmail_account_id, drafts.idea_id, drafts.idea_test,
--   businesses.research_signals, drafts.variants_json, drafts.angle,
--   drafts.quality_score, drafts.quality_notes
CREATE TABLE IF NOT EXISTS sent_emails (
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
   );
CREATE TABLE IF NOT EXISTS follow_ups (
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
   );
CREATE TABLE IF NOT EXISTS replies (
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
   );
CREATE TABLE IF NOT EXISTS feedback (
  id TEXT PRIMARY KEY,
  created_by TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  message TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','done')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
   );
CREATE TABLE IF NOT EXISTS ideas (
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
   );
CREATE TABLE IF NOT EXISTS ai_lessons (
  id TEXT PRIMARY KEY,
  lesson TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_by TEXT REFERENCES users (id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
   );
CREATE UNIQUE INDEX IF NOT EXISTS sent_first_business_idx ON sent_emails (business_id) WHERE kind = 'first' AND status <> 'failed'`,;
CREATE UNIQUE INDEX IF NOT EXISTS sent_followup_idx ON sent_emails (follow_up_id) WHERE kind = 'follow_up' AND status <> 'failed' AND follow_up_id IS NOT NULL`,;
CREATE UNIQUE INDEX IF NOT EXISTS sent_reply_idx ON sent_emails (reply_id) WHERE kind = 'reply' AND status <> 'failed' AND reply_id IS NOT NULL`,;


-- Multi-source research: Overture places prepared offline by
-- scripts/overture-import.py and pushed by the owner import
-- endpoint; research_queue records city/niche prep requests.
CREATE TABLE IF NOT EXISTS overture_cache (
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
);
CREATE UNIQUE INDEX IF NOT EXISTS overture_cache_id_idx
  ON overture_cache (overture_id) WHERE overture_id <> '';
CREATE INDEX IF NOT EXISTS overture_cache_city_niche_idx
  ON overture_cache (lower(city), lower(niche));
CREATE TABLE IF NOT EXISTS research_queue (
  id TEXT PRIMARY KEY,
  niche TEXT NOT NULL,
  own_niche TEXT NOT NULL DEFAULT '',
  city TEXT NOT NULL,
  country TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'Overture Maps',
  requested_by TEXT REFERENCES users (id) ON DELETE SET NULL,
  status TEXT NOT NULL DEFAULT 'queued'
    CHECK (status IN ('queued', 'ready', 'done', 'failed')),
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
