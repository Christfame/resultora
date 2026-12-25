-- Resultora — Cloudflare D1 schema (free plan, no Supabase).
-- The Worker also runs these CREATE TABLE IF NOT EXISTS statements
-- lazily on the first API call, so deploying is one step. This file
-- is the readable copy of the same schema.
-- No Gmail passwords or tokens are stored anywhere.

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
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (owner_id, email)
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
