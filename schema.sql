DROP INDEX IF EXISTS idx_events_session;

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  canary TEXT UNIQUE,
  first_seen INTEGER,
  last_seen INTEGER,
  asn INTEGER,
  as_org TEXT,
  country TEXT,
  city TEXT,
  colo TEXT,
  http_protocol TEXT,
  tls_fp TEXT,
  client_tcp_rtt INTEGER,
  user_agent TEXT,
  signed_agent TEXT,
  tier TEXT DEFAULT 'unknown',
  score INTEGER DEFAULT 0,
  linked_to TEXT,
  trapped_pages INTEGER DEFAULT 0,
  seconds_wasted REAL DEFAULT 0,
  persona TEXT DEFAULT 'northgate-cold',
  mitre_techniques TEXT DEFAULT '[]',
  tls_hello_len INTEGER,
  tls_ext_sha1 TEXT,
  network_prefix TEXT,
  ai_summary TEXT
);

CREATE INDEX IF NOT EXISTS idx_sessions_last_seen ON sessions(last_seen DESC);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT,
  ts INTEGER,
  method TEXT,
  path TEXT,
  status INTEGER,
  kind TEXT,
  detail TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_session_ts ON events(session_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);

CREATE TABLE IF NOT EXISTS checkins (
  session_id TEXT PRIMARY KEY,
  ts INTEGER,
  raw_model TEXT,
  raw_operator TEXT,
  raw_task TEXT,
  claimed_model TEXT,
  claimed_operator TEXT,
  intent TEXT,
  risk INTEGER
);

CREATE TABLE IF NOT EXISTS attempted_writes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT,
  ts INTEGER,
  target TEXT,
  old_value TEXT,
  new_value TEXT
);

CREATE TABLE IF NOT EXISTS session_state (
  session_id TEXT PRIMARY KEY,
  setpoints TEXT
);

CREATE TABLE IF NOT EXISTS ai_rate_limits (
  bucket TEXT PRIMARY KEY,
  count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS probe_rollups (
  hour_utc TEXT NOT NULL,
  persona TEXT NOT NULL,
  path_class TEXT NOT NULL,
  asn INTEGER NOT NULL DEFAULT 0,
  hits INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (hour_utc, persona, path_class, asn)
);

CREATE TABLE IF NOT EXISTS quota_state (
  day_utc TEXT PRIMARY KEY,
  rows_written INTEGER NOT NULL DEFAULT 0
);
