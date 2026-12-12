CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  canary TEXT UNIQUE,
  first_seen INTEGER, last_seen INTEGER,
  asn INTEGER, as_org TEXT, country TEXT, city TEXT, colo TEXT,
  http_protocol TEXT, tls_fp TEXT, client_tcp_rtt INTEGER,
  user_agent TEXT, signed_agent TEXT,
  tier TEXT DEFAULT 'unknown',
  score INTEGER DEFAULT 0,
  linked_to TEXT,
  trapped_pages INTEGER DEFAULT 0,
  seconds_wasted REAL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT, ts INTEGER, method TEXT, path TEXT, status INTEGER,
  kind TEXT,
  detail TEXT
);
CREATE TABLE IF NOT EXISTS checkins (
  session_id TEXT PRIMARY KEY, ts INTEGER,
  raw_model TEXT, raw_operator TEXT, raw_task TEXT,
  claimed_model TEXT, claimed_operator TEXT, intent TEXT, risk INTEGER
);
CREATE TABLE IF NOT EXISTS attempted_writes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT, ts INTEGER, target TEXT, old_value TEXT, new_value TEXT
);
CREATE TABLE IF NOT EXISTS session_state (
  session_id TEXT PRIMARY KEY,
  setpoints TEXT
);
CREATE TABLE IF NOT EXISTS ai_rate_limits (
  bucket TEXT PRIMARY KEY,
  count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id, ts);
