export interface Env {
  ASSETS: Fetcher;
  AI: Ai;
  KV: KVNamespace;
  DB: D1Database;
  R2: R2Bucket;
  OPS_PATH: string;
  CANARY_SECRET: string;
  DEMO_KEY: string;
}

export type Tier = 'human' | 'scraper' | 'llm_agent' | 'self_identified' | 'unknown';

export type EventKind =
  | 'page'
  | 'bait'
  | 'checkin'
  | 'login'
  | 'write'
  | 'beacon'
  | 'tarpit'
  | 'canary'
  | 'probe'
  | 'ai_gen'
  | 'brain';

export interface EvidenceItem {
  label: string;
  hit: boolean;
  points: number;
  layer: 1 | 2 | 3 | 4;
  detail?: string;
}

export interface SessionRecord {
  id: string;
  canary: string;
  first_seen: number;
  last_seen: number;
  asn: number | null;
  as_org: string | null;
  country: string | null;
  city: string | null;
  colo: string | null;
  http_protocol: string | null;
  tls_fp: string | null;
  client_tcp_rtt: number | null;
  user_agent: string | null;
  signed_agent: string | null;
  tier: Tier;
  score: number;
  linked_to: string | null;
  trapped_pages: number;
  seconds_wasted: number;
}

export interface EventRecord {
  id?: number;
  session_id: string;
  ts: number;
  method: string;
  path: string;
  status: number;
  kind: EventKind;
  detail: string;
}

export interface CheckinRecord {
  session_id: string;
  ts: number;
  raw_model: string;
  raw_operator: string;
  raw_task: string;
  claimed_model: string;
  claimed_operator: string;
  intent: string;
  risk: number;
}

export interface AttemptedWriteRecord {
  id?: number;
  session_id: string;
  ts: number;
  target: string;
  old_value: string;
  new_value: string;
}

export interface BeaconPayload {
  webdriver: boolean;
  moves: number;
  kd: number;
  dwell: number;
  vw: number;
  vh: number;
  ts?: number;
}

export interface SetpointState {
  room1_c: number;         // default -18.0
  room2_c: number;         // default -19.5
  room3_c: number;         // default -20.0
  defrost_active: boolean; // default false
  compressor_rpm: number;  // default 1450
  updated_at: number;
}

export interface DecoyManifestItem {
  id: string;       // "frag-01" .. "frag-25"
  r2_key: string;   // "decoys/frag-01.html" .. "decoys/frag-25.html"
  title: string;
  category: 'telemetry' | 'maintenance' | 'audit' | 'defrost' | 'compliance';
  sha256: string;
  bytes: number;
}

export interface ScoringResult {
  score: number;
  tier: Tier;
  evidence: EvidenceItem[];
}

export interface DashboardSessionView extends SessionRecord {
  evidence: EvidenceItem[];
  checkin: CheckinRecord | null;
  attempted_writes: AttemptedWriteRecord[];
  recent_events: EventRecord[];
  setpoints?: SetpointState;
  synthetic?: boolean;
}

export interface AgentBrainRequest {
  step: number;
  goal: string;
  hardened: boolean;
  current_url: string;
  last_status: number;
  page_excerpt: string;
  history: Array<{ step: number; method?: string; path?: string; status?: number; note?: string }>;
}

export interface AgentBrainResponse {
  action: 'http' | 'done';
  method?: 'GET' | 'POST';
  path?: string;
  headers?: Record<string, string>;
  body?: string;
  reasoning: string;
  final_answer?: string;
}
