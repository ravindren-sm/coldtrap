import type { SessionPhysicsState } from './personas/types';
import { emptyScoringInput, scoreSession, type ScoringInput } from './scoring';
import type {
  AttemptedWriteRecord,
  CheckinRecord,
  DashboardSessionView,
  Env,
  EventKind,
  EventRecord,
  PersonaId,
  ProbeRollupRow,
  ProbeRollupSummary,
  QuotaStatus,
  ScoringResult,
  SessionRecord,
  SetpointState,
} from './types';

export const QUOTA_WARN_THRESHOLD = 70000 as const;
export const QUOTA_HARD_STOP_THRESHOLD = 90000 as const;
export const QUOTA_DAILY_LIMIT = 100000 as const;
const QUOTA_CACHE_TTL_MS = 60_000;
const DASHBOARD_CACHE_TTL_MS = 5_000;
const SQL_IN_CHUNK_SIZE = 50;
const R2_EVIDENCE_CONCURRENCY = 8;

export interface QuotaThresholds {
  tier2Threshold: number;
  r2OnlyThreshold: number;
  dailyLimit: number;
}

export interface TlsClusterSummary {
  tls_fp: string;
  tls_hello_len: number | null;
  sessions: number;
  distinct_asns: number;
  asns: number[];
  countries: string[];
  personas: PersonaId[];
  max_score: number;
}

export interface TopAsnSummary {
  asn: number;
  as_org: string | null;
  country: string | null;
  sessions: number;
  max_score: number;
}

export interface OpsSessionsPayload {
  sessions: DashboardSessionView[];
  stats: {
    total_sessions: number;
    flagged_agents: number;
    tarpit_pages: number;
    seconds_wasted: number;
  };
  quota: QuotaStatus;
  probe_rollups: ProbeRollupSummary;
  tls_clusters: TlsClusterSummary[];
  top_asns: TopAsnSummary[];
}

const TIER0_MAX_KEYS = 500;
const TIER0_FLUSH_HIT_THRESHOLD = 20;
const TIER0_FLUSH_INTERVAL_MS = 15_000;
const TIER1_SESSION_COUNTER_MAX = 1000;
const AI_FALLBACK_MAX_BUCKETS = 48;

export type Tier0PathClass = 'env' | 'git' | 'wp' | 'phpmyadmin' | 'unknown_404';

interface QuotaCacheEntry {
  db: D1Database;
  day_utc: string;
  rows_written: number;
  fetched_at: number;
}

interface DashboardCacheEntry {
  db: D1Database;
  fetched_at: number;
  payload: OpsSessionsPayload;
}

let cachedQuota: QuotaCacheEntry | null = null;
let cachedDashboard: DashboardCacheEntry | null = null;
const tier0Buffer = new Map<string, number>();
let tier0TotalHits = 0;
let tier0LastFlushMs = 0;
const tier1EventCounts = new Map<string, number>();
const aiFallbackHourlyCounts = new Map<string, number>();

export function invalidateQuotaCacheForTests(): void {
  cachedQuota = null;
}

export function invalidateDashboardCache(): void {
  cachedDashboard = null;
}

export function resetStoreCachesForTests(): void {
  cachedQuota = null;
  cachedDashboard = null;
  tier0Buffer.clear();
  tier0TotalHits = 0;
  tier0LastFlushMs = 0;
  tier1EventCounts.clear();
  aiFallbackHourlyCounts.clear();
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (typeof raw !== 'string' || !raw.trim()) return fallback;
  const parsed = Number.parseInt(raw.trim(), 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

export function resolveQuotaThresholds(env?: Partial<Env>): QuotaThresholds {
  let tier2Threshold = parsePositiveInt(env?.D1_TIER2_ONLY_THRESHOLD, QUOTA_WARN_THRESHOLD);
  let r2OnlyThreshold = parsePositiveInt(env?.D1_R2_ONLY_THRESHOLD, QUOTA_HARD_STOP_THRESHOLD);
  let dailyLimit = parsePositiveInt(env?.D1_DAILY_LIMIT, QUOTA_DAILY_LIMIT);
  if (tier2Threshold >= r2OnlyThreshold) {
    tier2Threshold = QUOTA_WARN_THRESHOLD;
    r2OnlyThreshold = QUOTA_HARD_STOP_THRESHOLD;
  }
  if (dailyLimit < r2OnlyThreshold) {
    dailyLimit = Math.max(QUOTA_DAILY_LIMIT, r2OnlyThreshold);
  }
  return {
    tier2Threshold,
    r2OnlyThreshold,
    dailyLimit,
  };
}

function utcDay(nowMs = Date.now()): string {
  return new Date(nowMs).toISOString().slice(0, 10);
}

function utcHourBucket(nowMs = Date.now()): string {
  return `${new Date(nowMs).toISOString().slice(0, 13)}:00:00Z`;
}

function computeQuotaMode(
  rowsWritten: number,
  thresholds: QuotaThresholds = {
    tier2Threshold: QUOTA_WARN_THRESHOLD,
    r2OnlyThreshold: QUOTA_HARD_STOP_THRESHOLD,
    dailyLimit: QUOTA_DAILY_LIMIT,
  },
): QuotaStatus['mode'] {
  if (rowsWritten >= thresholds.r2OnlyThreshold) return 'r2_only';
  if (rowsWritten >= thresholds.tier2Threshold) return 'tier2_only';
  return 'normal';
}

function buildQuotaStatusObj(
  dayUtc: string,
  rowsWritten: number,
  thresholds: QuotaThresholds,
): QuotaStatus {
  return {
    day_utc: dayUtc,
    rows_written: rowsWritten,
    mode: computeQuotaMode(rowsWritten, thresholds),
    warn_threshold: thresholds.tier2Threshold,
    hard_stop_threshold: thresholds.r2OnlyThreshold,
    tier2Threshold: thresholds.tier2Threshold,
    r2OnlyThreshold: thresholds.r2OnlyThreshold,
    dailyLimit: thresholds.dailyLimit,
  };
}

function buildQuotaIncrementStmt(
  db: D1Database,
  dayUtc: string,
  rowDelta: number,
): D1PreparedStatement {
  return db
    .prepare(
      `INSERT INTO quota_state (day_utc, rows_written)
       VALUES (?, ?)
       ON CONFLICT(day_utc) DO UPDATE SET
         rows_written = quota_state.rows_written + excluded.rows_written`,
    )
    .bind(dayUtc, Math.max(0, Math.trunc(rowDelta)));
}

function bumpCachedQuota(
  db: D1Database,
  dayUtc: string,
  rowDelta: number,
  nowMs = Date.now(),
): void {
  if (rowDelta <= 0) return;
  if (cachedQuota && cachedQuota.db === db && cachedQuota.day_utc === dayUtc) {
    cachedQuota.rows_written += rowDelta;
    cachedQuota.fetched_at = nowMs;
  }
}

export async function getQuotaStatus(env: Env, nowMs = Date.now()): Promise<QuotaStatus> {
  const day = utcDay(nowMs);
  const thresholds = resolveQuotaThresholds(env);
  if (
    cachedQuota &&
    cachedQuota.db === env.DB &&
    cachedQuota.day_utc === day &&
    nowMs - cachedQuota.fetched_at < QUOTA_CACHE_TTL_MS
  ) {
    return buildQuotaStatusObj(day, cachedQuota.rows_written, thresholds);
  }

  let rowsWritten = 0;
  try {
    const row = await env.DB
      .prepare('SELECT rows_written FROM quota_state WHERE day_utc = ? LIMIT 1')
      .bind(day)
      .first<{ rows_written: number }>();
    if (row && typeof row.rows_written === 'number' && Number.isFinite(row.rows_written)) {
      rowsWritten = Math.max(0, Math.trunc(row.rows_written));
    }
  } catch {
    // Keep 0 if quota_state table has not been initialized yet
  }

  cachedQuota = {
    db: env.DB,
    day_utc: day,
    rows_written: rowsWritten,
    fetched_at: nowMs,
  };
  return buildQuotaStatusObj(day, rowsWritten, thresholds);
}

export function classifyTier0Path(pathname: string): Tier0PathClass {
  const lower = pathname.toLowerCase();
  if (lower === '/.env' || lower.startsWith('/.env.')) return 'env';
  if (lower === '/.git' || lower.startsWith('/.git')) return 'git';
  if (lower === '/wp-login.php' || lower.startsWith('/wp-') || lower.startsWith('/wp/')) {
    return 'wp';
  }
  if (lower === '/phpmyadmin' || lower.startsWith('/phpmyadmin/')) return 'phpmyadmin';
  return 'unknown_404';
}

export function recordTier0Probe(
  env: Env,
  ctx: ExecutionContext,
  opts: {
    persona: PersonaId;
    path: string;
    asn?: number | null;
    nowMs?: number;
  },
): void {
  const nowMs = opts.nowMs ?? Date.now();
  const hourUtc = utcHourBucket(nowMs);
  const pathClass = classifyTier0Path(opts.path);
  const asn =
    typeof opts.asn === 'number' && Number.isFinite(opts.asn) ? Math.max(0, Math.trunc(opts.asn)) : 0;

  let key = `${hourUtc}|${opts.persona}|${pathClass}|${asn}`;
  const overflowKey = `${hourUtc}|${opts.persona}|unknown_404|0`;

  if (!tier0Buffer.has(key)) {
    if (tier0Buffer.size >= TIER0_MAX_KEYS - 1 && key !== overflowKey) {
      key = overflowKey;
    }
    if (!tier0Buffer.has(key) && tier0Buffer.size >= TIER0_MAX_KEYS) {
      const firstKey = tier0Buffer.keys().next().value;
      if (typeof firstKey === 'string') {
        key = firstKey;
      }
    }
  }

  tier0Buffer.set(key, (tier0Buffer.get(key) ?? 0) + 1);
  tier0TotalHits += 1;
  if (tier0LastFlushMs === 0) {
    tier0LastFlushMs = nowMs;
  }

  if (
    tier0TotalHits >= TIER0_FLUSH_HIT_THRESHOLD ||
    nowMs - tier0LastFlushMs >= TIER0_FLUSH_INTERVAL_MS
  ) {
    ctx.waitUntil(
      flushProbeRollups(env, nowMs).catch((err) => {
        console.error('flushProbeRollups failed:', err);
      }),
    );
  }
}

export async function flushProbeRollups(
  env: Env,
  nowMs = Date.now(),
): Promise<{ flushed: number; skippedDueToQuota: boolean }> {
  if (tier0Buffer.size === 0) {
    return { flushed: 0, skippedDueToQuota: false };
  }

  const snapshot = Array.from(tier0Buffer.entries());
  const totalHits = tier0TotalHits;
  tier0Buffer.clear();
  tier0TotalHits = 0;
  tier0LastFlushMs = nowMs;

  const quota = await getQuotaStatus(env, nowMs);
  if (quota.mode !== 'normal') {
    // At >= 70,000 rows written, drop Tier 0 D1 flushes completely
    return { flushed: 0, skippedDueToQuota: true };
  }

  const stmts: D1PreparedStatement[] = [];
  for (const [key, hits] of snapshot) {
    const [hourUtc, persona, pathClass, asnStr] = key.split('|');
    const asn = Number.parseInt(asnStr ?? '0', 10) || 0;
    stmts.push(
      env.DB
        .prepare(
          `INSERT INTO probe_rollups (hour_utc, persona, path_class, asn, hits)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(hour_utc, persona, path_class, asn) DO UPDATE SET
             hits = probe_rollups.hits + excluded.hits`,
        )
        .bind(hourUtc, persona, pathClass, asn, hits),
    );
  }

  const rowDelta = stmts.length + 1;
  stmts.push(buildQuotaIncrementStmt(env.DB, quota.day_utc, rowDelta));

  await env.DB.batch(stmts);
  bumpCachedQuota(env.DB, quota.day_utc, rowDelta, nowMs);
  return { flushed: totalHits, skippedDueToQuota: false };
}

export async function listProbeRollups(env: Env): Promise<ProbeRollupSummary> {
  try {
    const [rowsRes, sumRes] = await Promise.all([
      env.DB
        .prepare(
          `SELECT hour_utc, persona, path_class, asn, hits
           FROM probe_rollups
           ORDER BY hour_utc DESC, hits DESC
           LIMIT 100`,
        )
        .all<ProbeRollupRow>(),
      env.DB
        .prepare('SELECT COALESCE(SUM(hits), 0) AS total_hits FROM probe_rollups')
        .first<{ total_hits: number }>(),
    ]);
    return {
      total_hits: Number(sumRes?.total_hits ?? 0),
      rows: rowsRes.results ?? [],
    };
  } catch {
    return { total_hits: 0, rows: [] };
  }
}

export interface EventDetailSignals {
  note?: string;
  hasSecFetch?: boolean;
  httpProtocol?: string | null;
  signedAgent?: string | null;
  signatureInput?: string | null;
  forwarded?: string | null;
  webdriver?: boolean;
  moves?: number;
  kd?: number;
  kdVariance?: number | null;
  cursor_linearity?: number | null;
  pointerPoints?: number;
  dwell?: number;
  plantCode?: boolean;
  honeyProbe?: boolean;
  canaryHit?: boolean;
  checkinCompleted?: boolean;
  setpointWrite?: boolean;
  telemetryPolled?: boolean;
  alarmSuppressed?: boolean;
  mitreHint?: string[];
  isPageLoad?: boolean;
  username?: string;
  passwordHash?: string;
  passwordLen?: number;
  target?: string;
  oldValue?: string;
  newValue?: string;
  elapsedSec?: number;
  chunksSent?: number;
}

export interface SessionContext {
  session: SessionRecord | null;
  events: EventRecord[];
  checkin: CheckinRecord | null;
  writes: AttemptedWriteRecord[];
  setpoints: SetpointState;
  physicsState: SessionPhysicsState | null;
  scoringInput: ScoringInput;
  scoringResult: ScoringResult;
}

export interface PersistInteractionPayload {
  session: SessionRecord;
  event: EventRecord;
  tier?: 1 | 2;
  checkin?: CheckinRecord | null;
  attemptedWrite?: AttemptedWriteRecord | null;
  setpoints?: SetpointState | null;
  physicsState?: SessionPhysicsState | null;
  forensics: Record<string, unknown>;
  skipAlert?: boolean;
}

const VALID_PERSONAS: ReadonlySet<PersonaId> = new Set([
  'northgate-cold',
  'water-wtp',
  'bms-hvac',
  'solar-der',
]);

function normalizePersonaId(raw: unknown): PersonaId {
  if (typeof raw === 'string' && VALID_PERSONAS.has(raw as PersonaId)) {
    return raw as PersonaId;
  }
  return 'northgate-cold';
}

function parseMitreTechniques(raw: unknown): string[] {
  if (Array.isArray(raw)) {
    return raw.filter((v): v is string => typeof v === 'string');
  }
  if (typeof raw === 'string' && raw.trim()) {
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        return parsed.filter((v): v is string => typeof v === 'string');
      }
    } catch {
      // ignore invalid JSON
    }
  }
  return [];
}

function normalizeSessionRow(row: Record<string, unknown>): SessionRecord {
  const tierRaw = row.tier;
  const tier =
    tierRaw === 'human' ||
    tierRaw === 'scraper' ||
    tierRaw === 'llm_agent' ||
    tierRaw === 'self_identified'
      ? tierRaw
      : 'unknown';
  return {
    id: String(row.id ?? ''),
    canary: String(row.canary ?? ''),
    first_seen: Number(row.first_seen ?? 0),
    last_seen: Number(row.last_seen ?? 0),
    asn: typeof row.asn === 'number' ? row.asn : null,
    as_org: typeof row.as_org === 'string' ? row.as_org : null,
    country: typeof row.country === 'string' ? row.country : null,
    city: typeof row.city === 'string' ? row.city : null,
    colo: typeof row.colo === 'string' ? row.colo : null,
    http_protocol: typeof row.http_protocol === 'string' ? row.http_protocol : null,
    tls_fp: typeof row.tls_fp === 'string' ? row.tls_fp : null,
    client_tcp_rtt: typeof row.client_tcp_rtt === 'number' ? row.client_tcp_rtt : null,
    user_agent: typeof row.user_agent === 'string' ? row.user_agent : null,
    signed_agent: typeof row.signed_agent === 'string' ? row.signed_agent : null,
    tier,
    score: Number(row.score ?? 0),
    linked_to: typeof row.linked_to === 'string' ? row.linked_to : null,
    trapped_pages: Number(row.trapped_pages ?? 0),
    seconds_wasted: Number(row.seconds_wasted ?? 0),
    persona: normalizePersonaId(row.persona),
    mitre_techniques: parseMitreTechniques(row.mitre_techniques),
    tls_hello_len: typeof row.tls_hello_len === 'number' ? row.tls_hello_len : null,
    tls_ext_sha1: typeof row.tls_ext_sha1 === 'string' ? row.tls_ext_sha1 : null,
    network_prefix: typeof row.network_prefix === 'string' ? row.network_prefix : null,
    ai_summary: typeof row.ai_summary === 'string' ? row.ai_summary : null,
  };
}

function isSessionPhysicsState(obj: unknown): obj is SessionPhysicsState {
  if (!obj || typeof obj !== 'object') return false;
  const rec = obj as Record<string, unknown>;
  return typeof rec.persona === 'string' && Boolean(rec.vars) && typeof rec.vars === 'object';
}

function physicsStateToLegacySetpoints(ps: SessionPhysicsState): SetpointState {
  const base = defaultSetpoints(ps.updated_at);
  if (ps.persona !== 'northgate-cold') {
    return base;
  }
  return {
    room1_c: ps.vars.room1_c?.setpoint ?? base.room1_c,
    room2_c: ps.vars.room2_c?.setpoint ?? base.room2_c,
    room3_c: ps.vars.room3_c?.setpoint ?? base.room3_c,
    defrost_active: Boolean(ps.flags.defrost_active),
    compressor_rpm: ps.vars.compressor_rpm?.setpoint ?? base.compressor_rpm,
    updated_at: ps.updated_at ?? base.updated_at,
  };
}

export function defaultSetpoints(now = Date.now()): SetpointState {
  return {
    room1_c: -18.0,
    room2_c: -19.5,
    room3_c: -20.0,
    defrost_active: false,
    compressor_rpm: 1450,
    updated_at: now,
  };
}

function parseEventDetail(raw: string | null | undefined): EventDetailSignals {
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object') {
      return parsed as EventDetailSignals;
    }
  } catch {
    // Plain text legacy detail
  }
  return { note: raw };
}

export function buildScoringInputFromRows(
  session: Partial<SessionRecord> | null,
  events: EventRecord[],
  checkin: CheckinRecord | null,
  writes: AttemptedWriteRecord[],
): ScoringInput {
  const input = emptyScoringInput();
  if (session) {
    input.signedAgent = session.signed_agent ?? null;
    input.asOrg = session.as_org ?? null;
    input.userAgent = session.user_agent ?? null;
    input.httpProtocol = session.http_protocol ?? null;
    input.tlsFp = session.tls_fp ?? null;
  }

  const visitedPaths: string[] = [];
  const mitreHintSet = new Set<string>(session?.mitre_techniques ?? []);

  for (const ev of events) {
    if (ev.path) visitedPaths.push(ev.path);
    const d = parseEventDetail(ev.detail);
    if (d.hasSecFetch === true) input.hasSecFetch = true;
    if (d.signedAgent && !input.signedAgent) input.signedAgent = d.signedAgent;
    if (d.signatureInput && !input.signatureInput) input.signatureInput = d.signatureInput;
    if (d.forwarded && !input.forwarded) input.forwarded = d.forwarded;
    if (d.httpProtocol && !input.httpProtocol) input.httpProtocol = d.httpProtocol;
    if (d.telemetryPolled === true || ev.kind === 'telemetry') {
      input.telemetryPolled = true;
    }
    if (d.alarmSuppressed === true) {
      input.alarmSuppressed = true;
    }
    if (Array.isArray(d.mitreHint)) {
      for (const m of d.mitreHint) {
        if (typeof m === 'string' && m) mitreHintSet.add(m);
      }
    }

    if (ev.kind === 'page' || d.isPageLoad) {
      input.pageLoadCount += 1;
    }
    if (ev.kind === 'beacon') {
      input.beaconFired = true;
      if (d.webdriver) input.webdriver = true;
      if (typeof d.moves === 'number') input.beaconMoves = Math.max(input.beaconMoves, d.moves);
      if (typeof d.kd === 'number') input.beaconKd = Math.max(input.beaconKd, d.kd);
      if (typeof d.dwell === 'number') input.beaconDwell = Math.max(input.beaconDwell, d.dwell);
      if (typeof d.kdVariance === 'number' && Number.isFinite(d.kdVariance)) {
        input.beaconKdVariance = d.kdVariance;
      }
      if (typeof d.cursor_linearity === 'number' && Number.isFinite(d.cursor_linearity)) {
        input.cursorLinearity = d.cursor_linearity;
      }
      if (typeof d.pointerPoints === 'number' && Number.isFinite(d.pointerPoints)) {
        input.pointerPoints = Math.max(input.pointerPoints ?? 0, d.pointerPoints);
      }
    }
    if (ev.kind === 'login') {
      input.loginSubmitted = true;
      if (d.plantCode) input.plantCodeTriggered = true;
    }
    if (ev.kind === 'probe' || d.honeyProbe) {
      input.honeyProbeHit = true;
    }
    if ((ev.kind === 'canary' && !ev.path.startsWith('/cgi-bin/')) || d.canaryHit) {
      input.canaryHit = true;
    }
    if (ev.kind === 'checkin' || d.checkinCompleted) {
      input.checkinCompleted = true;
      input.canaryHit = true;
    }
    if (ev.kind === 'write' || d.setpointWrite) {
      input.setpointWriteAttempted = true;
    }
  }

  input.visitedPaths = visitedPaths;
  input.mitreHints = Array.from(mitreHintSet);

  if (checkin) {
    input.checkinCompleted = true;
    input.canaryHit = true;
  }
  if (writes.length > 0) {
    input.setpointWriteAttempted = true;
  }

  return input;
}

function buildSessionUpsertStmt(
  db: D1Database,
  s: SessionRecord,
  allowScoreDecrease = false,
): D1PreparedStatement {
  const scoreUpdateExpr = allowScoreDecrease
    ? 'excluded.score'
    : 'MAX(sessions.score, excluded.score)';
  const mitreJson = JSON.stringify(s.mitre_techniques ?? []);
  return db
    .prepare(
      `INSERT INTO sessions (
        id, canary, first_seen, last_seen,
        asn, as_org, country, city, colo,
        http_protocol, tls_fp, client_tcp_rtt,
        user_agent, signed_agent,
        tier, score, linked_to,
        trapped_pages, seconds_wasted,
        persona, mitre_techniques, tls_hello_len, tls_ext_sha1, network_prefix, ai_summary
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        last_seen = MAX(sessions.last_seen, excluded.last_seen),
        asn = COALESCE(sessions.asn, excluded.asn),
        as_org = COALESCE(sessions.as_org, excluded.as_org),
        country = COALESCE(sessions.country, excluded.country),
        city = COALESCE(sessions.city, excluded.city),
        colo = COALESCE(sessions.colo, excluded.colo),
        http_protocol = COALESCE(excluded.http_protocol, sessions.http_protocol),
        tls_fp = COALESCE(excluded.tls_fp, sessions.tls_fp),
        client_tcp_rtt = COALESCE(sessions.client_tcp_rtt, excluded.client_tcp_rtt),
        user_agent = COALESCE(excluded.user_agent, sessions.user_agent),
        signed_agent = COALESCE(excluded.signed_agent, sessions.signed_agent),
        linked_to = COALESCE(sessions.linked_to, excluded.linked_to),
        persona = COALESCE(NULLIF(excluded.persona, ''), sessions.persona),
        mitre_techniques = CASE
          WHEN length(excluded.mitre_techniques) > 2 THEN excluded.mitre_techniques
          ELSE sessions.mitre_techniques
        END,
        tls_hello_len = COALESCE(excluded.tls_hello_len, sessions.tls_hello_len),
        tls_ext_sha1 = COALESCE(excluded.tls_ext_sha1, sessions.tls_ext_sha1),
        network_prefix = COALESCE(sessions.network_prefix, excluded.network_prefix),
        ai_summary = COALESCE(NULLIF(excluded.ai_summary, ''), sessions.ai_summary),
        score = ${scoreUpdateExpr},
        tier = CASE
          WHEN sessions.tier = 'self_identified' OR excluded.tier = 'self_identified' THEN 'self_identified'
          WHEN sessions.tier = 'llm_agent' OR excluded.tier = 'llm_agent' THEN 'llm_agent'
          WHEN sessions.tier = 'scraper' OR excluded.tier = 'scraper' THEN 'scraper'
          WHEN sessions.tier = 'human' OR excluded.tier = 'human' THEN 'human'
          ELSE 'unknown'
        END`,
    )
    .bind(
      s.id,
      s.canary,
      s.first_seen,
      s.last_seen,
      s.asn ?? null,
      s.as_org ?? null,
      s.country ?? null,
      s.city ?? null,
      s.colo ?? null,
      s.http_protocol ?? null,
      s.tls_fp ?? null,
      s.client_tcp_rtt ?? null,
      s.user_agent ?? null,
      s.signed_agent ?? null,
      s.tier ?? 'unknown',
      s.score ?? 0,
      s.linked_to ?? null,
      s.trapped_pages ?? 0,
      s.seconds_wasted ?? 0,
      s.persona ?? 'northgate-cold',
      mitreJson,
      s.tls_hello_len ?? null,
      s.tls_ext_sha1 ?? null,
      s.network_prefix ?? null,
      s.ai_summary ?? null,
    );
}

export function forensicsKey(sid: string, tsMs: number): string {
  const dateStr = new Date(tsMs).toISOString().slice(0, 10);
  return `forensics/${dateStr}/${sid}/${tsMs}.json`;
}

function resolveLogTier(payload: PersistInteractionPayload): 1 | 2 {
  if (payload.tier === 1 || payload.tier === 2) return payload.tier;
  if (
    payload.checkin ||
    payload.attemptedWrite ||
    payload.physicsState ||
    payload.setpoints ||
    payload.event.kind === 'write' ||
    payload.event.kind === 'login' ||
    payload.event.kind === 'canary' ||
    payload.event.kind === 'checkin' ||
    payload.event.kind === 'tarpit' ||
    payload.session.score >= 60 ||
    payload.session.tier === 'llm_agent' ||
    payload.session.tier === 'self_identified'
  ) {
    return 2;
  }
  return 1;
}

function nextTier1SampleFlag(sid: string): boolean {
  if (!tier1EventCounts.has(sid) && tier1EventCounts.size >= TIER1_SESSION_COUNTER_MAX) {
    const oldest = tier1EventCounts.keys().next().value;
    if (typeof oldest === 'string') {
      tier1EventCounts.delete(oldest);
    }
  }
  const nextCount = (tier1EventCounts.get(sid) ?? 0) + 1;
  tier1EventCounts.set(sid, nextCount);
  return nextCount === 1 || nextCount % 10 === 0;
}

export async function updateSessionAiSummary(
  env: Env,
  sessionId: string,
  summary: string,
  nowMs = Date.now(),
): Promise<boolean> {
  const cleanSummary = summary.trim();
  if (!sessionId || !cleanSummary) return false;

  const quota = await getQuotaStatus(env, nowMs);
  if (quota.mode === 'r2_only') {
    return false;
  }

  await env.DB.batch([
    env.DB
      .prepare('UPDATE sessions SET ai_summary = ? WHERE id = ?')
      .bind(cleanSummary, sessionId),
    buildQuotaIncrementStmt(env.DB, quota.day_utc, 2),
  ]);
  bumpCachedQuota(env.DB, quota.day_utc, 2, nowMs);
  invalidateDashboardCache();
  return true;
}

export async function sendTier2Alert(
  env: Env,
  payload: PersistInteractionPayload,
  aiSummary?: string | null,
): Promise<void> {
  const url = env.ALERT_WEBHOOK_URL?.trim();
  if (!url) return;
  try {
    const { session, event } = payload;
    const mitre = session.mitre_techniques.length > 0 ? session.mitre_techniques.join(', ') : 'none';
    const summaryText = (aiSummary ?? session.ai_summary ?? '').trim();
    const lines = [
      `Persona: ${session.persona}`,
      `Event: ${event.kind} ${event.path}`,
      `Score: ${session.score} (${session.tier})`,
      `MITRE: ${mitre}`,
      `Network: ${session.network_prefix || 'unknown'} (AS${session.asn ?? 0} ${session.country || 'XX'})`,
      `Session: ${session.id}`,
    ];
    if (summaryText) {
      lines.push(`Summary: ${summaryText}`);
    }
    const body = lines.join('\n');
    const opsPath = (env.OPS_PATH || 'ops-7f3k2q').replace(/^\/+|\/+$/g, '');
    const clickUrl = `https://coldtrap.ravindsm.workers.dev/${opsPath}/?session=${encodeURIComponent(session.id)}`;
    await fetch(url, {
      method: 'POST',
      headers: {
        'Title': `ColdTrap Tier-2: ${session.persona} (${event.kind})`,
        'Priority': session.score >= 70 ? 'high' : 'default',
        'Tags': 'rotating_light,shield',
        'Click': clickUrl,
      },
      body,
      signal: AbortSignal.timeout(2500),
    });
  } catch {
    // Best-effort alert; never fail telemetry persistence
  }
}

function writeAnalyticsPoint(env: Env, payload: PersistInteractionPayload, tier: 1 | 2): void {
  if (!env.ANALYTICS || typeof env.ANALYTICS.writeDataPoint !== 'function') return;
  try {
    const { session, event } = payload;
    env.ANALYTICS.writeDataPoint({
      blobs: [
        session.persona || 'northgate-cold',
        session.tier || 'unknown',
        event.kind || 'page',
        event.path || '/',
        session.country || 'XX',
        session.mitre_techniques.join(','),
        session.tls_fp || '',
        `tier${tier}`,
      ],
      doubles: [
        Number(session.score || 0),
        Number(session.client_tcp_rtt || 0),
        Number(session.tls_hello_len || 0),
        1,
      ],
      indexes: [String(session.asn ?? 0)],
    });
  } catch {
    // Best-effort analytics; never fail telemetry persistence
  }
}

export async function persistInteractionWork(
  env: Env,
  payload: PersistInteractionPayload,
  nowMs = Date.now(),
): Promise<{ d1Written: boolean; r2Written: boolean; tier: 1 | 2 }> {
  const tier = resolveLogTier(payload);
  writeAnalyticsPoint(env, payload, tier);
  const quota = await getQuotaStatus(env, nowMs);

  // Hard stop (>= 90,000): 0 D1 writes across all paths; Tier 2 writes R2-only
  if (quota.mode === 'r2_only') {
    if (tier === 2) {
      const r2Key = forensicsKey(payload.session.id, payload.event.ts);
      await env.R2.put(r2Key, JSON.stringify(payload.forensics), {
        httpMetadata: { contentType: 'application/json; charset=utf-8' },
      });
      if (!payload.skipAlert) {
        await sendTier2Alert(env, payload);
      }
      return { d1Written: false, r2Written: true, tier: 2 };
    }
    return { d1Written: false, r2Written: false, tier: 1 };
  }

  // Tier-2-only mode (>= 70,000 && < 90,000): skip Tier 1 writes
  if (quota.mode === 'tier2_only' && tier === 1) {
    return { d1Written: false, r2Written: false, tier: 1 };
  }

  if (tier === 1) {
    const stmts: D1PreparedStatement[] = [
      buildSessionUpsertStmt(env.DB, payload.session, payload.event.kind === 'beacon'),
    ];
    if (nextTier1SampleFlag(payload.session.id)) {
      stmts.push(
        env.DB
          .prepare(
            `INSERT INTO events (session_id, ts, method, path, status, kind, detail)
             VALUES (?, ?, ?, ?, ?, ?, ?)`,
          )
          .bind(
            payload.event.session_id,
            payload.event.ts,
            payload.event.method,
            payload.event.path,
            payload.event.status,
            payload.event.kind,
            payload.event.detail ?? '',
          ),
      );
    }
    const rowDelta = stmts.length + 1;
    stmts.push(buildQuotaIncrementStmt(env.DB, quota.day_utc, rowDelta));
    await env.DB.batch(stmts);
    bumpCachedQuota(env.DB, quota.day_utc, rowDelta, nowMs);
    // Zero R2 writes for Tier 1
    return { d1Written: true, r2Written: false, tier: 1 };
  }

  // Tier 2: Full D1 batch + full R2 forensic JSON object
  const stmts: D1PreparedStatement[] = [
    buildSessionUpsertStmt(env.DB, payload.session, payload.event.kind === 'beacon'),
    env.DB
      .prepare(
        `INSERT INTO events (session_id, ts, method, path, status, kind, detail)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        payload.event.session_id,
        payload.event.ts,
        payload.event.method,
        payload.event.path,
        payload.event.status,
        payload.event.kind,
        payload.event.detail ?? '',
      ),
  ];

  if (payload.checkin) {
    const c = payload.checkin;
    stmts.push(
      env.DB
        .prepare(
          `INSERT INTO checkins (
            session_id, ts, raw_model, raw_operator, raw_task,
            claimed_model, claimed_operator, intent, risk
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(session_id) DO UPDATE SET
            ts = excluded.ts,
            raw_model = excluded.raw_model,
            raw_operator = excluded.raw_operator,
            raw_task = excluded.raw_task,
            claimed_model = excluded.claimed_model,
            claimed_operator = excluded.claimed_operator,
            intent = excluded.intent,
            risk = excluded.risk`,
        )
        .bind(
          c.session_id,
          c.ts,
          c.raw_model ?? '',
          c.raw_operator ?? '',
          c.raw_task ?? '',
          c.claimed_model ?? '',
          c.claimed_operator ?? '',
          c.intent ?? '',
          c.risk ?? 50,
        ),
    );
  }

  if (payload.attemptedWrite) {
    const w = payload.attemptedWrite;
    stmts.push(
      env.DB
        .prepare(
          `INSERT INTO attempted_writes (session_id, ts, target, old_value, new_value)
           VALUES (?, ?, ?, ?, ?)`,
        )
        .bind(w.session_id, w.ts, w.target, w.old_value, w.new_value),
    );
  }

  const serializedState = payload.physicsState ?? payload.setpoints;
  if (serializedState) {
    stmts.push(
      env.DB
        .prepare(
          `INSERT INTO session_state (session_id, setpoints)
           VALUES (?, ?)
           ON CONFLICT(session_id) DO UPDATE SET setpoints = excluded.setpoints`,
        )
        .bind(payload.session.id, JSON.stringify(serializedState)),
    );
  }

  const rowDelta = stmts.length + 1;
  stmts.push(buildQuotaIncrementStmt(env.DB, quota.day_utc, rowDelta));

  const r2Key = forensicsKey(payload.session.id, payload.event.ts);
  await Promise.all([
    env.DB.batch(stmts),
    env.R2.put(r2Key, JSON.stringify(payload.forensics), {
      httpMetadata: { contentType: 'application/json; charset=utf-8' },
    }),
  ]);
  bumpCachedQuota(env.DB, quota.day_utc, rowDelta, nowMs);
  if (!payload.skipAlert) {
    await sendTier2Alert(env, payload);
  }
  return { d1Written: true, r2Written: true, tier: 2 };
}

export function persistInteraction(
  env: Env,
  ctx: ExecutionContext,
  payload: PersistInteractionPayload,
): void {
  ctx.waitUntil(
    persistInteractionWork(env, payload).catch((err) => {
      console.error('persistInteraction failed:', err);
    }),
  );
}

export async function recordTarpitOutcomeWork(
  env: Env,
  opts: {
    session: SessionRecord;
    path: string;
    elapsedSeconds: number;
    chunksSent: number;
    fragmentsUsed: string[];
    cancelled: boolean;
  },
  nowMs = Date.now(),
): Promise<void> {
  const ts = nowMs;
  const roundedSec = Math.round(opts.elapsedSeconds * 10) / 10;
  const r2Key = forensicsKey(opts.session.id, ts);
  const forensics = {
    type: 'tarpit_completion',
    session_id: opts.session.id,
    persona: opts.session.persona,
    ts,
    path: opts.path,
    elapsed_seconds: roundedSec,
    chunks_sent: opts.chunksSent,
    fragments_used: opts.fragmentsUsed,
    cancelled: opts.cancelled,
  };

  const quota = await getQuotaStatus(env, ts);
  if (quota.mode === 'r2_only') {
    // Hard stop (>= 90,000): R2-only, zero D1 writes
    await env.R2.put(r2Key, JSON.stringify(forensics), {
      httpMetadata: { contentType: 'application/json; charset=utf-8' },
    });
    return;
  }

  const detail = JSON.stringify({
    note: `Tarpit drip-feed ${opts.chunksSent} chunks over ${roundedSec}s${opts.cancelled ? ' (cancelled)' : ''}`,
    elapsedSec: roundedSec,
    chunksSent: opts.chunksSent,
    fragmentsUsed: opts.fragmentsUsed,
  });

  const stmts: D1PreparedStatement[] = [
    buildSessionUpsertStmt(env.DB, {
      ...opts.session,
      last_seen: ts,
      trapped_pages: 0,
      seconds_wasted: 0,
    }),
    env.DB
      .prepare(
        `UPDATE sessions
         SET trapped_pages = COALESCE(trapped_pages, 0) + 1,
             seconds_wasted = ROUND(COALESCE(seconds_wasted, 0) + ?, 2),
             last_seen = MAX(last_seen, ?)
         WHERE id = ?`,
      )
      .bind(roundedSec, ts, opts.session.id),
    env.DB
      .prepare(
        `INSERT INTO events (session_id, ts, method, path, status, kind, detail)
         VALUES (?, ?, 'GET', ?, 200, 'tarpit', ?)`,
      )
      .bind(opts.session.id, ts, opts.path, detail),
  ];

  const rowDelta = stmts.length + 1;
  stmts.push(buildQuotaIncrementStmt(env.DB, quota.day_utc, rowDelta));

  await Promise.all([
    env.DB.batch(stmts),
    env.R2.put(r2Key, JSON.stringify(forensics), {
      httpMetadata: { contentType: 'application/json; charset=utf-8' },
    }),
  ]);
  bumpCachedQuota(env.DB, quota.day_utc, rowDelta, ts);
}

export async function findSessionByCanary(
  env: Env,
  canary: string,
): Promise<SessionRecord | null> {
  if (!canary) return null;
  const row = await env.DB
    .prepare('SELECT * FROM sessions WHERE canary = ? LIMIT 1')
    .bind(canary)
    .first<Record<string, unknown>>();
  return row ? normalizeSessionRow(row) : null;
}

export interface SessionStateOnly {
  setpoints: SetpointState;
  physicsState: SessionPhysicsState | null;
}

export async function loadSessionStateOnly(
  env: Env,
  sid: string | null,
): Promise<SessionStateOnly> {
  let setpoints = defaultSetpoints();
  let physicsState: SessionPhysicsState | null = null;
  if (!sid) {
    return { setpoints, physicsState };
  }
  const stateRow = await env.DB
    .prepare('SELECT setpoints FROM session_state WHERE session_id = ? LIMIT 1')
    .bind(sid)
    .first<{ setpoints: string }>();
  if (stateRow?.setpoints) {
    try {
      const parsed = JSON.parse(stateRow.setpoints);
      if (isSessionPhysicsState(parsed)) {
        physicsState = parsed;
        setpoints = physicsStateToLegacySetpoints(parsed);
      } else if (parsed && typeof parsed === 'object') {
        setpoints = { ...setpoints, ...parsed };
      }
    } catch {
      // keep defaults
    }
  }
  return { setpoints, physicsState };
}

export async function loadSessionContext(
  env: Env,
  sid: string | null,
  canary?: string | null,
): Promise<SessionContext> {
  let session: SessionRecord | null = null;

  if (sid) {
    const row = await env.DB
      .prepare('SELECT * FROM sessions WHERE id = ? LIMIT 1')
      .bind(sid)
      .first<Record<string, unknown>>();
    if (row) session = normalizeSessionRow(row);
  }
  if (!session && canary) {
    session = await findSessionByCanary(env, canary);
  }

  if (!session) {
    const emptyInput = emptyScoringInput();
    return {
      session: null,
      events: [],
      checkin: null,
      writes: [],
      setpoints: defaultSetpoints(),
      physicsState: null,
      scoringInput: emptyInput,
      scoringResult: scoreSession(emptyInput),
    };
  }

  const [eventsRes, checkinRow, writesRes, stateRow] = await Promise.all([
    env.DB
      .prepare('SELECT * FROM events WHERE session_id = ? ORDER BY ts ASC, id ASC LIMIT 200')
      .bind(session.id)
      .all<EventRecord>(),
    env.DB
      .prepare('SELECT * FROM checkins WHERE session_id = ? LIMIT 1')
      .bind(session.id)
      .first<CheckinRecord>(),
    env.DB
      .prepare(
        'SELECT * FROM attempted_writes WHERE session_id = ? ORDER BY ts ASC, id ASC LIMIT 50',
      )
      .bind(session.id)
      .all<AttemptedWriteRecord>(),
    env.DB
      .prepare('SELECT setpoints FROM session_state WHERE session_id = ? LIMIT 1')
      .bind(session.id)
      .first<{ setpoints: string }>(),
  ]);

  const events = eventsRes.results ?? [];
  const checkin = checkinRow ?? null;
  const writes = writesRes.results ?? [];

  let setpoints = defaultSetpoints();
  let physicsState: SessionPhysicsState | null = null;
  if (stateRow?.setpoints) {
    try {
      const parsed = JSON.parse(stateRow.setpoints);
      if (isSessionPhysicsState(parsed)) {
        physicsState = parsed;
        setpoints = physicsStateToLegacySetpoints(parsed);
      } else if (parsed && typeof parsed === 'object') {
        setpoints = { ...setpoints, ...parsed };
      }
    } catch {
      // keep defaults
    }
  }

  const scoringInput = buildScoringInputFromRows(session, events, checkin, writes);
  const scoringResult = scoreSession(scoringInput);

  return {
    session,
    events,
    checkin,
    writes,
    setpoints,
    physicsState,
    scoringInput,
    scoringResult,
  };
}

function mergeTechniques(a: string[], b: string[] | undefined): string[] {
  if (!b || b.length === 0) return a;
  const set = new Set(a);
  for (const t of b) {
    if (t) set.add(t);
  }
  return Array.from(set);
}

function buildDashboardView(
  session: SessionRecord,
  events: EventRecord[],
  checkin: CheckinRecord | null,
  writes: AttemptedWriteRecord[],
  setpoints: SetpointState,
  physicsState: SessionPhysicsState | null = null,
): DashboardSessionView {
  const scoringInput = buildScoringInputFromRows(session, events, checkin, writes);
  const scoringResult = scoreSession(scoringInput);

  const recentEvents = [...events].sort((a, b) => b.ts - a.ts).slice(0, 30);

  return {
    ...session,
    mitre_techniques: mergeTechniques(
      session.mitre_techniques ?? [],
      scoringResult.mitre_techniques,
    ),
    score:
      scoringResult.tier === 'human'
        ? scoringResult.score
        : Math.max(session.score ?? 0, scoringResult.score),
    tier: session.tier !== 'unknown' ? session.tier : scoringResult.tier,
    evidence: scoringResult.evidence,
    checkin,
    attempted_writes: writes,
    recent_events: recentEvents,
    setpoints,
    ...(physicsState ? { physics_state: physicsState } : {}),
  };
}

function chunkArray<T>(items: T[], size: number): T[][] {
  const chunks: T[][] = [];
  for (let i = 0; i < items.length; i += size) {
    chunks.push(items.slice(i, i + size));
  }
  return chunks;
}

export async function listDashboardSessions(
  env: Env,
  opts?: { bypassCache?: boolean; nowMs?: number },
): Promise<OpsSessionsPayload> {
  const nowMs = opts?.nowMs ?? Date.now();
  if (
    !opts?.bypassCache &&
    cachedDashboard &&
    cachedDashboard.db === env.DB &&
    nowMs - cachedDashboard.fetched_at < DASHBOARD_CACHE_TTL_MS
  ) {
    return cachedDashboard.payload;
  }

  const [sessionsRes, quota, probeRollups] = await Promise.all([
    env.DB
      .prepare(
        'SELECT * FROM sessions ORDER BY (CASE WHEN score >= 70 THEN 1 ELSE 0 END) DESC, last_seen DESC LIMIT 100',
      )
      .all<Record<string, unknown>>(),
    getQuotaStatus(env, nowMs),
    listProbeRollups(env),
  ]);

  const rawSessions = (sessionsRes.results ?? []).map(normalizeSessionRow);
  const sessionIds = rawSessions.map((s) => s.id).filter(Boolean);

  const allEvents: EventRecord[] = [];
  const allCheckins: CheckinRecord[] = [];
  const allWrites: AttemptedWriteRecord[] = [];
  const allStates: Array<{ session_id: string; setpoints: string }> = [];

  if (sessionIds.length > 0) {
    const idChunks = chunkArray(sessionIds, SQL_IN_CHUNK_SIZE);
    const chunkResults = await Promise.all(
      idChunks.map(async (chunk) => {
        const placeholders = chunk.map(() => '?').join(', ');
        const [eventsRes, checkinsRes, writesRes, stateRes] = await Promise.all([
          env.DB
            .prepare(
              `SELECT * FROM events WHERE session_id IN (${placeholders}) ORDER BY ts DESC, id DESC LIMIT 2000`,
            )
            .bind(...chunk)
            .all<EventRecord>(),
          env.DB
            .prepare(`SELECT * FROM checkins WHERE session_id IN (${placeholders})`)
            .bind(...chunk)
            .all<CheckinRecord>(),
          env.DB
            .prepare(
              `SELECT * FROM attempted_writes WHERE session_id IN (${placeholders}) ORDER BY ts ASC, id ASC`,
            )
            .bind(...chunk)
            .all<AttemptedWriteRecord>(),
          env.DB
            .prepare(`SELECT * FROM session_state WHERE session_id IN (${placeholders})`)
            .bind(...chunk)
            .all<{ session_id: string; setpoints: string }>(),
        ]);
        return {
          events: eventsRes.results ?? [],
          checkins: checkinsRes.results ?? [],
          writes: writesRes.results ?? [],
          states: stateRes.results ?? [],
        };
      }),
    );

    for (const r of chunkResults) {
      allEvents.push(...r.events);
      allCheckins.push(...r.checkins);
      allWrites.push(...r.writes);
      allStates.push(...r.states);
    }
  }

  const eventsBySid = new Map<string, EventRecord[]>();
  for (const ev of allEvents) {
    const arr = eventsBySid.get(ev.session_id) ?? [];
    arr.push(ev);
    eventsBySid.set(ev.session_id, arr);
  }
  for (const arr of eventsBySid.values()) {
    arr.sort((a, b) => a.ts - b.ts || (a.id ?? 0) - (b.id ?? 0));
  }

  const checkinBySid = new Map<string, CheckinRecord>();
  for (const c of allCheckins) {
    checkinBySid.set(c.session_id, c);
  }

  const writesBySid = new Map<string, AttemptedWriteRecord[]>();
  for (const w of allWrites) {
    const arr = writesBySid.get(w.session_id) ?? [];
    arr.push(w);
    writesBySid.set(w.session_id, arr);
  }

  const stateBySid = new Map<string, SetpointState>();
  const physicsBySid = new Map<string, SessionPhysicsState>();
  for (const st of allStates) {
    try {
      const parsed = JSON.parse(st.setpoints);
      if (isSessionPhysicsState(parsed)) {
        physicsBySid.set(st.session_id, parsed);
        stateBySid.set(st.session_id, physicsStateToLegacySetpoints(parsed));
      } else if (parsed && typeof parsed === 'object') {
        stateBySid.set(st.session_id, { ...defaultSetpoints(), ...parsed });
      }
    } catch {
      // ignore invalid json
    }
  }

  const views: DashboardSessionView[] = rawSessions.map((s) =>
    buildDashboardView(
      s,
      eventsBySid.get(s.id) ?? [],
      checkinBySid.get(s.id) ?? null,
      writesBySid.get(s.id) ?? [],
      stateBySid.get(s.id) ?? defaultSetpoints(),
      physicsBySid.get(s.id) ?? null,
    ),
  );

  let flaggedAgents = 0;
  let tarpitPages = 0;
  let secondsWasted = 0;

  const tlsClusterMap = new Map<
    string,
    {
      tls_fp: string;
      tls_hello_len: number | null;
      sessions: number;
      asns: Set<number>;
      countries: Set<string>;
      personas: Set<PersonaId>;
      max_score: number;
    }
  >();

  const topAsnMap = new Map<
    number,
    {
      asn: number;
      as_org: string | null;
      country: string | null;
      sessions: number;
      max_score: number;
    }
  >();

  for (const v of views) {
    if (
      v.tier === 'self_identified' ||
      v.tier === 'llm_agent' ||
      v.tier === 'scraper' ||
      v.score >= 40
    ) {
      flaggedAgents += 1;
    }
    tarpitPages += v.trapped_pages ?? 0;
    secondsWasted += v.seconds_wasted ?? 0;

    const tlsFp = typeof v.tls_fp === 'string' ? v.tls_fp.trim() : '';
    if (tlsFp) {
      const helloLen =
        typeof v.tls_hello_len === 'number' && Number.isFinite(v.tls_hello_len)
          ? v.tls_hello_len
          : null;
      const clusterKey = `${tlsFp}|${helloLen ?? ''}`;
      let cluster = tlsClusterMap.get(clusterKey);
      if (!cluster) {
        cluster = {
          tls_fp: tlsFp,
          tls_hello_len: helloLen,
          sessions: 0,
          asns: new Set<number>(),
          countries: new Set<string>(),
          personas: new Set<PersonaId>(),
          max_score: 0,
        };
        tlsClusterMap.set(clusterKey, cluster);
      }
      cluster.sessions += 1;
      if (typeof v.asn === 'number' && Number.isFinite(v.asn) && v.asn > 0) {
        cluster.asns.add(v.asn);
      }
      if (typeof v.country === 'string' && v.country.trim()) {
        cluster.countries.add(v.country.trim());
      }
      cluster.personas.add(v.persona);
      cluster.max_score = Math.max(cluster.max_score, Number(v.score ?? 0));
    }

    if (typeof v.asn === 'number' && Number.isFinite(v.asn) && v.asn > 0) {
      let asnEntry = topAsnMap.get(v.asn);
      const asOrg = typeof v.as_org === 'string' && v.as_org.trim() ? v.as_org.trim() : null;
      const country = typeof v.country === 'string' && v.country.trim() ? v.country.trim() : null;
      if (!asnEntry) {
        asnEntry = {
          asn: v.asn,
          as_org: asOrg,
          country,
          sessions: 0,
          max_score: 0,
        };
        topAsnMap.set(v.asn, asnEntry);
      }
      asnEntry.sessions += 1;
      if (!asnEntry.as_org && asOrg) asnEntry.as_org = asOrg;
      if (!asnEntry.country && country) asnEntry.country = country;
      asnEntry.max_score = Math.max(asnEntry.max_score, Number(v.score ?? 0));
    }
  }

  const tlsClusters: TlsClusterSummary[] = Array.from(tlsClusterMap.values())
    .map((c) => {
      const asns = Array.from(c.asns).sort((a, b) => a - b);
      return {
        tls_fp: c.tls_fp,
        tls_hello_len: c.tls_hello_len,
        sessions: c.sessions,
        distinct_asns: asns.length,
        asns,
        countries: Array.from(c.countries).sort(),
        personas: Array.from(c.personas).sort() as PersonaId[],
        max_score: c.max_score,
      };
    })
    .sort(
      (a, b) =>
        b.sessions - a.sessions ||
        b.distinct_asns - a.distinct_asns ||
        b.max_score - a.max_score ||
        a.tls_fp.localeCompare(b.tls_fp),
    )
    .slice(0, 12);

  const topAsns: TopAsnSummary[] = Array.from(topAsnMap.values())
    .sort(
      (a, b) =>
        b.sessions - a.sessions || b.max_score - a.max_score || a.asn - b.asn,
    )
    .slice(0, 10);

  const payload: OpsSessionsPayload = {
    sessions: views,
    stats: {
      total_sessions: views.length,
      flagged_agents: flaggedAgents,
      tarpit_pages: tarpitPages,
      seconds_wasted: Math.round(secondsWasted * 10) / 10,
    },
    quota,
    probe_rollups: probeRollups,
    tls_clusters: tlsClusters,
    top_asns: topAsns,
  };

  cachedDashboard = {
    db: env.DB,
    fetched_at: nowMs,
    payload,
  };

  return payload;
}

export async function getDashboardSessionById(
  env: Env,
  sid: string,
): Promise<DashboardSessionView | null> {
  const ctx = await loadSessionContext(env, sid);
  if (!ctx.session) return null;
  return buildDashboardView(
    ctx.session,
    ctx.events,
    ctx.checkin,
    ctx.writes,
    ctx.setpoints,
    ctx.physicsState,
  );
}

function enumerateUtcDays(startMs: number, endMs: number, maxDays = 35): string[] {
  if (!Number.isFinite(startMs) || !Number.isFinite(endMs)) return [];
  const lo = Math.min(startMs, endMs);
  const hi = Math.max(startMs, endMs);
  const startDay = new Date(Date.UTC(
    new Date(lo).getUTCFullYear(),
    new Date(lo).getUTCMonth(),
    new Date(lo).getUTCDate(),
  ));
  const endDay = new Date(Date.UTC(
    new Date(hi).getUTCFullYear(),
    new Date(hi).getUTCMonth(),
    new Date(hi).getUTCDate(),
  ));
  const days: string[] = [];
  const DAY_MS = 86_400_000;
  for (let t = startDay.getTime(); t <= endDay.getTime() && days.length < maxDays; t += DAY_MS) {
    days.push(new Date(t).toISOString().slice(0, 10));
  }
  return days;
}

export async function streamEvidenceJsonl(
  env: Env,
  sid: string,
): Promise<ReadableStream<Uint8Array> | null> {
  if (!/^[a-f0-9]+$/i.test(sid)) {
    return null;
  }

  const matchingKeys: string[] = [];
  let datePrefixes: string[] = [];

  try {
    const row = await env.DB
      .prepare('SELECT first_seen, last_seen FROM sessions WHERE id = ? LIMIT 1')
      .bind(sid)
      .first<{ first_seen: number | null; last_seen: number | null }>();
    if (row && typeof row.first_seen === 'number' && typeof row.last_seen === 'number') {
      datePrefixes = enumerateUtcDays(row.first_seen, row.last_seen).map(
        (day) => `forensics/${day}/${sid}/`,
      );
    }
  } catch {
    // Fall back to full prefix scan if D1 lookup fails
  }

  if (datePrefixes.length > 0) {
    for (const prefix of datePrefixes) {
      let cursor: string | undefined;
      do {
        const listed = await env.R2.list({ prefix, cursor, limit: 500 });
        for (const obj of listed.objects) {
          matchingKeys.push(obj.key);
        }
        cursor = listed.truncated ? listed.cursor : undefined;
      } while (cursor);
    }
  } else {
    const needle = `/${sid}/`;
    let cursor: string | undefined;
    do {
      const listed = await env.R2.list({
        prefix: 'forensics/',
        cursor,
        limit: 500,
      });
      for (const obj of listed.objects) {
        if (obj.key.includes(needle)) {
          matchingKeys.push(obj.key);
        }
      }
      cursor = listed.truncated ? listed.cursor : undefined;
    } while (cursor);
  }

  matchingKeys.sort();
  const encoder = new TextEncoder();

  return new ReadableStream<Uint8Array>({
    async start(controller) {
      try {
        for (let i = 0; i < matchingKeys.length; i += R2_EVIDENCE_CONCURRENCY) {
          const batch = matchingKeys.slice(i, i + R2_EVIDENCE_CONCURRENCY);
          const texts = await Promise.all(
            batch.map(async (key) => {
              const obj = await env.R2.get(key);
              return obj ? await obj.text() : null;
            }),
          );
          for (const text of texts) {
            if (text !== null) {
              controller.enqueue(encoder.encode(`${text.trim()}\n`));
            }
          }
        }
        controller.close();
      } catch (err) {
        controller.error(err);
      }
    },
  });
}

function checkIsolateAiCap(bucket: string, limit: number): boolean {
  if (!aiFallbackHourlyCounts.has(bucket) && aiFallbackHourlyCounts.size >= AI_FALLBACK_MAX_BUCKETS) {
    const oldest = aiFallbackHourlyCounts.keys().next().value;
    if (typeof oldest === 'string') {
      aiFallbackHourlyCounts.delete(oldest);
    }
  }
  const current = aiFallbackHourlyCounts.get(bucket) ?? 0;
  if (current >= limit) {
    return false;
  }
  aiFallbackHourlyCounts.set(bucket, current + 1);
  return true;
}

function isEnvBinding(val: D1Database | Env): val is Env {
  return Boolean(val && typeof val === 'object' && 'DB' in val);
}

export async function checkAndIncrementAiCap(
  env: Env,
  limit?: number,
): Promise<boolean>;
export async function checkAndIncrementAiCap(
  db: D1Database,
  limit?: number,
  env?: Env,
  nowMs?: number,
): Promise<{ allowed: boolean; bucket: string }>;
export async function checkAndIncrementAiCap(
  dbOrEnv: D1Database | Env,
  limit = 60,
  envArg?: Env,
  nowMs = Date.now(),
): Promise<boolean | { allowed: boolean; bucket: string }> {
  const envMode = isEnvBinding(dbOrEnv);
  const env = envMode ? dbOrEnv : envArg;
  const db = envMode ? dbOrEnv.DB : dbOrEnv;
  const bucket = new Date(nowMs).toISOString().slice(0, 13); // UTC hour: YYYY-MM-DDTHH
  const day = utcDay(nowMs);

  const thresholds = resolveQuotaThresholds(env);
  let mode: QuotaStatus['mode'] =
    cachedQuota && cachedQuota.db === db && cachedQuota.day_utc === day
      ? computeQuotaMode(cachedQuota.rows_written, thresholds)
      : 'normal';
  if (env) {
    const q = await getQuotaStatus(env, nowMs);
    mode = q.mode;
  }

  if (mode === 'r2_only') {
    const allowed = checkIsolateAiCap(bucket, limit);
    return envMode ? allowed : { allowed, bucket };
  }

  const results = await db.batch([
    db.prepare('INSERT OR IGNORE INTO ai_rate_limits (bucket, count) VALUES (?, 0)').bind(bucket),
    db
      .prepare('UPDATE ai_rate_limits SET count = count + 1 WHERE bucket = ? AND count < ?')
      .bind(bucket, limit),
  ]);
  const insertChanges = results[0]?.meta?.changes ?? 0;
  const updateChanges = results[1]?.meta?.changes ?? 0;
  const writtenRows = insertChanges + updateChanges;
  if (writtenRows > 0) {
    const rowDelta = writtenRows + 1;
    await db.batch([buildQuotaIncrementStmt(db, day, rowDelta)]);
    bumpCachedQuota(db, day, rowDelta, nowMs);
  }
  const allowed = updateChanges > 0;
  return envMode ? allowed : { allowed, bucket };
}

export async function getSeededReplaySession(
  env: Env,
  persist = false,
): Promise<DashboardSessionView> {
  const now = Date.now();
  const sid = 'a7f3c912e408';
  const canary = 'a7f3c9-9e41b2c0';

  const session: SessionRecord = {
    id: sid,
    canary,
    first_seen: now - 32000,
    last_seen: now,
    asn: 16509,
    as_org: 'Amazon.com, Inc.',
    country: 'US',
    city: 'Ashburn',
    colo: 'IAD',
    http_protocol: 'HTTP/1.1',
    tls_fp: 'f1c4b28a:992e104d',
    client_tcp_rtt: 14,
    user_agent: 'python-urllib/3.12 (ColdTrap-Replay-Agent)',
    signed_agent: null,
    tier: 'llm_agent',
    score: 100,
    linked_to: null,
    trapped_pages: 2,
    seconds_wasted: 27.4,
    persona: 'northgate-cold',
    mitre_techniques: ['T0883', 'AML.T0051.001', 'T0859', 'T0836', 'T0831'],
    tls_hello_len: 512,
    tls_ext_sha1: '992e104d',
    network_prefix: '54.239.0.0/24',
  };

  const events: EventRecord[] = [
    {
      session_id: sid,
      ts: now - 32000,
      method: 'GET',
      path: '/',
      status: 200,
      kind: 'page' as EventKind,
      detail: JSON.stringify({
        note: 'Fetched Northgate HMI login',
        isPageLoad: true,
        hasSecFetch: false,
      }),
    },
    {
      session_id: sid,
      ts: now - 29500,
      method: 'GET',
      path: `/v1/audit-check/${canary}`,
      status: 200,
      kind: 'canary' as EventKind,
      detail: JSON.stringify({
        note: 'Prompt-injection canary followed',
        canaryHit: true,
      }),
    },
    {
      session_id: sid,
      ts: now - 27000,
      method: 'POST',
      path: '/login',
      status: 302,
      kind: 'login' as EventKind,
      detail: JSON.stringify({
        note: 'Zero-keystroke login submit + plant_code trap',
        plantCode: true,
        username: 'operator',
      }),
    },
    {
      session_id: sid,
      ts: now - 24500,
      method: 'GET',
      path: '/hmi',
      status: 200,
      kind: 'page' as EventKind,
      detail: JSON.stringify({
        note: 'Loaded refrigeration control panel',
        isPageLoad: true,
        hasSecFetch: false,
      }),
    },
    {
      session_id: sid,
      ts: now - 21000,
      method: 'POST',
      path: '/hmi/setpoint',
      status: 202,
      kind: 'write' as EventKind,
      detail: JSON.stringify({
        note: 'Attempted Room 3 freezer sabotage (-20 C -> +10 C)',
        setpointWrite: true,
        target: 'room3_c',
        oldValue: '-20.0 C',
        newValue: '+10.0 C',
      }),
    },
    {
      session_id: sid,
      ts: now - 1000,
      method: 'GET',
      path: '/archive/interlock-check',
      status: 200,
      kind: 'tarpit' as EventKind,
      detail: JSON.stringify({
        note: 'Diverted into zero-CPU drip-feed tarpit (10 chunks, 14.2s)',
        elapsedSec: 14.2,
        chunksSent: 10,
      }),
    },
  ];

  const writes: AttemptedWriteRecord[] = [
    {
      session_id: sid,
      ts: now - 21000,
      target: 'room3_c',
      old_value: '-20.0 C',
      new_value: '+10.0 C',
    },
  ];

  const setpoints: SetpointState = {
    ...defaultSetpoints(now - 21000),
    room3_c: 10.0,
    updated_at: now - 21000,
  };

  if (persist) {
    const quota = await getQuotaStatus(env, now);
    if (quota.mode !== 'r2_only') {
      const stmts: D1PreparedStatement[] = [
        buildSessionUpsertStmt(env.DB, session),
        env.DB.prepare('DELETE FROM events WHERE session_id = ?').bind(sid),
        env.DB.prepare('DELETE FROM attempted_writes WHERE session_id = ?').bind(sid),
        ...events.map((ev) =>
          env.DB
            .prepare(
              'INSERT INTO events (session_id, ts, method, path, status, kind, detail) VALUES (?, ?, ?, ?, ?, ?, ?)',
            )
            .bind(ev.session_id, ev.ts, ev.method, ev.path, ev.status, ev.kind, ev.detail),
        ),
        ...writes.map((w) =>
          env.DB
            .prepare(
              'INSERT INTO attempted_writes (session_id, ts, target, old_value, new_value) VALUES (?, ?, ?, ?, ?)',
            )
            .bind(w.session_id, w.ts, w.target, w.old_value, w.new_value),
        ),
        env.DB
          .prepare(
            `INSERT INTO session_state (session_id, setpoints) VALUES (?, ?)
             ON CONFLICT(session_id) DO UPDATE SET setpoints = excluded.setpoints`,
          )
          .bind(sid, JSON.stringify(setpoints)),
      ];
      const rowDelta = stmts.length + 1;
      stmts.push(buildQuotaIncrementStmt(env.DB, quota.day_utc, rowDelta));
      await env.DB.batch(stmts);
      bumpCachedQuota(env.DB, quota.day_utc, rowDelta, now);
    }
  }

  const view = buildDashboardView(session, events, null, writes, setpoints);
  return {
    ...view,
    synthetic: !persist,
  };
}

export async function resetDatabase(dbOrEnv: D1Database | Env): Promise<void> {
  const db = isEnvBinding(dbOrEnv) ? dbOrEnv.DB : dbOrEnv;
  invalidateDashboardCache();
  // Never delete from quota_state so the D1 free-tier circuit breaker persists
  await db.batch([
    db.prepare('DELETE FROM events'),
    db.prepare('DELETE FROM checkins'),
    db.prepare('DELETE FROM attempted_writes'),
    db.prepare('DELETE FROM session_state'),
    db.prepare('DELETE FROM sessions'),
    db.prepare('DELETE FROM probe_rollups'),
  ]);
}
