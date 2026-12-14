import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../src/index';
import { summarizeTier2Session } from '../src/ai';
import { handleScheduled, formatDailyDigest } from '../src/cron';
import { ColdTrapLiveHub, broadcastLiveHit, type LiveHitFrame } from '../src/live_hub';
import {
  getQuotaStatus,
  invalidateDashboardCache,
  invalidateQuotaCacheForTests,
  listDashboardSessions,
  resetDatabase,
  resetStoreCachesForTests,
  resolveQuotaThresholds,
  sendTier2Alert,
  updateSessionAiSummary,
} from '../src/store';
import type { Env, EventRecord, SessionRecord } from '../src/types';

function makeSession(id: string, overrides: Partial<SessionRecord> = {}): SessionRecord {
  const now = Date.now();
  return {
    id,
    canary: `ct-${id}`,
    first_seen: now - 5_000,
    last_seen: now,
    asn: 16509,
    as_org: 'Amazon.com, Inc.',
    country: 'US',
    city: 'Ashburn',
    colo: 'IAD',
    http_protocol: 'HTTP/2',
    tls_fp: 'TLSv1.3:AEAD-AES128-GCM-SHA256',
    client_tcp_rtt: 14,
    user_agent: 'python-httpx/0.27.0',
    signed_agent: null,
    tier: 'llm_agent',
    score: 92,
    linked_to: null,
    trapped_pages: 3,
    seconds_wasted: 12.4,
    persona: 'northgate-cold',
    mitre_techniques: ['T0883', 'T0836', 'AML.T0051.001'],
    tls_hello_len: 512,
    tls_ext_sha1: 'abc123',
    network_prefix: '54.239.28.0/24',
    ai_summary: null,
    ...overrides,
  };
}

interface MockD1State {
  sessions: Map<string, Record<string, unknown>>;
  events: Array<Record<string, unknown>>;
  checkins: Map<string, Record<string, unknown>>;
  attemptedWrites: Array<Record<string, unknown>>;
  sessionState: Map<string, Record<string, unknown>>;
  probeRollups: Array<{ hour_utc: string; persona: string; path_class: string; asn: number; hits: number }>;
  quotaState: Map<string, number>;
  readCount: number;
  writeCount: number;
}

function createV22MockEnv(envOverrides: Partial<Env> = {}) {
  const state: MockD1State = {
    sessions: new Map(),
    events: [],
    checkins: new Map(),
    attemptedWrites: [],
    sessionState: new Map(),
    probeRollups: [],
    quotaState: new Map(),
    readCount: 0,
    writeCount: 0,
  };

  const r2Store = new Map<string, { body: string; opts?: unknown }>();

  const runSql = (sql: string, params: unknown[]) => {
    const q = sql.replace(/\s+/g, ' ').trim();

    // SELECTs
    if (/^SELECT/i.test(q)) {
      state.readCount += 1;

      if (/FROM quota_state WHERE day_utc = \?/i.test(q)) {
        const day = String(params[0] ?? '');
        const rows = state.quotaState.get(day);
        return { first: rows !== undefined ? { rows_written: rows } : null, results: rows !== undefined ? [{ rows_written: rows }] : [] };
      }

      if (/SUM\(hits\)/i.test(q) && /FROM probe_rollups WHERE hour_utc LIKE \?/i.test(q)) {
        const prefix = String(params[0] ?? '').replace(/%$/, '');
        const total = state.probeRollups
          .filter((r) => r.hour_utc.startsWith(prefix))
          .reduce((sum, r) => sum + r.hits, 0);
        return { first: { total_hits: total }, results: [{ total_hits: total }] };
      }

      if (/FROM probe_rollups/i.test(q)) {
        return { first: state.probeRollups[0] ?? null, results: [...state.probeRollups] };
      }

      if (/FROM sessions WHERE last_seen >= \? AND last_seen < \?/i.test(q)) {
        const startMs = Number(params[0] ?? 0);
        const endMs = Number(params[1] ?? Number.MAX_SAFE_INTEGER);
        const rows = Array.from(state.sessions.values()).filter((s) => {
          const ls = Number(s.last_seen ?? 0);
          return ls >= startMs && ls < endMs;
        });
        return { first: rows[0] ?? null, results: rows };
      }

      if (/FROM sessions/i.test(q)) {
        const rows = Array.from(state.sessions.values()).sort(
          (a, b) => Number(b.last_seen ?? 0) - Number(a.last_seen ?? 0),
        );
        return { first: rows[0] ?? null, results: rows };
      }

      if (/FROM events/i.test(q)) {
        const rows = [...state.events];
        return { first: rows[0] ?? null, results: rows };
      }

      if (/FROM checkins/i.test(q)) {
        const rows = Array.from(state.checkins.values());
        return { first: rows[0] ?? null, results: rows };
      }

      if (/FROM attempted_writes/i.test(q)) {
        const rows = [...state.attemptedWrites];
        return { first: rows[0] ?? null, results: rows };
      }

      if (/FROM session_state/i.test(q)) {
        const rows = Array.from(state.sessionState.values());
        return { first: rows[0] ?? null, results: rows };
      }

      return { first: null, results: [] };
    }

    // Writes (INSERT / UPDATE / DELETE)
    state.writeCount += 1;

    if (/INSERT INTO quota_state/i.test(q)) {
      const day = String(params[0] ?? '');
      const delta = Number(params[1] ?? 0);
      state.quotaState.set(day, (state.quotaState.get(day) ?? 0) + delta);
      return { changes: 1 };
    }

    if (/INSERT OR IGNORE INTO ai_rate_limits/i.test(q)) {
      return { changes: 1 };
    }

    if (/UPDATE ai_rate_limits SET count = count \+ 1/i.test(q)) {
      return { changes: 1 };
    }

    if (/UPDATE sessions SET ai_summary = \? WHERE id = \?/i.test(q)) {
      const summary = String(params[0] ?? '');
      const id = String(params[1] ?? '');
      const existing = state.sessions.get(id);
      if (existing) {
        existing.ai_summary = summary;
        return { changes: 1 };
      }
      return { changes: 0 };
    }

    if (/DELETE FROM events WHERE ts < \? OR session_id IN \(SELECT id FROM sessions WHERE last_seen < \?\)/i.test(q)) {
      const cutoffTs = Number(params[0] ?? 0);
      const cutoffSession = Number(params[1] ?? 0);
      const expiredSessionIds = new Set(
        Array.from(state.sessions.values())
          .filter((s) => Number(s.last_seen ?? 0) < cutoffSession)
          .map((s) => String(s.id)),
      );
      const before = state.events.length;
      state.events = state.events.filter(
        (ev) => Number(ev.ts ?? 0) >= cutoffTs && !expiredSessionIds.has(String(ev.session_id)),
      );
      return { changes: before - state.events.length };
    }

    if (/DELETE FROM checkins WHERE session_id IN/i.test(q)) {
      const cutoff = Number(params[0] ?? 0);
      let removed = 0;
      for (const [sid, s] of state.sessions.entries()) {
        if (Number(s.last_seen ?? 0) < cutoff && state.checkins.delete(sid)) removed += 1;
      }
      return { changes: removed };
    }

    if (/DELETE FROM attempted_writes WHERE session_id IN/i.test(q)) {
      const cutoff = Number(params[0] ?? 0);
      const expired = new Set(
        Array.from(state.sessions.values())
          .filter((s) => Number(s.last_seen ?? 0) < cutoff)
          .map((s) => String(s.id)),
      );
      const before = state.attemptedWrites.length;
      state.attemptedWrites = state.attemptedWrites.filter((w) => !expired.has(String(w.session_id)));
      return { changes: before - state.attemptedWrites.length };
    }

    if (/DELETE FROM session_state WHERE session_id IN/i.test(q)) {
      const cutoff = Number(params[0] ?? 0);
      let removed = 0;
      for (const [sid, s] of state.sessions.entries()) {
        if (Number(s.last_seen ?? 0) < cutoff && state.sessionState.delete(sid)) removed += 1;
      }
      return { changes: removed };
    }

    if (/DELETE FROM sessions WHERE last_seen < \?/i.test(q)) {
      const cutoff = Number(params[0] ?? 0);
      let removed = 0;
      for (const [sid, s] of state.sessions.entries()) {
        if (Number(s.last_seen ?? 0) < cutoff) {
          state.sessions.delete(sid);
          removed += 1;
        }
      }
      return { changes: removed };
    }

    if (/DELETE FROM sessions$/i.test(q)) {
      const count = state.sessions.size;
      state.sessions.clear();
      return { changes: count };
    }
    if (/DELETE FROM events$/i.test(q)) {
      const count = state.events.length;
      state.events = [];
      return { changes: count };
    }
    if (/DELETE FROM checkins$/i.test(q)) {
      const count = state.checkins.size;
      state.checkins.clear();
      return { changes: count };
    }
    if (/DELETE FROM attempted_writes$/i.test(q)) {
      const count = state.attemptedWrites.length;
      state.attemptedWrites = [];
      return { changes: count };
    }
    if (/DELETE FROM session_state$/i.test(q)) {
      const count = state.sessionState.size;
      state.sessionState.clear();
      return { changes: count };
    }

    return { changes: 0 };
  };

  const makeStmt = (sql: string, params: unknown[] = []) => ({
    sql,
    params,
    bind(...args: unknown[]) {
      return makeStmt(sql, args);
    },
    async first<T = unknown>() {
      return (runSql(sql, params).first ?? null) as T | null;
    },
    async all<T = unknown>() {
      return { results: (runSql(sql, params).results ?? []) as T[] };
    },
    async run() {
      const res = runSql(sql, params);
      return { success: true, meta: { changes: res.changes ?? 0 } };
    },
  });

  const db = {
    prepare(sql: string) {
      return makeStmt(sql);
    },
    async batch(stmts: Array<{ run: () => Promise<unknown> }>) {
      const out = [];
      for (const st of stmts) out.push(await st.run());
      return out;
    },
  } as unknown as D1Database;

  const r2 = {
    async put(key: string, value: string | ArrayBuffer | Uint8Array, opts?: unknown) {
      const body = typeof value === 'string' ? value : new TextDecoder().decode(value as ArrayBuffer);
      r2Store.set(key, { body, opts });
    },
    async get(key: string) {
      const item = r2Store.get(key);
      if (!item) return null;
      return {
        text: async () => item.body,
      };
    },
    async list() {
      return { objects: Array.from(r2Store.keys()).map((key) => ({ key })), truncated: false };
    },
  } as unknown as R2Bucket;

  const kv = {
    async get() {
      return null;
    },
    async put() {},
  } as unknown as KVNamespace;

  const env: Env = {
    ASSETS: { fetch: async () => new Response('ok', { status: 200 }) } as unknown as Fetcher,
    AI: undefined as unknown as Ai,
    KV: kv,
    DB: db,
    R2: r2,
    OPS_PATH: 'ops-7f3k2q',
    CANARY_SECRET: 'test-secret',
    DEMO_KEY: 'test-demo',
    DEFAULT_PERSONA: 'northgate-cold',
    ...envOverrides,
  };

  const ctx = {
    waitUntil() {},
    passThroughOnException() {},
  } as unknown as ExecutionContext;

  return { env, ctx, state, r2Store };
}

test('Configurable D1 circuit breaker thresholds & /api/sessions 5s isolate cache with invalidation (core-db)', async () => {
  resetStoreCachesForTests();

  // Default Free-tier thresholds
  const freeThresholds = resolveQuotaThresholds({});
  assert.deepEqual(freeThresholds, {
    tier2Threshold: 70_000,
    r2OnlyThreshold: 90_000,
    dailyLimit: 100_000,
  });

  // Paid-tier thresholds via Env
  const { env, state } = createV22MockEnv({
    D1_TIER2_ONLY_THRESHOLD: '700000',
    D1_R2_ONLY_THRESHOLD: '900000',
    D1_DAILY_LIMIT: '1000000',
  });

  const paidThresholds = resolveQuotaThresholds(env);
  assert.deepEqual(paidThresholds, {
    tier2Threshold: 700_000,
    r2OnlyThreshold: 900_000,
    dailyLimit: 1_000_000,
  });

  const nowMs = Date.UTC(2026, 11, 14, 12, 0, 0);
  const todayUtc = '2026-12-14';

  // At 120,000 rows: normal under Paid budget (would have been r2_only under Free budget!)
  state.quotaState.set(todayUtc, 120_000);
  invalidateQuotaCacheForTests();
  const qNormal = await getQuotaStatus(env, nowMs);
  assert.equal(qNormal.mode, 'normal');
  assert.equal(qNormal.tier2Threshold, 700_000);
  assert.equal(qNormal.r2OnlyThreshold, 900_000);
  assert.equal(qNormal.dailyLimit, 1_000_000);

  // At 750,000 rows: tier2_only
  state.quotaState.set(todayUtc, 750_000);
  invalidateQuotaCacheForTests();
  const qTier2 = await getQuotaStatus(env, nowMs);
  assert.equal(qTier2.mode, 'tier2_only');

  // At 910,000 rows: r2_only
  state.quotaState.set(todayUtc, 910_000);
  invalidateQuotaCacheForTests();
  const qR2Only = await getQuotaStatus(env, nowMs);
  assert.equal(qR2Only.mode, 'r2_only');

  // Seed one session and test 5s isolate cache on listDashboardSessions
  state.quotaState.set(todayUtc, 50_000);
  invalidateQuotaCacheForTests();
  invalidateDashboardCache();
  state.sessions.set('s-cache-1', {
    ...makeSession('s-cache-1'),
    mitre_techniques: JSON.stringify(['T0883', 'T0836']),
  });

  state.readCount = 0;
  const first = await listDashboardSessions(env, { nowMs });
  assert.equal(first.sessions.length, 1);
  assert.equal(first.quota.dailyLimit, 1_000_000);
  assert.equal(first.quota.tier2Threshold, 700_000);
  assert.equal(first.quota.r2OnlyThreshold, 900_000);
  const readsAfterFirst = state.readCount;
  assert.ok(readsAfterFirst > 0, 'First call must query D1');

  // Within 5s TTL (2s later): served from isolate memory with 0 D1 reads
  const second = await listDashboardSessions(env, { nowMs: nowMs + 2_000 });
  assert.equal(state.readCount, readsAfterFirst, 'Cached /api/sessions call within 5s must perform 0 D1 reads');
  assert.equal(second.sessions.length, 1);

  // updateSessionAiSummary updates DB and invalidates dashboard cache
  const updated = await updateSessionAiSummary(env, 's-cache-1', 'Summary: attempted Room 3 sabotage', nowMs + 2_500);
  assert.equal(updated, true);
  const afterSummary = await listDashboardSessions(env, { nowMs: nowMs + 2_600 });
  assert.ok(state.readCount > readsAfterFirst, 'updateSessionAiSummary must invalidate dashboard cache');
  assert.equal(afterSummary.sessions[0].ai_summary, 'Summary: attempted Room 3 sabotage');

  // resetDatabase invalidates dashboard cache
  const readsBeforeReset = state.readCount;
  await resetDatabase(env);
  const afterReset = await listDashboardSessions(env, { nowMs: nowMs + 3_000 });
  assert.ok(state.readCount > readsBeforeReset, 'resetDatabase must invalidate dashboard cache');
  assert.equal(afterReset.sessions.length, 0);

  // sendTier2Alert includes ai_summary when ALERT_WEBHOOK_URL is configured
  const webhookCalls: Array<{ url: string; body: string }> = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    webhookCalls.push({ url: String(input), body: String(init?.body ?? '') });
    return new Response('ok', { status: 200 });
  }) as typeof fetch;

  try {
    const alertEnv: Env = { ...env, ALERT_WEBHOOK_URL: 'https://ntfy.example.test/coldtrap' };
    await sendTier2Alert(
      alertEnv,
      {
        session: makeSession('s-alert-1'),
        event: {
          session_id: 's-alert-1',
          ts: nowMs,
          method: 'POST',
          path: '/hmi/setpoint',
          status: 202,
          kind: 'write',
          detail: '{}',
        },
        forensics: { tier: 2 },
      },
      'Agent targeted room3_c setpoint on northgate-cold.',
    );
    assert.equal(webhookCalls.length, 1);
    assert.ok(webhookCalls[0].body.includes('Summary: Agent targeted room3_c setpoint on northgate-cold.'));
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('summarizeTier2Session deterministic fallback & length clamping (cron-ai)', async () => {
  resetStoreCachesForTests();
  const { env } = createV22MockEnv();
  const session = makeSession('s-ai-1', {
    persona: 'water-wtp',
    tier: 'llm_agent',
    score: 95,
    asn: 14061,
    mitre_techniques: ['T0883', 'T0836', 'AML.T0051.001'],
  });
  const events: EventRecord[] = [
    {
      session_id: 's-ai-1',
      ts: Date.now() - 2000,
      method: 'POST',
      path: '/login.html',
      status: 302,
      kind: 'login',
      detail: '{}',
    },
    {
      session_id: 's-ai-1',
      ts: Date.now() - 1000,
      method: 'POST',
      path: '/api/tags/write',
      status: 202,
      kind: 'write',
      detail: '{}',
    },
  ];

  // 1. Missing env.AI -> deterministic fallback <= 240 chars
  const fallbackNoAi = await summarizeTier2Session(env, session, events);
  assert.ok(fallbackNoAi.length > 0 && fallbackNoAi.length <= 240);
  assert.ok(fallbackNoAi.includes('water-wtp'));
  assert.ok(fallbackNoAi.includes('95'));
  assert.ok(fallbackNoAi.includes('T0883'));
  assert.ok(fallbackNoAi.includes('/api/tags/write'));

  // 2. Throwing env.AI -> deterministic fallback, never throws
  const throwingAiEnv: Env = {
    ...env,
    AI: {
      run: async () => {
        throw new Error('Workers AI 503');
      },
    } as unknown as Ai,
  };
  const fallbackThrow = await summarizeTier2Session(throwingAiEnv, session, events);
  assert.equal(fallbackThrow, fallbackNoAi);

  // 3. Long AI output -> clamped to <= 240 chars
  const longAiEnv: Env = {
    ...env,
    AI: {
      run: async () => ({
        response: 'A'.repeat(350),
      }),
    } as unknown as Ai,
  };
  const clamped = await summarizeTier2Session(longAiEnv, session, events);
  assert.ok(clamped.length <= 240, `Expected summary <= 240 chars, got ${clamped.length}`);
  assert.ok(clamped.endsWith('…'));
});

test('handleScheduled archives TLP:CLEAR feed to R2, purges >30d D1 rows, and sends ntfy digest (cron-ai)', async () => {
  const { env, ctx, state, r2Store } = createV22MockEnv({
    ALERT_WEBHOOK_URL: 'https://ntfy.example.test/coldtrap-digest',
  });

  // Scheduled run at 2026-12-14T00:05:00Z -> yesterday is 2026-12-13
  const scheduledTime = Date.UTC(2026, 11, 14, 0, 5, 0);
  const yesterdayMidday = Date.UTC(2026, 11, 13, 12, 0, 0);
  const expiredTs = scheduledTime - 35 * 86_400_000;

  // Yesterday's active session (should be counted & retained)
  state.sessions.set('s-yesterday', {
    ...makeSession('s-yesterday', {
      persona: 'bms-hvac',
      tier: 'llm_agent',
      score: 88,
      asn: 16509,
      as_org: 'Amazon',
      first_seen: yesterdayMidday - 5000,
      last_seen: yesterdayMidday,
      network_prefix: '54.239.28.0/24',
    }),
    mitre_techniques: JSON.stringify(['T0883', 'T0836']),
  });
  state.events.push({
    id: 1,
    session_id: 's-yesterday',
    ts: yesterdayMidday,
    method: 'POST',
    path: '/app/write',
    status: 202,
    kind: 'write',
    detail: '{}',
  });

  // Expired session (>30 days old, should be purged along with its events/checkins/writes/state)
  state.sessions.set('s-expired', {
    ...makeSession('s-expired', {
      persona: 'northgate-cold',
      tier: 'scraper',
      score: 40,
      first_seen: expiredTs - 1000,
      last_seen: expiredTs,
    }),
    mitre_techniques: JSON.stringify(['T0883']),
  });
  state.events.push({
    id: 2,
    session_id: 's-expired',
    ts: expiredTs,
    method: 'GET',
    path: '/login',
    status: 200,
    kind: 'page',
    detail: '{}',
  });
  state.checkins.set('s-expired', { session_id: 's-expired', ts: expiredTs });
  state.attemptedWrites.push({ id: 1, session_id: 's-expired', ts: expiredTs });
  state.sessionState.set('s-expired', { session_id: 's-expired', setpoints: '{}' });

  // Yesterday's probe_rollups & quota_state
  state.probeRollups.push({
    hour_utc: '2026-12-13T15:00:00Z',
    persona: 'northgate-cold',
    path_class: 'wp_login',
    asn: 16509,
    hits: 42,
  });
  state.quotaState.set('2026-12-13', 12_345);

  const webhookPosts: Array<{ url: string; headers: Record<string, string>; body: string }> = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const hdrs: Record<string, string> = {};
    if (init?.headers && typeof init.headers === 'object') {
      for (const [k, v] of Object.entries(init.headers as Record<string, string>)) {
        hdrs[k] = v;
      }
    }
    webhookPosts.push({ url: String(input), headers: hdrs, body: String(init?.body ?? '') });
    return new Response('ok', { status: 200 });
  }) as typeof fetch;

  try {
    await handleScheduled(
      { cron: '5 0 * * *', scheduledTime, noRetry() {} } as ScheduledController,
      env,
      ctx,
    );
  } finally {
    globalThis.fetch = originalFetch;
  }

  // 1. R2 daily TLP:CLEAR archive written at feeds/2026-12-13.jsonl
  const archived = r2Store.get('feeds/2026-12-13.jsonl');
  assert.ok(archived, 'handleScheduled must archive feeds/2026-12-13.jsonl to R2');
  assert.ok(!archived.body.includes('54.239.28.42'), 'Archived feed must never contain raw IPs');

  // 2. 30-day retention enforced on D1 while preserving recent session & rollups/quota
  assert.equal(state.sessions.has('s-expired'), false, 'Expired session (>30d) must be purged');
  assert.equal(state.sessions.has('s-yesterday'), true, 'Recent session must be retained');
  assert.equal(state.events.some((e) => e.session_id === 's-expired'), false, 'Expired events must be purged');
  assert.equal(state.events.some((e) => e.session_id === 's-yesterday'), true, 'Recent events must be retained');
  assert.equal(state.checkins.has('s-expired'), false);
  assert.equal(state.attemptedWrites.length, 0);
  assert.equal(state.sessionState.has('s-expired'), false);
  assert.equal(state.probeRollups.length, 1, 'probe_rollups must be preserved');
  assert.equal(state.quotaState.get('2026-12-13'), 12_345, 'quota_state must be preserved');

  // 3. Daily digest posted to ALERT_WEBHOOK_URL
  assert.equal(webhookPosts.length, 1);
  assert.equal(webhookPosts[0].headers.Title, 'ColdTrap Daily Digest (2026-12-13)');
  assert.equal(webhookPosts[0].headers.Tags, 'chart_with_upwards_trend,shield');
  assert.ok(webhookPosts[0].headers.Click.includes('/ops-7f3k2q/'));
  assert.ok(webhookPosts[0].body.includes('Sessions: 1 total | Flagged agents: 1'));
  assert.ok(webhookPosts[0].body.includes('Tier-0 Probes: 42 | D1 Rows Written: 12345'));
  assert.ok(webhookPosts[0].body.includes('Feed Archive: feeds/2026-12-13.jsonl'));
  assert.ok(webhookPosts[0].body.includes('30d Retention Purged: 1 sessions, 1 events'));

  // Sanity check formatDailyDigest directly
  const formatted = formatDailyDigest({
    dateUtc: '2026-12-13',
    totalSessions: 0,
    flaggedAgents: 0,
    byPersona: {},
    byTier: {},
    topAsns: [],
    topMitre: [],
    probeRollupsTotal: 0,
    quotaRowsWritten: 0,
    feedArchiveKey: null,
    feedEntriesCount: 0,
    purgedSessions: 0,
    purgedEvents: 0,
  });
  assert.ok(formatted.includes('Feed Archive: skipped'));
});

test('ColdTrapLiveHub WebSocket broadcast, ping/pong, and /api/live Access gating (realtime-do)', async () => {
  // 1. Unit-test ColdTrapLiveHub broadcast, dead-socket cleanup, 426 check, and ping/pong
  const sentA: string[] = [];
  const sentB: string[] = [];
  let closedDead = false;

  const mockWsA = {
    send(msg: string) {
      sentA.push(msg);
    },
    close() {},
  } as unknown as WebSocket;

  const mockWsDead = {
    send() {
      throw new Error('broken pipe');
    },
    close() {
      closedDead = true;
    },
  } as unknown as WebSocket;

  const mockWsB = {
    send(msg: string) {
      sentB.push(msg);
    },
    close() {},
  } as unknown as WebSocket;

  const mockSockets = [mockWsA, mockWsDead, mockWsB];
  const mockDoState = {
    getWebSockets: () => mockSockets,
    acceptWebSocket: () => {},
  } as unknown as DurableObjectState;

  const { env, ctx, state } = createV22MockEnv();
  const hub = new ColdTrapLiveHub(mockDoState, env);

  // Non-upgrade GET /ws -> 426
  const noUpgradeRes = await hub.fetch(new Request('https://live-hub.internal/ws', { method: 'GET' }));
  assert.equal(noUpgradeRes.status, 426);

  // POST /broadcast fans out to live sockets and closes dead socket with 0 D1 reads
  state.readCount = 0;
  const frame: LiveHitFrame = {
    type: 'hit',
    persona: 'northgate-cold',
    sessionId: 'abc123',
    tier: 'llm_agent',
    score: 94,
    eventKind: 'write',
    path: '/hmi/setpoint',
    mitre: ['T0836'],
    aiSummary: 'Agent attempted Room 3 setpoint change.',
    ts: Date.now(),
  };
  const bcastRes = await hub.fetch(
    new Request('https://live-hub.internal/broadcast', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(frame),
    }),
  );
  assert.equal(bcastRes.status, 200);
  const bcastJson = (await bcastRes.json()) as { ok: boolean; delivered: number };
  assert.equal(bcastJson.ok, true);
  assert.equal(bcastJson.delivered, 2);
  assert.equal(closedDead, true, 'Dead socket must be closed on send failure');
  assert.equal(sentA.length, 1);
  assert.equal(sentB.length, 1);
  assert.equal(JSON.parse(sentA[0]).sessionId, 'abc123');
  assert.equal(JSON.parse(sentA[0]).aiSummary, 'Agent attempted Room 3 setpoint change.');
  assert.equal(state.readCount, 0, 'ColdTrapLiveHub broadcast must perform 0 D1 reads');

  // webSocketMessage ping/pong with 0 D1 reads
  await hub.webSocketMessage(mockWsA, 'ping');
  await hub.webSocketMessage(mockWsB, JSON.stringify({ type: 'ping' }));
  assert.equal(JSON.parse(sentA[1]).type, 'pong');
  assert.equal(JSON.parse(sentB[1]).type, 'pong');
  assert.equal(state.readCount, 0, 'ColdTrapLiveHub ping/pong must perform 0 D1 reads');

  // 2. /<OPS_PATH>/api/live Access gating & LIVE_HUB forwarding in src/index.ts
  const forwardedRequests: Array<{ url: string; upgrade: string | null }> = [];
  const mockLiveHubNs = {
    idFromName: (name: string) => ({ toString: () => name }) as unknown as DurableObjectId,
    get: () =>
      ({
        fetch: async (req: Request) => {
          forwardedRequests.push({ url: req.url, upgrade: req.headers.get('Upgrade') });
          return new Response('upgraded-mock', { status: 200 });
        },
      }) as unknown as DurableObjectStub,
  } as unknown as DurableObjectNamespace;

  // 2a. Access configured + missing JWT -> 401 before touching LIVE_HUB
  const gatedEnv: Env = {
    ...env,
    LIVE_HUB: mockLiveHubNs,
    ACCESS_TEAM_DOMAIN: 'https://test-team.cloudflareaccess.com',
    ACCESS_AUD: 'test-aud-tag',
  };
  const unauthRes = await worker.fetch(
    new Request('https://coldtrap.example.com/ops-7f3k2q/api/live', {
      headers: { Upgrade: 'websocket' },
    }),
    gatedEnv,
    ctx,
  );
  assert.equal(unauthRes.status, 401, '/api/live must be gated by Cloudflare Access (401 without JWT)');
  assert.equal(forwardedRequests.length, 0);

  // 2b. Access bypassed (local dev) + missing LIVE_HUB -> 503
  const noHubRes = await worker.fetch(
    new Request('https://coldtrap.example.com/ops-7f3k2q/api/live', {
      headers: { Upgrade: 'websocket' },
    }),
    env,
    ctx,
  );
  assert.equal(noHubRes.status, 503);

  // 2c. Access bypassed + LIVE_HUB present + no Upgrade header -> 426
  const withHubEnv: Env = { ...env, LIVE_HUB: mockLiveHubNs };
  const missingUpgradeRes = await worker.fetch(
    new Request('https://coldtrap.example.com/ops-7f3k2q/api/live'),
    withHubEnv,
    ctx,
  );
  assert.equal(missingUpgradeRes.status, 426);

  // 2d. Access bypassed + LIVE_HUB present + Upgrade: websocket -> forwarded to /ws
  const wsForwardRes = await worker.fetch(
    new Request('https://coldtrap.example.com/ops-7f3k2q/api/live', {
      headers: { Upgrade: 'websocket' },
    }),
    withHubEnv,
    ctx,
  );
  assert.equal(wsForwardRes.status, 200);
  assert.equal(forwardedRequests.length, 1);
  assert.ok(forwardedRequests[0].url.endsWith('/ws'));
  assert.equal(forwardedRequests[0].upgrade, 'websocket');

  // 3. broadcastLiveHit helper posts to /broadcast and is safe no-op without LIVE_HUB
  await broadcastLiveHit(env, frame); // no-op
  let broadcastUrl = '';
  const broadcastEnv: Env = {
    ...env,
    LIVE_HUB: {
      idFromName: (name: string) => ({ toString: () => name }) as unknown as DurableObjectId,
      get: () =>
        ({
          fetch: async (url: string) => {
            broadcastUrl = url;
            return new Response(JSON.stringify({ ok: true, delivered: 1 }), { status: 200 });
          },
        }) as unknown as DurableObjectStub,
    } as unknown as DurableObjectNamespace,
  };
  await broadcastLiveHit(broadcastEnv, frame);
  assert.ok(broadcastUrl.endsWith('/broadcast'));
});
