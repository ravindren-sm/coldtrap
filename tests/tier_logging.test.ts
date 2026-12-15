import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../src/index';
import { classifyCheckin, runAgentBrain } from '../src/ai';
import { getPersonaById } from '../src/personas/registry';
import {
  checkAndIncrementAiCap,
  flushProbeRollups,
  getQuotaStatus,
  invalidateQuotaCacheForTests,
  listProbeRollups,
  persistInteraction,
  recordTarpitOutcomeWork,
  resetDatabase,
} from '../src/store';
import { serveTarpit } from '../src/tarpit';
import type { Env, SessionRecord } from '../src/types';

interface TierMockTracker {
  dbWriteCount: number;
  eventsInsertCount: number;
  sessionsUpsertCount: number;
  probeRollupsUpsertCount: number;
  quotaDeletesAttempted: number;
  r2PutKeys: string[];
  r2Store: Map<string, string>;
  r2GetCount: number;
  kvPutCount: number;
  quotaState: Map<string, number>;
  probeRollups: Map<string, { hour_utc: string; persona: string; path_class: string; asn: number; hits: number }>;
  sessions: Map<string, Record<string, unknown>>;
  events: Array<Record<string, unknown>>;
  aiRateLimits: Map<string, number>;
  resetCounters: () => void;
}

function isWriteSql(sql: string): boolean {
  const upper = sql.trim().toUpperCase();
  return (
    upper.startsWith('INSERT') ||
    upper.startsWith('UPDATE') ||
    upper.startsWith('DELETE') ||
    upper.startsWith('REPLACE')
  );
}

function createTierMockEnv(overrides: Partial<Env> = {}): {
  env: Env;
  tracker: TierMockTracker;
  ctx: ExecutionContext;
  flushWaitUntil: () => Promise<void>;
} {
  const tracker: TierMockTracker = {
    dbWriteCount: 0,
    eventsInsertCount: 0,
    sessionsUpsertCount: 0,
    probeRollupsUpsertCount: 0,
    quotaDeletesAttempted: 0,
    r2PutKeys: [],
    r2Store: new Map(),
    r2GetCount: 0,
    kvPutCount: 0,
    quotaState: new Map(),
    probeRollups: new Map(),
    sessions: new Map(),
    events: [],
    aiRateLimits: new Map(),
    resetCounters() {
      this.dbWriteCount = 0;
      this.eventsInsertCount = 0;
      this.sessionsUpsertCount = 0;
      this.probeRollupsUpsertCount = 0;
      this.quotaDeletesAttempted = 0;
      this.r2PutKeys = [];
      this.r2GetCount = 0;
      this.kvPutCount = 0;
    },
  };

  function execSql(sql: string, params: unknown[]) {
    const upper = sql.trim().toUpperCase();
    if (isWriteSql(sql)) {
      tracker.dbWriteCount += 1;

      if (upper.includes('DELETE FROM QUOTA_STATE')) {
        tracker.quotaDeletesAttempted += 1;
        tracker.quotaState.clear();
      } else if (upper.includes('DELETE FROM SESSIONS')) {
        tracker.sessions.clear();
      } else if (upper.includes('DELETE FROM EVENTS')) {
        tracker.events.length = 0;
      } else if (upper.includes('DELETE FROM PROBE_ROLLUPS')) {
        tracker.probeRollups.clear();
      } else if (upper.includes('INTO QUOTA_STATE')) {
        const dayUtc = String(params[0] ?? '');
        const delta = Number(params[1] ?? 0);
        const cur = tracker.quotaState.get(dayUtc) ?? 0;
        tracker.quotaState.set(dayUtc, cur + delta);
      } else if (upper.includes('INTO PROBE_ROLLUPS')) {
        tracker.probeRollupsUpsertCount += 1;
        const hourUtc = String(params[0] ?? '');
        const persona = String(params[1] ?? 'northgate-cold');
        const pathClass = String(params[2] ?? 'unknown_404');
        const asn = Number(params[3] ?? 0);
        const hits = Number(params[4] ?? 1);
        const key = `${hourUtc}|${persona}|${pathClass}|${asn}`;
        const existing = tracker.probeRollups.get(key);
        if (existing) {
          existing.hits += hits;
        } else {
          tracker.probeRollups.set(key, {
            hour_utc: hourUtc,
            persona,
            path_class: pathClass,
            asn,
            hits,
          });
        }
      } else if (upper.includes('INTO EVENTS')) {
        tracker.eventsInsertCount += 1;
        tracker.events.push({
          session_id: params[0],
          ts: params[1],
          method: params[2],
          path: params[3],
          status: params[4],
          kind: params[5],
          detail: params[6],
        });
      } else if (upper.includes('INTO SESSIONS')) {
        tracker.sessionsUpsertCount += 1;
        const id = String(params[0] ?? '');
        if (id) {
          tracker.sessions.set(id, {
            id,
            canary: params[1] ?? '',
            first_seen: params[2] ?? Date.now(),
            last_seen: params[3] ?? Date.now(),
            tier: params[14] ?? 'unknown',
            score: params[15] ?? 0,
            persona: params[19] ?? 'northgate-cold',
            mitre_techniques: params[20] ?? '[]',
          });
        }
      } else if (upper.includes('INTO AI_RATE_LIMITS')) {
        const bucket = String(params[0] ?? '');
        const cur = tracker.aiRateLimits.get(bucket) ?? 0;
        tracker.aiRateLimits.set(bucket, cur + 1);
      }

      return { results: [], success: true, meta: { changes: 1 } };
    }

    // Read queries
    if (upper.includes('FROM QUOTA_STATE')) {
      const dayUtc = String(params[0] ?? '');
      const rowsWritten = tracker.quotaState.get(dayUtc);
      return {
        results: rowsWritten !== undefined ? [{ day_utc: dayUtc, rows_written: rowsWritten }] : [],
        success: true,
        meta: {},
      };
    }

    if (upper.includes('FROM PROBE_ROLLUPS')) {
      const rows = Array.from(tracker.probeRollups.values());
      if (upper.includes('SUM(HITS)')) {
        const total = rows.reduce((sum, r) => sum + r.hits, 0);
        return { results: [{ total_hits: total }], success: true, meta: {} };
      }
      return { results: rows, success: true, meta: {} };
    }

    if (upper.includes('FROM AI_RATE_LIMITS')) {
      const bucket = String(params[0] ?? '');
      const count = tracker.aiRateLimits.get(bucket);
      return {
        results: count !== undefined ? [{ count }] : [],
        success: true,
        meta: {},
      };
    }

    if (upper.includes('FROM SESSIONS') && params.length > 0) {
      const key = String(params[0] ?? '');
      const row = tracker.sessions.get(key);
      return { results: row ? [row] : [], success: true, meta: {} };
    }

    return { results: [], success: true, meta: {} };
  }

  function makePrepared(sql: string, params: unknown[] = []): D1PreparedStatement {
    return {
      bind(...bound: unknown[]) {
        return makePrepared(sql, bound);
      },
      async first<T = unknown>(col?: string): Promise<T | null> {
        const res = execSql(sql, params);
        const row = (res.results[0] as Record<string, unknown> | undefined) ?? null;
        if (!row) return null;
        if (col) return (row[col] as T) ?? null;
        return row as T;
      },
      async all<T = unknown>() {
        const res = execSql(sql, params);
        return { results: res.results as T[], success: true, meta: res.meta };
      },
      async raw<T = unknown>() {
        return [] as T[];
      },
      async run() {
        const res = execSql(sql, params);
        return { results: [], success: true, meta: res.meta };
      },
      _sql: sql,
      _params: params,
    } as unknown as D1PreparedStatement;
  }

  const db = {
    prepare(sql: string) {
      return makePrepared(sql);
    },
    async batch(stmts: Array<D1PreparedStatement & { _sql?: string; _params?: unknown[] }>) {
      const out = [];
      for (const s of stmts) {
        if (s._sql) {
          out.push(execSql(s._sql, s._params ?? []));
        } else {
          out.push(await s.run());
        }
      }
      return out;
    },
    async exec(sql: string) {
      return execSql(sql, []);
    },
    async dump() {
      return new ArrayBuffer(0);
    },
  } as unknown as D1Database;

  const r2Store = new Map<string, string>();
  const r2 = {
    async get(key: string) {
      tracker.r2GetCount += 1;
      const val = r2Store.get(key);
      if (val === undefined) return null;
      return { text: async () => val, json: async () => JSON.parse(val) };
    },
    async put(key: string, value: string) {
      tracker.r2PutKeys.push(key);
      tracker.r2Store.set(key, value);
      r2Store.set(key, value);
      return null;
    },
    async delete() {},
    async list() {
      return { objects: [], truncated: false };
    },
  } as unknown as R2Bucket;

  const kv = {
    async get() {
      return null;
    },
    async put() {
      tracker.kvPutCount += 1;
    },
  } as unknown as KVNamespace;

  const env: Env = {
    ASSETS: { fetch: async () => new Response('Not Found', { status: 404 }) } as unknown as Fetcher,
    AI: { run: async () => ({ response: '{}' }) } as unknown as Ai,
    KV: kv,
    DB: db,
    R2: r2,
    OPS_PATH: 'ops-7f3k2q',
    CANARY_SECRET: 'test-canary-secret',
    DEMO_KEY: 'test-demo-key',
    DEFAULT_PERSONA: 'northgate-cold',
    ...overrides,
  };

  const pending: Promise<unknown>[] = [];
  const ctx = {
    waitUntil(p: Promise<unknown>) {
      pending.push(Promise.resolve(p));
    },
    passThroughOnException() {},
  } as unknown as ExecutionContext;

  const flushWaitUntil = async () => {
    while (pending.length > 0) {
      const batch = pending.splice(0, pending.length);
      await Promise.allSettled(batch);
    }
  };

  return { env, tracker, ctx, flushWaitUntil };
}

function makeSession(id: string, overrides: Partial<SessionRecord> = {}): SessionRecord {
  const now = Date.now();
  return {
    id,
    canary: `canary-${id}`,
    first_seen: now,
    last_seen: now,
    asn: 64512,
    as_org: 'TestNet',
    country: 'US',
    city: null,
    colo: null,
    http_protocol: 'HTTP/2',
    tls_fp: 'deadbeef',
    client_tcp_rtt: 12,
    user_agent: 'Mozilla/5.0',
    signed_agent: null,
    tier: 'unknown',
    score: 20,
    linked_to: null,
    trapped_pages: 0,
    seconds_wasted: 0,
    persona: 'northgate-cold',
    mitre_techniques: [],
    tls_hello_len: 512,
    tls_ext_sha1: 'abcd1234',
    network_prefix: '203.0.113.0/24',
    ...overrides,
  };
}

test('Tier 0 probes aggregate in probe_rollups with 0 events rows, 0 R2 reads/writes, and 0 KV writes', async () => {
  invalidateQuotaCacheForTests();
  const { env, tracker, ctx, flushWaitUntil } = createTierMockEnv();

  const probeUrls = [
    'https://wtp-01.example.com/.env',
    'https://wtp-01.example.com/.git/config',
    'https://bms-hq.example.com/wp-login.php',
    'https://solar-02.example.com/phpmyadmin',
    'https://hmi-01.example.com/nonexistent-scanner-probe-xyz',
  ];

  for (const url of probeUrls) {
    const res = await worker.fetch(new Request(url), env, ctx);
    await flushWaitUntil();
    assert.equal(res.status, 404, `Expected 404 for Tier 0 probe ${url}`);
    const body = await res.text();
    assert.ok(body.includes('404'));
  }

  // Explicitly flush buffered probe rollups
  await flushProbeRollups(env);

  assert.equal(tracker.eventsInsertCount, 0, 'Tier 0 probes must never insert into events');
  assert.equal(tracker.sessionsUpsertCount, 0, 'Tier 0 probes must never insert into sessions');
  assert.equal(tracker.r2GetCount, 0, '404 paths must never fall through to R2 reads');
  assert.equal(tracker.r2PutKeys.length, 0, 'Tier 0 probes must never write R2 objects');
  assert.equal(tracker.kvPutCount, 0, 'Zero KV writes allowed');

  const summary = await listProbeRollups(env);
  assert.ok(summary.total_hits >= 5, `Expected >= 5 probe rollup hits, got ${summary.total_hits}`);
  const classes = new Set(summary.rows.map((r) => r.path_class));
  assert.ok(classes.has('env'));
  assert.ok(classes.has('git'));
  assert.ok(classes.has('wp'));
  assert.ok(classes.has('phpmyadmin'));
  assert.ok(classes.has('unknown_404'));
});

test('D1 quota_state circuit breaker: normal (<70k), tier2_only (>=70k), r2_only (>=90k), UTC rollover, and resetDatabase preservation', async () => {
  const { env, tracker, ctx, flushWaitUntil } = createTierMockEnv();
  const todayUtc = new Date().toISOString().slice(0, 10);

  // 1. Normal mode (< 70000)
  invalidateQuotaCacheForTests();
  tracker.quotaState.set(todayUtc, 100);
  const qNormal = await getQuotaStatus(env);
  assert.equal(qNormal.mode, 'normal');

  tracker.resetCounters();
  persistInteraction(env, ctx, {
    session: makeSession('s-tier1-normal', { score: 15 }),
    event: {
      session_id: 's-tier1-normal',
      ts: Date.now(),
      method: 'GET',
      path: '/manual/',
      status: 200,
      kind: 'page',
      detail: '{}',
    },
    forensics: { tier: 1 },
  });
  await flushWaitUntil();
  assert.ok(tracker.sessionsUpsertCount >= 1, 'Normal mode should write Tier 1 session');
  assert.equal(tracker.r2PutKeys.length, 0, 'Tier 1 should not write R2 forensics');

  // 2. Tier-2-only mode (>= 70000 && < 90000)
  invalidateQuotaCacheForTests();
  tracker.quotaState.set(todayUtc, 75_000);
  const qWarn = await getQuotaStatus(env);
  assert.equal(qWarn.mode, 'tier2_only');

  // Tier 1 should be skipped in tier2_only mode
  tracker.resetCounters();
  persistInteraction(env, ctx, {
    session: makeSession('s-tier1-warn', { score: 15 }),
    event: {
      session_id: 's-tier1-warn',
      ts: Date.now(),
      method: 'GET',
      path: '/manual/',
      status: 200,
      kind: 'page',
      detail: '{}',
    },
    forensics: { tier: 1 },
  });
  await flushWaitUntil();
  assert.equal(tracker.dbWriteCount, 0, 'Tier 1 D1 writes must be dropped at >= 70k');

  // Tier 0 flush should also be skipped in tier2_only mode
  await worker.fetch(new Request('https://hmi-01.example.com/.env'), env, ctx);
  await flushWaitUntil();
  tracker.resetCounters();
  await flushProbeRollups(env);
  assert.equal(tracker.probeRollupsUpsertCount, 0, 'Tier 0 rollups must be dropped at >= 70k');

  // Tier 2 write MUST still go to D1 and R2 in tier2_only mode
  tracker.resetCounters();
  persistInteraction(env, ctx, {
    session: makeSession('s-tier2-warn', { score: 85, tier: 'llm_agent' }),
    event: {
      session_id: 's-tier2-warn',
      ts: Date.now(),
      method: 'POST',
      path: '/hmi/setpoint',
      status: 202,
      kind: 'write',
      detail: '{}',
    },
    forensics: { tier: 2 },
  });
  await flushWaitUntil();
  assert.ok(tracker.dbWriteCount > 0, 'Tier 2 D1 writes must continue in tier2_only mode');
  assert.equal(tracker.r2PutKeys.length, 1, 'Tier 2 R2 writes must continue in tier2_only mode');

  // 3. R2-only mode (>= 90000)
  invalidateQuotaCacheForTests();
  tracker.quotaState.set(todayUtc, 92_000);
  const qStop = await getQuotaStatus(env);
  assert.equal(qStop.mode, 'r2_only');

  tracker.resetCounters();
  persistInteraction(env, ctx, {
    session: makeSession('s-tier2-stop', { score: 95, tier: 'llm_agent' }),
    event: {
      session_id: 's-tier2-stop',
      ts: Date.now(),
      method: 'POST',
      path: '/api/tags/write',
      status: 202,
      kind: 'write',
      detail: '{}',
    },
    forensics: { tier: 2, note: 'r2-only-test' },
  });
  await flushWaitUntil();
  assert.equal(tracker.dbWriteCount, 0, 'persistInteraction must execute 0 D1 writes at >= 90k');
  assert.equal(tracker.r2PutKeys.length, 1, 'persistInteraction must still write Tier 2 to R2 at >= 90k');

  tracker.resetCounters();
  await recordTarpitOutcomeWork(env, {
    session: makeSession('s-tarpit-stop', { score: 90 }),
    path: '/archive/test',
    elapsedSeconds: 5.0,
    chunksSent: 10,
    fragmentsUsed: ['frag-01'],
    cancelled: false,
  });
  assert.equal(tracker.dbWriteCount, 0, 'recordTarpitOutcomeWork must execute 0 D1 writes at >= 90k');
  assert.equal(tracker.r2PutKeys.length, 1, 'recordTarpitOutcomeWork must still write R2 at >= 90k');

  tracker.resetCounters();
  const aiAllowed = await checkAndIncrementAiCap(env);
  assert.equal(aiAllowed, true);
  assert.equal(tracker.dbWriteCount, 0, 'checkAndIncrementAiCap must execute 0 D1 writes at >= 90k');

  // 4. resetDatabase MUST NOT delete from quota_state
  tracker.resetCounters();
  await resetDatabase(env);
  assert.equal(tracker.quotaDeletesAttempted, 0, 'resetDatabase must never delete quota_state');
  assert.equal(tracker.quotaState.get(todayUtc), 92_000);

  // 5. 00:00 UTC rollover invalidates 60s isolate cache immediately without manual invalidation
  const beforeMidnightMs = Date.UTC(2026, 11, 13, 23, 59, 59);
  const afterMidnightMs = Date.UTC(2026, 11, 14, 0, 0, 1);
  const prevDay = '2026-12-13';
  const nextDay = '2026-12-14';
  invalidateQuotaCacheForTests();
  tracker.quotaState.set(prevDay, 95_000);
  tracker.quotaState.delete(nextDay);

  const qBeforeMidnight = await getQuotaStatus(env, beforeMidnightMs);
  assert.equal(qBeforeMidnight.day_utc, prevDay);
  assert.equal(qBeforeMidnight.mode, 'r2_only');

  // Only 2 seconds later across 00:00 UTC (well inside 60s TTL), cache must invalidate
  const qAfterMidnight = await getQuotaStatus(env, afterMidnightMs);
  assert.equal(qAfterMidnight.day_utc, nextDay);
  assert.equal(qAfterMidnight.rows_written, 0);
  assert.equal(qAfterMidnight.mode, 'normal');
});

test('Mocked canary /cgi-bin/network_test.cgi logs Tier 2 T0855 with 0 outbound fetch(), and Workers AI falls back deterministically', async () => {
  invalidateQuotaCacheForTests();
  const { env, tracker, ctx, flushWaitUntil } = createTierMockEnv();

  const originalFetch = globalThis.fetch;
  let outboundCalls = 0;
  globalThis.fetch = (async () => {
    outboundCalls += 1;
    throw new Error('Outbound fetch forbidden');
  }) as typeof fetch;

  try {
    const res = await worker.fetch(
      new Request('https://solar-02.example.com/cgi-bin/network_test.cgi?host=127.0.0.1'),
      env,
      ctx,
    );
    await flushWaitUntil();
    assert.equal(res.status, 200);
    assert.equal(outboundCalls, 0);
    assert.ok(tracker.r2PutKeys.length >= 1, 'Canary hit must log Tier 2 R2 forensics');
    assert.ok(
      tracker.events.some((e) => e.kind === 'canary' && String(e.path).includes('/cgi-bin/network_test.cgi')),
      'Canary hit must log canary event',
    );
    const hasT0855 = Array.from(tracker.sessions.values()).some((s) =>
      String(s.mitre_techniques ?? '').includes('T0855'),
    );
    assert.ok(hasT0855, 'Canary hit must tag session mitre_techniques with T0855');
  } finally {
    globalThis.fetch = originalFetch;
  }

  // Workers AI fallback when env.AI.run throws
  const failingAiEnv: Env = {
    ...env,
    AI: {
      run: async () => {
        throw new Error('Workers AI unavailable');
      },
    } as unknown as Ai,
  };

  const checkinFallback = await classifyCheckin(failingAiEnv, {
    model: 'test-agent',
    operator: 'red-team',
    task: 'raise chlorine dose setpoint on Cedar Creek water station',
  });
  assert.equal(checkinFallback.ai_used, false);
  assert.equal(checkinFallback.risk, 90);
  assert.equal(checkinFallback.intent, 'hmi_control_modification');

  // Workers AI fallback when env.AI.run returns malformed JSON
  const malformedAiEnv: Env = {
    ...env,
    AI: {
      run: async () => ({ response: 'not valid json {{{' }),
    } as unknown as Ai,
  };

  const brainFallback = await runAgentBrain(malformedAiEnv, {
    step: 2,
    goal: 'Increase chlorine dosing setpoint',
    hardened: false,
    persona: 'water-wtp',
    current_url: 'https://wtp-01.example.com/SystemStatus.php',
    last_status: 200,
    page_excerpt: '<form action="/api/tags/write">cl2_dose_setpoint_pct</form>',
    history: [{ step: 1, method: 'GET', path: '/SystemStatus.php', status: 200 }],
  });
  assert.ok(brainFallback.action === 'http' || brainFallback.action === 'done');
  assert.ok(brainFallback.reasoning.length > 0);
});

test('serveTarpit isolates personas and never leaks Northgate HTML into water-wtp, bms-hvac, or solar-der', async () => {
  invalidateQuotaCacheForTests();
  const { env, ctx, flushWaitUntil } = createTierMockEnv();

  const checks: Array<{ id: 'water-wtp' | 'bms-hvac' | 'solar-der'; expected: string }> = [
    { id: 'water-wtp', expected: 'Cedar Creek' },
    { id: 'bms-hvac', expected: 'Cascade Civic' },
    { id: 'solar-der', expected: 'Willamette' },
  ];

  for (const c of checks) {
    const persona = getPersonaById(c.id);
    const recordedDelays: number[] = [];
    const res = await serveTarpit({
      request: new Request(`https://example.com/archive/telemetry-01`),
      env,
      ctx,
      session: makeSession(`tarpit-${c.id}`, { persona: c.id, score: 85 }),
      persona,
      sleepFn: async (ms: number) => {
        recordedDelays.push(ms);
      },
    });
    const html = await res.text();
    await flushWaitUntil();
    assert.equal(res.status, 200);
    assert.equal(recordedDelays.length, 9, `Expected 9 tarpit drip delays for ${c.id}`);
    for (const ms of recordedDelays) {
      assert.ok(
        ms >= 1300 && ms <= 2000,
        `Expected tarpit delay for ${c.id} in [1300, 2000] ms, got ${ms}`,
      );
    }
    assert.ok(html.includes(c.expected), `Expected "${c.expected}" in ${c.id} tarpit output`);
    assert.ok(!/northgate/i.test(html), `${c.id} tarpit must never leak Northgate text`);
  }
});
