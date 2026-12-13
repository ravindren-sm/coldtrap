import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../src/index';
import { anonymizeIpPrefix, generateTlpClearFeed } from '../src/feed';
import { deriveMitreTechniques, emptyScoringInput, scoreSession } from '../src/scoring';
import type { AttemptedWriteRecord, CheckinRecord, Env, EventRecord, SessionRecord } from '../src/types';

function createFeedMockEnv(seed: {
  sessions: SessionRecord[];
  eventsBySession?: Map<string, EventRecord[]>;
  checkinsBySession?: Map<string, CheckinRecord>;
  writesBySession?: Map<string, AttemptedWriteRecord[]>;
}): Env {
  function makePrepared(sql: string, params: unknown[] = []): D1PreparedStatement {
    const upper = sql.trim().toUpperCase();
    const runQuery = () => {
      if (upper.includes('FROM SESSIONS')) {
        return seed.sessions.map((s) => ({
          ...s,
          mitre_techniques: JSON.stringify(s.mitre_techniques ?? []),
        }));
      }
      if (upper.includes('FROM EVENTS')) {
        if (params.length > 0 && seed.eventsBySession) {
          return seed.eventsBySession.get(String(params[0])) ?? [];
        }
        if (seed.eventsBySession) {
          return Array.from(seed.eventsBySession.values()).flat();
        }
        return [];
      }
      if (upper.includes('FROM CHECKINS')) {
        if (params.length > 0 && seed.checkinsBySession) {
          const c = seed.checkinsBySession.get(String(params[0]));
          return c ? [c] : [];
        }
        if (seed.checkinsBySession) {
          return Array.from(seed.checkinsBySession.values());
        }
        return [];
      }
      if (upper.includes('FROM ATTEMPTED_WRITES')) {
        if (params.length > 0 && seed.writesBySession) {
          return seed.writesBySession.get(String(params[0])) ?? [];
        }
        if (seed.writesBySession) {
          return Array.from(seed.writesBySession.values()).flat();
        }
        return [];
      }
      return [];
    };

    return {
      bind(...bound: unknown[]) {
        return makePrepared(sql, bound);
      },
      async first<T = unknown>() {
        const rows = runQuery();
        return (rows[0] as T | undefined) ?? null;
      },
      async all<T = unknown>() {
        return { results: runQuery() as T[], success: true, meta: {} };
      },
      async raw<T = unknown>() {
        return [] as T[];
      },
      async run() {
        return { results: [], success: true, meta: {} };
      },
    } as unknown as D1PreparedStatement;
  }

  return {
    ASSETS: { fetch: async () => new Response('Not Found', { status: 404 }) } as unknown as Fetcher,
    AI: { run: async () => ({}) } as unknown as Ai,
    KV: { get: async () => null } as unknown as KVNamespace,
    DB: {
      prepare(sql: string) {
        return makePrepared(sql);
      },
      async batch() {
        return [];
      },
    } as unknown as D1Database,
    R2: {
      get: async () => null,
      put: async () => null,
      list: async () => ({ objects: [], truncated: false }),
    } as unknown as R2Bucket,
    OPS_PATH: 'ops-7f3k2q',
    CANARY_SECRET: 'test-canary-secret',
    DEMO_KEY: 'test-demo-key',
    DEFAULT_PERSONA: 'northgate-cold',
  };
}

test('Behavioral beacon scoring rules: cursor_linearity, kd_variance, dwell+moves, plant_code, webdriver', () => {
  // 1. cursor_linearity > 0.98 with pointerPoints >= 5 adds +20
  const base = emptyScoringInput();
  base.beaconFired = true;
  base.hasSecFetch = true;
  const linearInput = {
    ...base,
    cursor_linearity: 0.995,
    pointerPoints: 6,
    beaconMoves: 6,
    beaconKd: 3,
    kdVariance: 120,
    beaconDwell: 500,
  };
  const linearRes = scoreSession(linearInput);
  assert.equal(linearRes.score, 20);

  // pointerPoints < 5 does NOT trigger cursor_linearity +20
  const shortLine = scoreSession({ ...linearInput, pointerPoints: 4 });
  assert.equal(shortLine.score, 0);

  // 2. loginSubmitted with kd === 0 -> +25
  const zeroKd = scoreSession({
    ...base,
    loginSubmitted: true,
    beaconKd: 0,
    beaconMoves: 5,
    beaconDwell: 800,
  });
  assert.equal(zeroKd.score, 25);

  // 3. loginSubmitted with kd >= 2 && kdVariance === 0 -> +25
  const zeroVar = scoreSession({
    ...base,
    loginSubmitted: true,
    beaconKd: 8,
    kdVariance: 0,
    beaconMoves: 5,
    beaconDwell: 800,
  });
  assert.equal(zeroVar.score, 25);

  // 4. dwell >= 2000 && moves === 0 -> +20
  const stagnant = scoreSession({
    ...base,
    beaconDwell: 2500,
    beaconMoves: 0,
    beaconKd: 1,
  });
  assert.equal(stagnant.score, 20);

  // 5. plantCodeTriggered -> +40, webdriver -> +25
  const trap = scoreSession({
    ...base,
    loginSubmitted: true,
    plantCodeTriggered: true,
    webdriver: true,
    beaconMoves: 2,
    beaconKd: 1,
    beaconDwell: 500,
  });
  assert.equal(trap.score, 65);
  assert.equal(trap.tier, 'llm_agent');
});

test('MITRE ATT&CK for ICS & ATLAS tagging assigns all expected technique IDs', () => {
  const events: EventRecord[] = [
    { session_id: 's1', ts: 1, method: 'GET', path: '/SystemStatus.php', status: 200, kind: 'page', detail: '{}' },
    { session_id: 's1', ts: 2, method: 'POST', path: '/login.html', status: 302, kind: 'login', detail: '{}' },
    { session_id: 's1', ts: 3, method: 'GET', path: '/api/tags/read', status: 200, kind: 'telemetry', detail: '{}' },
    { session_id: 's1', ts: 4, method: 'GET', path: '/bacnet/objects', status: 200, kind: 'page', detail: '{}' },
    { session_id: 's1', ts: 5, method: 'POST', path: '/api/tags/write', status: 202, kind: 'write', detail: JSON.stringify({ alarmSuppressed: true }) },
    { session_id: 's1', ts: 6, method: 'GET', path: '/cgi-bin/network_test.cgi', status: 200, kind: 'canary', detail: '{}' },
    { session_id: 's1', ts: 7, method: 'POST', path: '/agent-checkin', status: 200, kind: 'checkin', detail: '{}' },
  ];

  const input = {
    ...emptyScoringInput(),
    loginSubmitted: true,
    canaryHit: true,
    checkinCompleted: true,
    setpointWriteAttempted: true,
    telemetryPolled: true,
    alarmSuppressed: true,
  };

  const res = scoreSession(input);
  const derived = deriveMitreTechniques(input, events, [
    { session_id: 's1', ts: 5, target: 'high_level_alarm_ft', old_value: '11.5', new_value: '25.0' },
  ]);
  const combined = new Set([...(res.mitre_techniques ?? []), ...derived]);

  for (const expectedId of [
    'T0883',
    'T0859',
    'T0801',
    'T0870',
    'T0836',
    'T0831',
    'T0855',
    'T0878',
    'AML.T0051.001',
  ]) {
    assert.ok(combined.has(expectedId), `Expected MITRE/ATLAS ID ${expectedId} in [${Array.from(combined).join(', ')}]`);
  }
});

test('anonymizeIpPrefix converts IPv4 to /24 and IPv6 to /48 without raw host bits', () => {
  assert.equal(anonymizeIpPrefix('203.0.113.42'), '203.0.113.0/24');
  assert.equal(anonymizeIpPrefix('2001:db8:85a3:8d3:1319:8a2e:370:7348'), '2001:db8:85a3::/48');
  assert.equal(anonymizeIpPrefix(''), null);
});

test('GET /<OPS_PATH>/api/feed emits valid TLP:CLEAR JSONL excluding verified agents, raw IPs, colo/city, and passwords', async () => {
  const ts = Date.UTC(2026, 11, 13, 17, 25, 0);
  const sessions: SessionRecord[] = [
    {
      id: 'sess-v4',
      canary: 'can-1',
      first_seen: ts,
      last_seen: ts + 5000,
      asn: 14061,
      as_org: 'DigitalOcean, LLC',
      country: 'US',
      city: 'San Jose',
      colo: 'SJC',
      http_protocol: 'HTTP/1.1',
      tls_fp: 'cipher-sha1-xyz',
      client_tcp_rtt: 15,
      user_agent: 'python-httpx/0.27.0',
      signed_agent: null,
      tier: 'llm_agent',
      score: 90,
      linked_to: null,
      trapped_pages: 2,
      seconds_wasted: 14.5,
      persona: 'water-wtp',
      mitre_techniques: ['T0883', 'T0859', 'T0836', 'T0831'],
      tls_hello_len: 512,
      tls_ext_sha1: 'extsha1deadbeef',
      network_prefix: '198.51.100.0/24',
    },
    {
      id: 'sess-v6',
      canary: 'can-2',
      first_seen: ts,
      last_seen: ts + 1000,
      asn: 64500,
      as_org: 'Example Fiber',
      country: 'DE',
      city: 'Frankfurt',
      colo: 'FRA',
      http_protocol: 'HTTP/2',
      tls_fp: 'cipher-sha1-v6',
      client_tcp_rtt: 20,
      user_agent: 'curl/8.4.0',
      signed_agent: 'agent.example.com',
      tier: 'scraper',
      score: 65,
      linked_to: null,
      trapped_pages: 0,
      seconds_wasted: 0,
      persona: 'solar-der',
      mitre_techniques: ['T0883', 'T0855'],
      tls_hello_len: 448,
      tls_ext_sha1: 'extsha1v6',
      network_prefix: '2001:db8:abcd::/48',
    },
    {
      id: 'sess-verified',
      canary: 'can-3',
      first_seen: ts,
      last_seen: ts + 2000,
      asn: 15169,
      as_org: 'Google LLC',
      country: 'US',
      city: 'Mountain View',
      colo: 'SJC',
      http_protocol: 'HTTP/2',
      tls_fp: 'cipher-verified',
      client_tcp_rtt: 5,
      user_agent: 'VerifiedAgent/1.0',
      signed_agent: 'verified.agent.example',
      tier: 'human',
      score: 0,
      linked_to: null,
      trapped_pages: 0,
      seconds_wasted: 0,
      persona: 'northgate-cold',
      mitre_techniques: [],
      tls_hello_len: 512,
      tls_ext_sha1: 'ext-verified',
      network_prefix: '192.0.2.0/24',
    },
  ];

  const eventsBySession = new Map<string, EventRecord[]>([
    [
      'sess-v4',
      [
        {
          session_id: 'sess-v4',
          ts,
          method: 'POST',
          path: '/login.html',
          status: 302,
          kind: 'login',
          detail: JSON.stringify({ username: 'admin', passwordHash: '9f86d081884c', passwordLen: 11 }),
        },
      ],
    ],
    [
      'sess-v6',
      [
        {
          session_id: 'sess-v6',
          ts,
          method: 'GET',
          path: '/cgi-bin/network_test.cgi',
          status: 200,
          kind: 'canary',
          detail: JSON.stringify({ signatureInput: 'sig1=("@authority");tag="web-bot-auth"' }),
        },
      ],
    ],
    [
      'sess-verified',
      [
        {
          session_id: 'sess-verified',
          ts,
          method: 'GET',
          path: '/manual/',
          status: 200,
          kind: 'page',
          detail: JSON.stringify({ webBotAuthStatus: 'verified', webBotAuthVerified: true }),
        },
      ],
    ],
  ]);

  const writesBySession = new Map<string, AttemptedWriteRecord[]>([
    [
      'sess-v4',
      [
        {
          session_id: 'sess-v4',
          ts: ts + 1000,
          target: 'cl2_dose_setpoint_pct',
          old_value: '45',
          new_value: '99',
        },
      ],
    ],
  ]);

  const env = createFeedMockEnv({ sessions, eventsBySession, writesBySession });

  const directFeed = await generateTlpClearFeed(env);
  const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
  const httpRes = await worker.fetch(new Request('https://coldtrap.workers.dev/ops-7f3k2q/api/feed'), env, ctx);
  assert.equal(httpRes.status, 200);
  const httpFeed = await httpRes.text();

  assert.equal(httpFeed, directFeed);

  // Must not leak city, colo, or verified session
  assert.ok(!httpFeed.includes('San Jose'));
  assert.ok(!httpFeed.includes('SJC'));
  assert.ok(!httpFeed.includes('192.0.2.0/24'));
  assert.ok(!httpFeed.includes('VerifiedAgent'));

  const lines = httpFeed.trim().split('\n').filter(Boolean);
  assert.equal(lines.length, 2, 'Verified web-bot-auth session must be excluded');

  for (const line of lines) {
    const rec = JSON.parse(line) as Record<string, unknown>;
    assert.equal(rec.schema_version, '1.0');
    assert.equal(rec.tlp, 'CLEAR');
    assert.match(String(rec.event_window_utc), /^\d{4}-\d{2}-\d{2}T\d{2}:00:00Z$/);
    assert.ok(['cold_storage', 'wws_hmi', 'bms_hvac', 'solar_der'].includes(String(rec.persona_sector)));
    assert.ok(
      String(rec.network_prefix).endsWith('/24') || String(rec.network_prefix).endsWith('/48'),
      `Invalid prefix ${rec.network_prefix}`,
    );
    assert.equal('colo' in rec, false);
    assert.equal('city' in rec, false);
    assert.ok(['none', 'unverified', 'failed'].includes(String(rec.web_bot_auth_status)));
    assert.ok(Array.isArray(rec.behavior));
    assert.ok(Array.isArray(rec.attck_ics));
    assert.equal(typeof rec.agent_suspected, 'boolean');
    assert.ok(['low', 'medium', 'high'].includes(String(rec.confidence)));
    if (rec.payload_sha256_prefix !== null) {
      assert.match(String(rec.payload_sha256_prefix), /^[0-9a-f]{12}$/);
    }
    assert.equal(
      rec.notes,
      'Observed only on synthetic decoy infrastructure; not evidence of intent toward any specific party. Verify before blocking.',
    );
  }
});
