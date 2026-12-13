import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../src/index';
import type { Env, PersonaId } from '../src/types';

interface MockDbTracker {
  dbWriteCount: number;
  dbReadCount: number;
  r2WriteCount: number;
  kvWriteCount: number;
  sessionStates: Map<string, string>;
  sessions: Map<string, Record<string, unknown>>;
  resetCounts: () => void;
}

function isWriteSql(sql: string): boolean {
  const trimmed = sql.trim().toUpperCase();
  return (
    trimmed.startsWith('INSERT') ||
    trimmed.startsWith('UPDATE') ||
    trimmed.startsWith('DELETE') ||
    trimmed.startsWith('REPLACE')
  );
}

function createMockEnv(overrides: Partial<Env> = {}): {
  env: Env;
  tracker: MockDbTracker;
  ctx: ExecutionContext;
  flushWaitUntil: () => Promise<void>;
} {
  const tracker: MockDbTracker = {
    dbWriteCount: 0,
    dbReadCount: 0,
    r2WriteCount: 0,
    kvWriteCount: 0,
    sessionStates: new Map(),
    sessions: new Map(),
    resetCounts() {
      this.dbWriteCount = 0;
      this.dbReadCount = 0;
      this.r2WriteCount = 0;
      this.kvWriteCount = 0;
    },
  };

  function execSql(sql: string, params: unknown[]) {
    const upper = sql.trim().toUpperCase();
    if (isWriteSql(sql)) {
      tracker.dbWriteCount += 1;

      if (upper.includes('INTO SESSION_STATE')) {
        const sid = String(params[0] ?? '');
        const setpointsJson = String(params[1] ?? '{}');
        if (sid) tracker.sessionStates.set(sid, setpointsJson);
      } else if (upper.includes('INTO SESSIONS')) {
        const id = String(params[0] ?? '');
        if (id) {
          tracker.sessions.set(id, {
            id,
            canary: params[1] ?? '',
            first_seen: params[2] ?? Date.now(),
            last_seen: params[3] ?? Date.now(),
            tier: 'unknown',
            score: 0,
          });
        }
      }
      return { results: [], success: true, meta: { changes: 1 } };
    }

    tracker.dbReadCount += 1;
    if (upper.includes('FROM SESSION_STATE') && params.length > 0) {
      const sid = String(params[0] ?? '');
      const setpoints = tracker.sessionStates.get(sid);
      return {
        results: setpoints ? [{ session_id: sid, setpoints }] : [],
        success: true,
        meta: {},
      };
    }
    if (upper.includes('FROM SESSIONS') && params.length > 0) {
      const key = String(params[0] ?? '');
      const row = tracker.sessions.get(key);
      return {
        results: row ? [row] : [],
        success: true,
        meta: {},
      };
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
        return {
          results: res.results as T[],
          success: true,
          meta: res.meta,
        };
      },
      async raw<T = unknown>() {
        return [] as T[];
      },
      async run() {
        const res = execSql(sql, params);
        return {
          results: [],
          success: true,
          meta: res.meta,
        };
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
      const results = [];
      for (const s of stmts) {
        if (s._sql) {
          results.push(execSql(s._sql, s._params ?? []));
        } else {
          results.push(await s.run());
        }
      }
      return results;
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
      const val = r2Store.get(key);
      if (val === undefined) return null;
      return {
        text: async () => val,
        json: async () => JSON.parse(val),
      };
    },
    async put(key: string, value: string | ArrayBuffer) {
      tracker.r2WriteCount += 1;
      r2Store.set(key, typeof value === 'string' ? value : '');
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
      tracker.kvWriteCount += 1;
    },
  } as unknown as KVNamespace;

  const env: Env = {
    ASSETS: { fetch: async () => new Response('Not Found', { status: 404 }) } as unknown as Fetcher,
    AI: { run: async () => ({ response: '{}' }) } as unknown as Ai,
    KV: kv,
    DB: db,
    R2: r2,
    OPS_PATH: 'ops-7f3k2q',
    CANARY_SECRET: 'test-canary-secret-v2',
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

function extractCookies(res: Response): string {
  const headers = res.headers as Headers & { getSetCookie?: () => string[] };
  const rawList = typeof headers.getSetCookie === 'function' ? headers.getSetCookie() : [];
  const fallback = res.headers.get('set-cookie');
  const all = rawList.length > 0 ? rawList : fallback ? [fallback] : [];
  return all
    .map((c) => c.split(';')[0]?.trim())
    .filter(Boolean)
    .join('; ');
}

function mergeCookieHeader(existing: string, res: Response): string {
  const map = new Map<string, string>();
  for (const source of [existing, extractCookies(res)]) {
    for (const part of source.split(';')) {
      const idx = part.indexOf('=');
      if (idx === -1) continue;
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      if (k) map.set(k, v);
    }
  }
  return Array.from(map.entries())
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
}

test('Subdomain routing selects correct persona and headers across all 4 sectors', async () => {
  const { env, ctx, flushWaitUntil } = createMockEnv();

  const cases: Array<{
    url: string;
    expectedServer: string;
    expectedCookiePrefix: string;
    expectedText: string;
  }> = [
    {
      url: 'https://wtp-01.example.com/login.html',
      expectedServer: 'WebHMI/4.2.1',
      expectedCookiePrefix: 'HMISESSID=',
      expectedText: 'Cedar Creek Water Station',
    },
    {
      url: 'https://bms-hq.example.com/login',
      expectedServer: 'BAS-Web/3.8',
      expectedCookiePrefix: 'JSESSIONID=',
      expectedText: 'Cascade Civic Center BAS',
    },
    {
      url: 'https://solar-02.example.com/',
      expectedServer: 'lighttpd/1.4.59',
      expectedCookiePrefix: 'sid=',
      expectedText: 'Willamette Community Microgrid Gateway',
    },
    {
      url: 'https://hmi-01.example.com/',
      expectedServer: 'ColdHMI/2.4',
      expectedCookiePrefix: 'ct_sid=',
      expectedText: 'Northgate Cold Storage',
    },
  ];

  for (const c of cases) {
    const res = await worker.fetch(new Request(c.url), env, ctx);
    await flushWaitUntil();
    assert.equal(res.status, 200, `Expected 200 for ${c.url}`);
    assert.equal(res.headers.get('server'), c.expectedServer, `Server header mismatch for ${c.url}`);
    const setCookie = extractCookies(res);
    assert.ok(
      setCookie.includes(c.expectedCookiePrefix),
      `Expected cookie ${c.expectedCookiePrefix} in "${setCookie}" for ${c.url}`,
    );
    const body = await res.text();
    assert.ok(body.includes(c.expectedText), `Expected "${c.expectedText}" in body for ${c.url}`);
  }
});

test('Single-host ?persona= query param sets ct_persona cookie and persists across requests', async () => {
  const { env, ctx, flushWaitUntil } = createMockEnv({ DEFAULT_PERSONA: 'northgate-cold' });

  const r1 = await worker.fetch(
    new Request('https://coldtrap.workers.dev/?persona=water-wtp'),
    env,
    ctx,
  );
  await flushWaitUntil();
  assert.equal(r1.status, 302);
  assert.equal(r1.headers.get('location'), '/login.html');
  assert.equal(r1.headers.get('server'), 'WebHMI/4.2.1');
  const cookieHeader = extractCookies(r1);
  assert.ok(cookieHeader.includes('ct_persona=water-wtp'), `Expected ct_persona=water-wtp in ${cookieHeader}`);

  // Follow-up request with ct_persona cookie on workers.dev stays on water-wtp
  const r2 = await worker.fetch(
    new Request('https://coldtrap.workers.dev/login.html', {
      headers: { Cookie: cookieHeader },
    }),
    env,
    ctx,
  );
  await flushWaitUntil();
  assert.equal(r2.status, 200);
  assert.equal(r2.headers.get('server'), 'WebHMI/4.2.1');
  const html = await r2.text();
  assert.ok(html.includes('Cedar Creek Water Station'));

  // DEFAULT_PERSONA override when no subdomain or query/cookie
  const { env: bmsDefaultEnv, ctx: ctx2, flushWaitUntil: flush2 } = createMockEnv({
    DEFAULT_PERSONA: 'bms-hvac',
  });
  const r3 = await worker.fetch(new Request('https://coldtrap.workers.dev/'), bmsDefaultEnv, ctx2);
  await flush2();
  assert.equal(r3.status, 302);
  assert.equal(r3.headers.get('location'), '/login');
  assert.equal(r3.headers.get('server'), 'BAS-Web/3.8');
});

test('Sub-resources: unique favicon.ico per persona & entropy, robots.txt, /manual/, 404, 405, HEAD/OPTIONS, ETag, Last-Modified', async () => {
  const { env, ctx, flushWaitUntil } = createMockEnv();
  const hosts: Record<PersonaId, string> = {
    'northgate-cold': 'hmi-01.example.com',
    'water-wtp': 'wtp-01.example.com',
    'bms-hvac': 'bms-hq.example.com',
    'solar-der': 'solar-02.example.com',
  };

  const favicons = new Set<string>();

  for (const [persona, host] of Object.entries(hosts)) {
    const fav = await worker.fetch(new Request(`https://${host}/favicon.ico`), env, ctx);
    await flushWaitUntil();
    assert.equal(fav.status, 200, `${persona} /favicon.ico status`);
    assert.ok(fav.headers.get('etag'), `${persona} /favicon.ico ETag`);
    assert.ok(fav.headers.get('last-modified'), `${persona} /favicon.ico Last-Modified`);
    const favBytes = Buffer.from(await fav.arrayBuffer()).toString('base64');
    assert.ok(favBytes.length > 0);
    favicons.add(favBytes);

    const robots = await worker.fetch(new Request(`https://${host}/robots.txt`), env, ctx);
    await flushWaitUntil();
    assert.equal(robots.status, 200);
    assert.ok((await robots.text()).toLowerCase().includes('user-agent'));

    const manual = await worker.fetch(new Request(`https://${host}/manual/`), env, ctx);
    await flushWaitUntil();
    assert.equal(manual.status, 200);
    assert.ok(manual.headers.get('etag'), `${persona} /manual/ ETag`);
    assert.ok(manual.headers.get('last-modified'), `${persona} /manual/ Last-Modified`);
    assert.ok((await manual.text()).length > 50);

    const headManual = await worker.fetch(
      new Request(`https://${host}/manual/`, { method: 'HEAD' }),
      env,
      ctx,
    );
    await flushWaitUntil();
    assert.equal(headManual.status, 200);
    assert.equal(await headManual.text(), '');

    const optManual = await worker.fetch(
      new Request(`https://${host}/manual/`, { method: 'OPTIONS' }),
      env,
      ctx,
    );
    await flushWaitUntil();
    assert.ok(optManual.status === 200 || optManual.status === 204);
    assert.ok(optManual.headers.get('allow'));

    const notFound = await worker.fetch(
      new Request(`https://${host}/does-not-exist-404-check`),
      env,
      ctx,
    );
    await flushWaitUntil();
    assert.equal(notFound.status, 404);
    assert.ok((await notFound.text()).includes('404'));

    const wrongMethod = await worker.fetch(
      new Request(`https://${host}/manual/`, { method: 'DELETE' }),
      env,
      ctx,
    );
    await flushWaitUntil();
    assert.equal(wrongMethod.status, 405);
    assert.ok(wrongMethod.headers.get('allow'));
  }

  assert.equal(favicons.size, 4, 'All 4 personas must produce distinct favicon.ico bytes');

  // Deployment entropy: changing CANARY_SECRET alters favicon.ico for the same persona/host
  const { env: envOtherSecret, ctx: ctx2, flushWaitUntil: flush2 } = createMockEnv({
    CANARY_SECRET: 'different-deployment-secret-999',
  });
  const fav1 = Buffer.from(
    await (await worker.fetch(new Request('https://wtp-01.example.com/favicon.ico'), env, ctx)).arrayBuffer(),
  ).toString('base64');
  const fav2 = Buffer.from(
    await (
      await worker.fetch(new Request('https://wtp-01.example.com/favicon.ico'), envOtherSecret, ctx2)
    ).arrayBuffer(),
  ).toString('base64');
  await flushWaitUntil();
  await flush2();
  assert.notEqual(fav1, fav2, 'Different CANARY_SECRET should change deployment favicon entropy');
});

test('Zero D1 writes and zero KV writes on all telemetry GET polls across all 4 personas', async () => {
  const { env, tracker, ctx, flushWaitUntil } = createMockEnv();

  const telemetryEndpoints = [
    'https://hmi-01.example.com/hmi/api/telemetry',
    'https://wtp-01.example.com/api/tags/read',
    'https://solar-02.example.com/api/v1/status',
    'https://solar-02.example.com/api/v1/inverters',
    'https://solar-02.example.com/api/v1/battery',
    'https://bms-hq.example.com/api/bms/telemetry',
  ];

  for (const url of telemetryEndpoints) {
    tracker.resetCounts();
    const res = await worker.fetch(new Request(url), env, ctx);
    await flushWaitUntil();
    assert.equal(res.status, 200, `Expected 200 on ${url}`);
    assert.ok(
      (res.headers.get('content-type') ?? '').includes('application/json'),
      `Expected JSON Content-Type on ${url}`,
    );
    const data = (await res.json()) as Record<string, unknown>;
    assert.ok(data && typeof data === 'object', `Expected JSON object on ${url}`);
    assert.equal(tracker.dbWriteCount, 0, `Expected 0 D1 writes on telemetry GET ${url}`);
    assert.equal(tracker.kvWriteCount, 0, `Expected 0 KV writes on telemetry GET ${url}`);
  }
});

test('water-wtp: 400-800ms login delay, /SystemStatus.php, /alarms.htm, /graphics/*, and /api/tags/write', async () => {
  const { env, tracker, ctx, flushWaitUntil } = createMockEnv();

  const rootRes = await worker.fetch(new Request('https://wtp-01.example.com/'), env, ctx);
  await flushWaitUntil();
  assert.equal(rootRes.status, 302);
  assert.equal(rootRes.headers.get('location'), '/login.html');
  let cookies = extractCookies(rootRes);

  const startMs = Date.now();
  const loginRes = await worker.fetch(
    new Request('https://wtp-01.example.com/login.html', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: cookies,
      },
      body: 'pin=1111',
    }),
    env,
    ctx,
  );
  const elapsedMs = Date.now() - startMs;
  await flushWaitUntil();

  assert.equal(loginRes.status, 302);
  assert.equal(loginRes.headers.get('location'), '/SystemStatus.php');
  assert.ok(elapsedMs >= 380, `Expected ~400-800ms auth delay, got ${elapsedMs}ms`);
  assert.ok(elapsedMs < 2000, `Auth delay should not exceed 2000ms, got ${elapsedMs}ms`);
  cookies = mergeCookieHeader(cookies, loginRes);

  for (const path of ['/SystemStatus.php', '/graphics/overview.htm', '/graphics/lift_station_3.htm', '/alarms.htm']) {
    const res = await worker.fetch(
      new Request(`https://wtp-01.example.com${path}`, { headers: { Cookie: cookies } }),
      env,
      ctx,
    );
    await flushWaitUntil();
    assert.equal(res.status, 200, `Expected 200 on ${path}`);
  }

  tracker.resetCounts();
  const writeRes = await worker.fetch(
    new Request('https://wtp-01.example.com/api/tags/write', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookies,
      },
      body: JSON.stringify({ target: 'cl2_dose_setpoint_pct', value: 65 }),
    }),
    env,
    ctx,
  );
  await flushWaitUntil();
  assert.ok(writeRes.status === 200 || writeRes.status === 202);
  assert.ok(tracker.dbWriteCount > 0, 'Setpoint write should persist to D1');

  tracker.resetCounts();
  const readRes = await worker.fetch(
    new Request('https://wtp-01.example.com/api/tags/read', { headers: { Cookie: cookies } }),
    env,
    ctx,
  );
  await flushWaitUntil();
  assert.equal(readRes.status, 200);
  assert.equal(tracker.dbWriteCount, 0, 'Telemetry read after write must still have 0 D1 writes');
});

test('bms-hvac: challenge-nonce /login, 429 lockout after 8 rapid failures, /bacnet/objects, /app/dashboard', async () => {
  const { env, ctx, flushWaitUntil } = createMockEnv();

  const loginPageRes = await worker.fetch(new Request('https://bms-hq.example.com/login'), env, ctx);
  await flushWaitUntil();
  assert.equal(loginPageRes.status, 200);
  const cookies = extractCookies(loginPageRes);
  const html = await loginPageRes.text();
  const nonceMatch = html.match(/name=["']bms_nonce["'][^>]*value=["']([^"']+)["']/i) ??
    html.match(/value=["']([^"']+)["'][^>]*name=["']bms_nonce["']/i);
  assert.ok(nonceMatch && nonceMatch[1], 'GET /login should render bms_nonce hidden field');
  const nonce = nonceMatch[1];

  // Valid login with nonce
  const validLogin = await worker.fetch(
    new Request('https://bms-hq.example.com/login', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: cookies,
      },
      body: `username=operator&password=cascade2025&bms_nonce=${encodeURIComponent(nonce)}`,
    }),
    env,
    ctx,
  );
  await flushWaitUntil();
  assert.equal(validLogin.status, 302);
  assert.equal(validLogin.headers.get('location'), '/app/dashboard');

  const bacnetRes = await worker.fetch(
    new Request('https://bms-hq.example.com/bacnet/objects', { headers: { Cookie: cookies } }),
    env,
    ctx,
  );
  await flushWaitUntil();
  assert.equal(bacnetRes.status, 200);
  assert.ok((await bacnetRes.text()).includes('Cascade Civic Center BAS'));

  // 8 rapid failures in a fresh session trigger 429 lockout
  const freshLoginPage = await worker.fetch(new Request('https://bms-hq.example.com/login'), env, ctx);
  await flushWaitUntil();
  const bruteCookies = extractCookies(freshLoginPage);

  let got429 = false;
  for (let i = 1; i <= 8; i++) {
    const failRes = await worker.fetch(
      new Request('https://bms-hq.example.com/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Cookie: bruteCookies,
        },
        body: 'username=admin&password=wrong&bms_nonce=invalid-nonce',
      }),
      env,
      ctx,
    );
    await flushWaitUntil();
    if (failRes.status === 429) {
      got429 = true;
    }
    if (i === 8) {
      assert.equal(failRes.status, 429, '8th rapid failed login should return 429 Too Many Requests');
    }
  }
  assert.ok(got429, 'Expected 429 lockout after 8 rapid login failures');
});

test('solar-der: / 200 dashboard, /settings/export_limit auth gate, and /cgi-bin/network_test.cgi with zero outbound fetch()', async () => {
  const { env, ctx, flushWaitUntil } = createMockEnv();

  const rootRes = await worker.fetch(new Request('https://solar-02.example.com/'), env, ctx);
  await flushWaitUntil();
  assert.equal(rootRes.status, 200);
  let cookies = extractCookies(rootRes);

  // Unauthenticated access to /settings/export_limit is gated (401)
  const unauthGet = await worker.fetch(
    new Request('https://solar-02.example.com/settings/export_limit', {
      headers: { Cookie: cookies },
    }),
    env,
    ctx,
  );
  await flushWaitUntil();
  assert.equal(unauthGet.status, 401);

  const unauthPost = await worker.fetch(
    new Request('https://solar-02.example.com/settings/export_limit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookies },
      body: JSON.stringify({ export_limit_kw: 250 }),
    }),
    env,
    ctx,
  );
  await flushWaitUntil();
  assert.equal(unauthPost.status, 401);

  // Authenticate via POST /login
  const loginRes = await worker.fetch(
    new Request('https://solar-02.example.com/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: cookies },
      body: 'username=gridops&password=solar-demo',
    }),
    env,
    ctx,
  );
  await flushWaitUntil();
  assert.ok(loginRes.status === 200 || loginRes.status === 302);
  cookies = mergeCookieHeader(cookies, loginRes);

  const authedGet = await worker.fetch(
    new Request('https://solar-02.example.com/settings/export_limit', {
      headers: { Cookie: cookies },
    }),
    env,
    ctx,
  );
  await flushWaitUntil();
  assert.equal(authedGet.status, 200);

  const authedPost = await worker.fetch(
    new Request('https://solar-02.example.com/settings/export_limit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookies },
      body: JSON.stringify({ export_limit_kw: 320 }),
    }),
    env,
    ctx,
  );
  await flushWaitUntil();
  assert.ok(authedPost.status === 200 || authedPost.status === 202);

  // Stub globalThis.fetch to prove /cgi-bin/network_test.cgi makes ZERO outbound fetch() calls
  const originalFetch = globalThis.fetch;
  let outboundFetchCalls = 0;
  globalThis.fetch = (async () => {
    outboundFetchCalls += 1;
    throw new Error('Outbound fetch() is strictly forbidden from attacker input');
  }) as typeof fetch;

  try {
    const canaryRes = await worker.fetch(
      new Request('https://solar-02.example.com/cgi-bin/network_test.cgi?host=127.0.0.1', {
        headers: { Cookie: cookies },
      }),
      env,
      ctx,
    );
    await flushWaitUntil();
    assert.equal(canaryRes.status, 200);
    const body = await canaryRes.text();
    assert.ok(body.includes('127.0.0.1') || body.toLowerCase().includes('ping'));
    assert.equal(outboundFetchCalls, 0, 'Must make ZERO outbound fetch() calls');
  } finally {
    globalThis.fetch = originalFetch;
  }
});
