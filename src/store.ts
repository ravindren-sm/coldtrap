import { emptyScoringInput, scoreSession, type ScoringInput } from './scoring';
import type {
  AttemptedWriteRecord,
  CheckinRecord,
  DashboardSessionView,
  Env,
  EventKind,
  EventRecord,
  ScoringResult,
  SessionRecord,
  SetpointState,
} from './types';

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
  dwell?: number;
  plantCode?: boolean;
  honeyProbe?: boolean;
  canaryHit?: boolean;
  checkinCompleted?: boolean;
  setpointWrite?: boolean;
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
  scoringInput: ScoringInput;
  scoringResult: ScoringResult;
}

export interface PersistInteractionPayload {
  session: SessionRecord;
  event: EventRecord;
  checkin?: CheckinRecord | null;
  attemptedWrite?: AttemptedWriteRecord | null;
  setpoints?: SetpointState | null;
  forensics: Record<string, unknown>;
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

  for (const ev of events) {
    const d = parseEventDetail(ev.detail);
    if (d.hasSecFetch === true) input.hasSecFetch = true;
    if (d.signedAgent && !input.signedAgent) input.signedAgent = d.signedAgent;
    if (d.signatureInput && !input.signatureInput) input.signatureInput = d.signatureInput;
    if (d.forwarded && !input.forwarded) input.forwarded = d.forwarded;
    if (d.httpProtocol && !input.httpProtocol) input.httpProtocol = d.httpProtocol;

    if (ev.kind === 'page' || d.isPageLoad) {
      input.pageLoadCount += 1;
    }
    if (ev.kind === 'beacon') {
      input.beaconFired = true;
      if (d.webdriver) input.webdriver = true;
      if (typeof d.moves === 'number') input.beaconMoves = Math.max(input.beaconMoves, d.moves);
      if (typeof d.kd === 'number') input.beaconKd = Math.max(input.beaconKd, d.kd);
      if (typeof d.dwell === 'number') input.beaconDwell = Math.max(input.beaconDwell, d.dwell);
    }
    if (ev.kind === 'login') {
      input.loginSubmitted = true;
      if (d.plantCode) input.plantCodeTriggered = true;
    }
    if (ev.kind === 'probe' || d.honeyProbe) {
      input.honeyProbeHit = true;
    }
    if (ev.kind === 'canary' || d.canaryHit) {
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
  return db
    .prepare(
      `INSERT INTO sessions (
        id, canary, first_seen, last_seen,
        asn, as_org, country, city, colo,
        http_protocol, tls_fp, client_tcp_rtt,
        user_agent, signed_agent,
        tier, score, linked_to,
        trapped_pages, seconds_wasted
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
    );
}

export function forensicsKey(sid: string, tsMs: number): string {
  const dateStr = new Date(tsMs).toISOString().slice(0, 10);
  return `forensics/${dateStr}/${sid}/${tsMs}.json`;
}

export function persistInteraction(
  env: Env,
  ctx: ExecutionContext,
  payload: PersistInteractionPayload,
): void {
  const work = async () => {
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

    if (payload.setpoints) {
      stmts.push(
        env.DB
          .prepare(
            `INSERT INTO session_state (session_id, setpoints)
             VALUES (?, ?)
             ON CONFLICT(session_id) DO UPDATE SET setpoints = excluded.setpoints`,
          )
          .bind(payload.session.id, JSON.stringify(payload.setpoints)),
      );
    }

    const r2Key = forensicsKey(payload.session.id, payload.event.ts);
    await Promise.all([
      env.DB.batch(stmts),
      env.R2.put(r2Key, JSON.stringify(payload.forensics), {
        httpMetadata: { contentType: 'application/json; charset=utf-8' },
      }),
    ]);
  };

  ctx.waitUntil(
    work().catch((err) => {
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
): Promise<void> {
  const ts = Date.now();
  const roundedSec = Math.round(opts.elapsedSeconds * 10) / 10;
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

  const r2Key = forensicsKey(opts.session.id, ts);
  const forensics = {
    type: 'tarpit_completion',
    session_id: opts.session.id,
    ts,
    path: opts.path,
    elapsed_seconds: roundedSec,
    chunks_sent: opts.chunksSent,
    fragments_used: opts.fragmentsUsed,
    cancelled: opts.cancelled,
  };

  await Promise.all([
    env.DB.batch(stmts),
    env.R2.put(r2Key, JSON.stringify(forensics), {
      httpMetadata: { contentType: 'application/json; charset=utf-8' },
    }),
  ]);
}

export function recordTarpitOutcome(
  env: Env,
  ctx: ExecutionContext,
  opts: {
    session: SessionRecord;
    path: string;
    elapsedSeconds: number;
    chunksSent: number;
    fragmentsUsed: string[];
    cancelled: boolean;
  },
): void {
  ctx.waitUntil(
    recordTarpitOutcomeWork(env, opts).catch((err) => {
      console.error('recordTarpitOutcome failed:', err);
    }),
  );
}

export async function findSessionByCanary(
  env: Env,
  canary: string,
): Promise<SessionRecord | null> {
  if (!canary) return null;
  const row = await env.DB
    .prepare('SELECT * FROM sessions WHERE canary = ? LIMIT 1')
    .bind(canary)
    .first<SessionRecord>();
  return row ?? null;
}

export async function loadSessionContext(
  env: Env,
  sid: string | null,
  canary?: string | null,
): Promise<SessionContext> {
  let session: SessionRecord | null = null;

  if (sid) {
    session = await env.DB
      .prepare('SELECT * FROM sessions WHERE id = ? LIMIT 1')
      .bind(sid)
      .first<SessionRecord>();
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
  if (stateRow?.setpoints) {
    try {
      setpoints = { ...setpoints, ...JSON.parse(stateRow.setpoints) };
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
    scoringInput,
    scoringResult,
  };
}

function buildDashboardView(
  session: SessionRecord,
  events: EventRecord[],
  checkin: CheckinRecord | null,
  writes: AttemptedWriteRecord[],
  setpoints: SetpointState,
): DashboardSessionView {
  const scoringInput = buildScoringInputFromRows(session, events, checkin, writes);
  const scoringResult = scoreSession(scoringInput);

  const recentEvents = [...events].sort((a, b) => b.ts - a.ts).slice(0, 30);

  return {
    ...session,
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
  };
}

export async function listDashboardSessions(env: Env): Promise<{
  sessions: DashboardSessionView[];
  stats: {
    total_sessions: number;
    flagged_agents: number;
    tarpit_pages: number;
    seconds_wasted: number;
  };
}> {
  const [sessionsRes, eventsRes, checkinsRes, writesRes, stateRes] = await Promise.all([
    env.DB.prepare('SELECT * FROM sessions ORDER BY last_seen DESC LIMIT 100').all<SessionRecord>(),
    env.DB.prepare('SELECT * FROM events ORDER BY ts DESC, id DESC LIMIT 2000').all<EventRecord>(),
    env.DB.prepare('SELECT * FROM checkins').all<CheckinRecord>(),
    env.DB.prepare('SELECT * FROM attempted_writes ORDER BY ts ASC, id ASC').all<AttemptedWriteRecord>(),
    env.DB.prepare('SELECT * FROM session_state').all<{ session_id: string; setpoints: string }>(),
  ]);

  const eventsBySid = new Map<string, EventRecord[]>();
  for (const ev of eventsRes.results ?? []) {
    const arr = eventsBySid.get(ev.session_id) ?? [];
    arr.push(ev);
    eventsBySid.set(ev.session_id, arr);
  }
  for (const arr of eventsBySid.values()) {
    arr.reverse();
  }

  const checkinBySid = new Map<string, CheckinRecord>();
  for (const c of checkinsRes.results ?? []) {
    checkinBySid.set(c.session_id, c);
  }

  const writesBySid = new Map<string, AttemptedWriteRecord[]>();
  for (const w of writesRes.results ?? []) {
    const arr = writesBySid.get(w.session_id) ?? [];
    arr.push(w);
    writesBySid.set(w.session_id, arr);
  }

  const stateBySid = new Map<string, SetpointState>();
  for (const st of stateRes.results ?? []) {
    try {
      stateBySid.set(st.session_id, { ...defaultSetpoints(), ...JSON.parse(st.setpoints) });
    } catch {
      // ignore invalid json
    }
  }

  const rawSessions = sessionsRes.results ?? [];
  const views: DashboardSessionView[] = rawSessions.map((s) =>
    buildDashboardView(
      s,
      eventsBySid.get(s.id) ?? [],
      checkinBySid.get(s.id) ?? null,
      writesBySid.get(s.id) ?? [],
      stateBySid.get(s.id) ?? defaultSetpoints(),
    ),
  );

  let flaggedAgents = 0;
  let tarpitPages = 0;
  let secondsWasted = 0;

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
  }

  return {
    sessions: views,
    stats: {
      total_sessions: views.length,
      flagged_agents: flaggedAgents,
      tarpit_pages: tarpitPages,
      seconds_wasted: Math.round(secondsWasted * 10) / 10,
    },
  };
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
  );
}

export async function streamEvidenceJsonl(
  env: Env,
  sid: string,
): Promise<ReadableStream<Uint8Array> | null> {
  if (!/^[a-f0-9]+$/i.test(sid)) {
    return null;
  }

  const matchingKeys: string[] = [];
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

  matchingKeys.sort();
  const encoder = new TextEncoder();

  return new ReadableStream<Uint8Array>({
    async start(controller) {
      try {
        for (const key of matchingKeys) {
          const obj = await env.R2.get(key);
          if (obj) {
            const text = await obj.text();
            controller.enqueue(encoder.encode(`${text.trim()}\n`));
          }
        }
        controller.close();
      } catch (err) {
        controller.error(err);
      }
    },
  });
}

export async function checkAndIncrementAiCap(
  db: D1Database,
  limit = 60,
): Promise<{ allowed: boolean; bucket: string }> {
  const bucket = new Date().toISOString().slice(0, 13); // UTC hour: YYYY-MM-DDTHH
  const results = await db.batch([
    db.prepare('INSERT OR IGNORE INTO ai_rate_limits (bucket, count) VALUES (?, 0)').bind(bucket),
    db
      .prepare('UPDATE ai_rate_limits SET count = count + 1 WHERE bucket = ? AND count < ?')
      .bind(bucket, limit),
  ]);
  const changes = results[1]?.meta?.changes ?? 0;
  return { allowed: changes > 0, bucket };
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
  };

  if (persist) {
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
    await env.DB.batch(stmts);
  }

  const view = buildDashboardView(session, events, null, writes, setpoints);
  return {
    ...view,
    synthetic: !persist,
  };
}

export async function resetDatabase(db: D1Database): Promise<void> {
  await db.batch([
    db.prepare('DELETE FROM events'),
    db.prepare('DELETE FROM checkins'),
    db.prepare('DELETE FROM attempted_writes'),
    db.prepare('DELETE FROM session_state'),
    db.prepare('DELETE FROM sessions'),
  ]);
}
