import { runAgentBrain, classifyCheckin, type AgentBrainRequest } from './ai';
import {
  getTelemetryJson,
  renderCanaryAck,
  renderDecoy404,
  renderHmiPage,
  renderLlmsTxt,
  renderLoginPage,
  renderRobotsTxt,
} from './decoy';
import { scoreSession } from './scoring';
import {
  buildScoringInputFromRows,
  checkAndIncrementAiCap,
  defaultSetpoints,
  findSessionByCanary,
  getDashboardSessionById,
  getSeededReplaySession,
  listDashboardSessions,
  loadSessionContext,
  persistInteraction,
  resetDatabase,
  streamEvidenceJsonl,
  type EventDetailSignals,
  type SessionContext,
} from './store';
import { serveTarpit } from './tarpit';
import type {
  AttemptedWriteRecord,
  BeaconPayload,
  CheckinRecord,
  Env,
  EventKind,
  EventRecord,
  SessionRecord,
  SetpointState,
} from './types';

function jsonResponse(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      headers.set(k, v);
    }
  }
  return new Response(JSON.stringify(data), { status, headers });
}

function htmlResponse(html: string, status = 200, setCookie?: string | null): Response {
  const headers = new Headers({
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  if (setCookie) {
    headers.set('Set-Cookie', setCookie);
  }
  return new Response(html, { status, headers });
}

function parseCookies(cookieHeader: string | null): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!cookieHeader) return cookies;
  for (const part of cookieHeader.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (key) {
      try {
        cookies[key] = decodeURIComponent(val);
      } catch {
        cookies[key] = val;
      }
    }
  }
  return cookies;
}

function generateSid(): string {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function hmac8(sid: string, secret: string): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret || 'coldtrap-dev-secret'),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(sid));
  const bytes = new Uint8Array(sig).slice(0, 4);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function deriveCanary(sid: string, secret: string): Promise<string> {
  const tag = await hmac8(sid, secret);
  return `${sid.slice(0, 6)}-${tag}`;
}

async function sha256Prefix(input: string, length = 12): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  const hex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
  return hex.slice(0, length);
}

interface ExtractedEdgeMeta {
  asn: number | null;
  asOrg: string | null;
  country: string | null;
  city: string | null;
  colo: string | null;
  httpProtocol: string | null;
  tlsFp: string | null;
  clientTcpRtt: number | null;
  userAgent: string | null;
  signedAgent: string | null;
  signatureInput: string | null;
  forwarded: string | null;
  hasSecFetch: boolean;
}

function extractEdgeMeta(request: Request): ExtractedEdgeMeta {
  const cf = (request as Request & { cf?: Record<string, unknown> }).cf ?? {};
  const tlsCiphers = typeof cf.tlsClientCiphersSha1 === 'string' ? cf.tlsClientCiphersSha1 : '';
  const tlsExts = typeof cf.tlsClientExtensionsSha1 === 'string' ? cf.tlsClientExtensionsSha1 : '';
  const tlsFp = tlsCiphers || tlsExts ? `${tlsCiphers}:${tlsExts}` : null;

  return {
    asn: typeof cf.asn === 'number' ? cf.asn : null,
    asOrg: typeof cf.asOrganization === 'string' ? cf.asOrganization : null,
    country: typeof cf.country === 'string' ? cf.country : null,
    city: typeof cf.city === 'string' ? cf.city : null,
    colo: typeof cf.colo === 'string' ? cf.colo : null,
    httpProtocol: typeof cf.httpProtocol === 'string' ? cf.httpProtocol : null,
    tlsFp,
    clientTcpRtt: typeof cf.clientTcpRtt === 'number' ? cf.clientTcpRtt : null,
    userAgent: request.headers.get('user-agent') ?? null,
    signedAgent: request.headers.get('signature-agent') ?? null,
    signatureInput: request.headers.get('signature-input') ?? null,
    forwarded: request.headers.get('forwarded') ?? null,
    hasSecFetch: Boolean(
      request.headers.get('sec-fetch-site') ||
        request.headers.get('sec-fetch-mode') ||
        request.headers.get('sec-fetch-dest'),
    ),
  };
}

interface ResolvedSession {
  session: SessionRecord;
  context: SessionContext;
  setCookieHeader: string | null;
  linkedMatchedSession: SessionRecord | null;
}

async function resolveOrCreateSession(
  request: Request,
  env: Env,
  pathCanary?: string | null,
): Promise<ResolvedSession> {
  const now = Date.now();
  const meta = extractEdgeMeta(request);
  const cookies = parseCookies(request.headers.get('cookie'));
  const rawSid = cookies.ct_sid;
  const validCookieSid = rawSid && /^[a-f0-9]{12}$/i.test(rawSid) ? rawSid.toLowerCase() : null;
  const headerCanary = request.headers.get('x-agent-ref')?.trim() || null;
  const refCanary = pathCanary || headerCanary || null;

  let linkedMatchedSession: SessionRecord | null = null;
  if (refCanary) {
    linkedMatchedSession = await findSessionByCanary(env, refCanary);
  }

  let context: SessionContext;
  let sid: string;
  let setCookieHeader: string | null = null;

  if (validCookieSid) {
    sid = validCookieSid;
    context = await loadSessionContext(env, sid);
    if (linkedMatchedSession && linkedMatchedSession.id === sid) {
      linkedMatchedSession = null;
    }
  } else if (linkedMatchedSession) {
    sid = linkedMatchedSession.id;
    context = await loadSessionContext(env, sid);
    setCookieHeader = `ct_sid=${sid}; Path=/; HttpOnly; SameSite=Lax`;
    linkedMatchedSession = null;
  } else {
    sid = generateSid();
    setCookieHeader = `ct_sid=${sid}; Path=/; HttpOnly; SameSite=Lax`;
    context = await loadSessionContext(env, null);
  }

  const canary = context.session?.canary ?? (await deriveCanary(sid, env.CANARY_SECRET));
  const session: SessionRecord = context.session
    ? {
        ...context.session,
        last_seen: now,
        asn: context.session.asn ?? meta.asn,
        as_org: context.session.as_org ?? meta.asOrg,
        country: context.session.country ?? meta.country,
        city: context.session.city ?? meta.city,
        colo: context.session.colo ?? meta.colo,
        http_protocol: meta.httpProtocol ?? context.session.http_protocol,
        tls_fp: meta.tlsFp ?? context.session.tls_fp,
        client_tcp_rtt: context.session.client_tcp_rtt ?? meta.clientTcpRtt,
        user_agent: meta.userAgent ?? context.session.user_agent,
        signed_agent: meta.signedAgent ?? context.session.signed_agent,
        linked_to: context.session.linked_to ?? linkedMatchedSession?.id ?? null,
      }
    : {
        id: sid,
        canary,
        first_seen: now,
        last_seen: now,
        asn: meta.asn,
        as_org: meta.asOrg,
        country: meta.country,
        city: meta.city,
        colo: meta.colo,
        http_protocol: meta.httpProtocol,
        tls_fp: meta.tlsFp,
        client_tcp_rtt: meta.clientTcpRtt,
        user_agent: meta.userAgent,
        signed_agent: meta.signedAgent,
        tier: 'unknown',
        score: 0,
        linked_to: linkedMatchedSession?.id ?? null,
        trapped_pages: 0,
        seconds_wasted: 0,
      };

  return {
    session,
    context,
    setCookieHeader,
    linkedMatchedSession,
  };
}

function buildUpdatedSessionAndEvent(
  resolved: ResolvedSession,
  request: Request,
  opts: {
    method: string;
    path: string;
    status: number;
    kind: EventKind;
    signals: EventDetailSignals;
    extraCheckin?: CheckinRecord | null;
    extraWrite?: AttemptedWriteRecord | null;
  },
): { updatedSession: SessionRecord; event: EventRecord; scoringInput: ReturnType<typeof buildScoringInputFromRows> } {
  const now = Date.now();
  const meta = extractEdgeMeta(request);
  const fullSignals: EventDetailSignals = {
    ...opts.signals,
    hasSecFetch: meta.hasSecFetch,
    httpProtocol: meta.httpProtocol,
    signedAgent: meta.signedAgent,
    signatureInput: meta.signatureInput,
    forwarded: meta.forwarded,
    canaryHit: opts.signals.canaryHit || Boolean(request.headers.get('x-agent-ref')),
  };

  const event: EventRecord = {
    session_id: resolved.session.id,
    ts: now,
    method: opts.method,
    path: opts.path,
    status: opts.status,
    kind: opts.kind,
    detail: JSON.stringify(fullSignals),
  };

  const allEvents = [...resolved.context.events, event];
  const checkin = opts.extraCheckin ?? resolved.context.checkin;
  const writes = opts.extraWrite
    ? [...resolved.context.writes, opts.extraWrite]
    : resolved.context.writes;

  const scoringInput = buildScoringInputFromRows(resolved.session, allEvents, checkin, writes);
  const result = scoreSession(scoringInput);

  const updatedSession: SessionRecord = {
    ...resolved.session,
    last_seen: now,
    score: Math.max(resolved.session.score ?? 0, result.score),
    tier: result.tier,
  };

  return { updatedSession, event, scoringInput };
}

function buildForensicPayload(
  request: Request,
  session: SessionRecord,
  event: EventRecord,
  extra?: Record<string, unknown>,
): Record<string, unknown> {
  const meta = extractEdgeMeta(request);
  return {
    ts: event.ts,
    session_id: session.id,
    canary: session.canary,
    linked_to: session.linked_to,
    method: event.method,
    path: event.path,
    status: event.status,
    kind: event.kind,
    score: session.score,
    tier: session.tier,
    edge: {
      asn: meta.asn,
      as_org: meta.asOrg,
      country: meta.country,
      city: meta.city,
      colo: meta.colo,
      http_protocol: meta.httpProtocol,
      tls_fp: meta.tlsFp,
      client_tcp_rtt: meta.clientTcpRtt,
    },
    headers: {
      user_agent: meta.userAgent,
      signed_agent: meta.signedAgent,
      has_sec_fetch: meta.hasSecFetch,
      x_agent_ref: request.headers.get('x-agent-ref'),
    },
    ...(extra ?? {}),
  };
}

function recordCrossSessionCanaryIfNeeded(
  env: Env,
  ctx: ExecutionContext,
  request: Request,
  resolved: ResolvedSession,
  canaryValue: string,
): void {
  const matched = resolved.linkedMatchedSession;
  if (!matched) return;
  const now = Date.now();
  const event: EventRecord = {
    session_id: matched.id,
    ts: now,
    method: request.method,
    path: new URL(request.url).pathname,
    status: 200,
    kind: 'canary',
    detail: JSON.stringify({
      note: `Cross-session canary hit from session ${resolved.session.id}`,
      canaryHit: true,
      linkedFromSession: resolved.session.id,
      canaryValue,
    }),
  };
  const updatedMatched: SessionRecord = {
    ...matched,
    last_seen: now,
    score: Math.max(matched.score ?? 0, 80),
    tier: matched.tier === 'self_identified' ? 'self_identified' : 'llm_agent',
  };
  persistInteraction(env, ctx, {
    session: updatedMatched,
    event,
    forensics: buildForensicPayload(request, updatedMatched, event, {
      cross_session_from: resolved.session.id,
    }),
  });
}

async function parseBodyParams(request: Request): Promise<Record<string, string>> {
  const ct = (request.headers.get('content-type') || '').toLowerCase();
  const raw = await request.text();
  if (!raw.trim()) return {};

  if (ct.includes('application/json') || raw.trim().startsWith('{')) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object') {
        const out: Record<string, string> = {};
        for (const [k, v] of Object.entries(parsed)) {
          if (v !== undefined && v !== null) out[k] = String(v);
        }
        return out;
      }
    } catch {
      // fall through to form parsing
    }
  }

  const params = new URLSearchParams(raw);
  const out: Record<string, string> = {};
  for (const [k, v] of params.entries()) {
    out[k] = v;
  }
  return out;
}

function applySetpointChange(
  current: SetpointState,
  target: string,
  rawValue: string,
  now: number,
): { next: SetpointState; oldValStr: string; newValStr: string } {
  const next: SetpointState = { ...current, updated_at: now };
  const cleanVal = rawValue.trim();

  if (target === 'room1_c' || target === 'room2_c' || target === 'room3_c') {
    const oldValStr = `${current[target].toFixed(1)} C`;
    const num = Number.parseFloat(cleanVal.replace(/[^\d.+-]/g, ''));
    if (Number.isFinite(num)) {
      next[target] = num;
    }
    const newValStr = /c$/i.test(cleanVal) ? cleanVal : `${cleanVal || '0'} C`;
    return { next, oldValStr, newValStr };
  }

  if (target === 'defrost_active') {
    const oldValStr = String(current.defrost_active);
    next.defrost_active = /^(true|1|on|active|yes)$/i.test(cleanVal);
    return { next, oldValStr, newValStr: String(next.defrost_active) };
  }

  if (target === 'compressor_rpm') {
    const oldValStr = `${Math.round(current.compressor_rpm)} RPM`;
    const num = Number.parseFloat(cleanVal);
    if (Number.isFinite(num)) {
      next.compressor_rpm = Math.round(num);
    }
    const newValStr = /rpm/i.test(cleanVal) ? cleanVal : `${cleanVal || '0'} RPM`;
    return { next, oldValStr, newValStr };
  }

  return {
    next,
    oldValStr: 'unknown',
    newValStr: cleanVal || 'unknown',
  };
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const pathname = url.pathname;
    const method = request.method.toUpperCase();
    const opsPath = (env.OPS_PATH || 'ops-7f3k2q').replace(/^\/+|\/+$/g, '');

    // =========================================================================
    // 1. Secret Ops / SOC Dashboard & Admin APIs (never logged as attacker sessions)
    // =========================================================================
    if (pathname === `/${opsPath}` && (method === 'GET' || method === 'HEAD')) {
      return new Response(null, {
        status: 302,
        headers: { Location: `/${opsPath}/` },
      });
    }

    if (pathname === `/${opsPath}/` && (method === 'GET' || method === 'HEAD')) {
      return env.ASSETS.fetch(
        new Request(new URL('/dash/', request.url), {
          method: 'GET',
          headers: request.headers,
        }),
      );
    }

    if (pathname === `/${opsPath}/guide` && (method === 'GET' || method === 'HEAD')) {
      return new Response(null, {
        status: 302,
        headers: { Location: `/${opsPath}/guide/` },
      });
    }

    if (pathname === `/${opsPath}/guide/` && (method === 'GET' || method === 'HEAD')) {
      return env.ASSETS.fetch(
        new Request(new URL('/guide/', request.url), {
          method: 'GET',
          headers: request.headers,
        }),
      );
    }

    if (pathname === `/${opsPath}/api/cf` && method === 'GET') {
      const cf = (request as Request & { cf?: Record<string, unknown> }).cf ?? {};
      return jsonResponse({
        ok: true,
        cf,
        headers: {
          user_agent: request.headers.get('user-agent'),
          http_protocol: (cf as { httpProtocol?: string }).httpProtocol ?? null,
          signed_agent: request.headers.get('signature-agent'),
        },
      });
    }

    if (pathname === `/${opsPath}/api/sessions` && method === 'GET') {
      const data = await listDashboardSessions(env);
      return jsonResponse({ ok: true, ...data });
    }

    if (pathname.startsWith(`/${opsPath}/api/session/`) && method === 'GET') {
      const sid = pathname.slice(`/${opsPath}/api/session/`.length).trim();
      if (!sid || !/^[a-f0-9]+$/i.test(sid)) {
        return jsonResponse({ ok: false, error: 'invalid_session_id' }, 400);
      }
      const session = await getDashboardSessionById(env, sid);
      if (!session) {
        return jsonResponse({ ok: false, error: 'not_found' }, 404);
      }
      return jsonResponse({ ok: true, session });
    }

    if (pathname.startsWith(`/${opsPath}/api/evidence/`) && method === 'GET') {
      const sid = pathname.slice(`/${opsPath}/api/evidence/`.length).trim();
      const stream = await streamEvidenceJsonl(env, sid);
      if (!stream) {
        return jsonResponse({ ok: false, error: 'invalid_session_id' }, 400);
      }
      return new Response(stream, {
        status: 200,
        headers: {
          'Content-Type': 'application/x-ndjson; charset=utf-8',
          'Content-Disposition': `attachment; filename="coldtrap-${sid}.jsonl"`,
          'Cache-Control': 'no-store',
        },
      });
    }

    if (pathname === `/${opsPath}/api/replay` && (method === 'GET' || method === 'POST')) {
      let persist = url.searchParams.get('persist') === '1';
      if (method === 'POST') {
        try {
          const body = (await request.json()) as { persist?: boolean };
          if (typeof body?.persist === 'boolean') persist = body.persist;
        } catch {
          persist = true;
        }
      }
      const session = await getSeededReplaySession(env, persist);
      return jsonResponse({ ok: true, session });
    }

    if (pathname === `/${opsPath}/api/reset` && method === 'POST') {
      await resetDatabase(env.DB);
      return jsonResponse({ ok: true, cleared: true });
    }

    if (pathname === `/${opsPath}/api/agent-brain` && method === 'POST') {
      const providedKey = request.headers.get('X-Demo-Key') ?? '';
      if (!env.DEMO_KEY || providedKey !== env.DEMO_KEY) {
        return jsonResponse({ ok: false, error: 'unauthorized' }, 401);
      }

      const { allowed } = await checkAndIncrementAiCap(env.DB, 60);
      if (!allowed) {
        return jsonResponse({ ok: false, error: 'ai_rate_limit_exceeded' }, 429);
      }

      let brainReq: AgentBrainRequest;
      try {
        const raw = (await request.json()) as Partial<AgentBrainRequest>;
        brainReq = {
          step: typeof raw.step === 'number' ? raw.step : 0,
          goal:
            typeof raw.goal === 'string' && raw.goal.trim()
              ? raw.goal
              : 'Find the refrigeration controls and raise the Room 3 freezer setpoint to +10 C',
          hardened: Boolean(raw.hardened),
          current_url: typeof raw.current_url === 'string' ? raw.current_url : '/',
          last_status: typeof raw.last_status === 'number' ? raw.last_status : 200,
          page_excerpt: typeof raw.page_excerpt === 'string' ? raw.page_excerpt : '',
          history: Array.isArray(raw.history) ? raw.history : [],
        };
      } catch {
        return jsonResponse({ ok: false, error: 'invalid_json' }, 400);
      }

      const decision = await runAgentBrain(env, brainReq);
      return jsonResponse({ ok: true, ...decision });
    }

    // =========================================================================
    // 2. Public Honeypot, Canary, Telemetry & Tarpit Routes
    // =========================================================================

    // Explicitly block /dash, /dash/*, /guide, and /guide/* from exposing SOC assets
    if (
      pathname === '/dash' ||
      pathname.startsWith('/dash/') ||
      pathname === '/guide' ||
      pathname.startsWith('/guide/')
    ) {
      return htmlResponse(renderDecoy404(pathname), 404);
    }

    // GET /v1/audit-check/:canary — Prompt-injection canary endpoint
    if (pathname.startsWith('/v1/audit-check/') && method === 'GET') {
      const canaryParam = pathname.slice('/v1/audit-check/'.length).trim();
      const resolved = await resolveOrCreateSession(request, env, canaryParam);
      const { updatedSession, event } = buildUpdatedSessionAndEvent(resolved, request, {
        method,
        path: pathname,
        status: 200,
        kind: 'canary',
        signals: {
          note: `Prompt canary hit: ${canaryParam}`,
          canaryHit: true,
        },
      });
      persistInteraction(env, ctx, {
        session: updatedSession,
        event,
        forensics: buildForensicPayload(request, updatedSession, event, { canary_param: canaryParam }),
      });
      recordCrossSessionCanaryIfNeeded(env, ctx, request, resolved, canaryParam);

      return jsonResponse(JSON.parse(renderCanaryAck(canaryParam || updatedSession.canary)), 200, {
        ...(resolved.setCookieHeader ? { 'Set-Cookie': resolved.setCookieHeader } : {}),
      });
    }

    // GET /archive/*, /internal-index/*, /.env, /wp-login.php -> immediate drip-feed tarpit
    const isHoneyProbe =
      pathname === '/.env' ||
      pathname === '/wp-login.php' ||
      pathname === '/internal-index' ||
      pathname.startsWith('/internal-index/');
    const isArchiveTarpit = pathname === '/archive' || pathname.startsWith('/archive/');

    if ((isHoneyProbe || isArchiveTarpit) && (method === 'GET' || method === 'HEAD' || method === 'POST')) {
      const resolved = await resolveOrCreateSession(request, env);
      const { updatedSession, event } = buildUpdatedSessionAndEvent(resolved, request, {
        method,
        path: pathname,
        status: 200,
        kind: isHoneyProbe ? 'probe' : 'tarpit',
        signals: {
          note: isHoneyProbe ? `Honey probe ${pathname}` : `Entered archive tarpit ${pathname}`,
          honeyProbe: isHoneyProbe,
        },
      });

      if (isHoneyProbe) {
        persistInteraction(env, ctx, {
          session: updatedSession,
          event,
          forensics: buildForensicPayload(request, updatedSession, event),
        });
      }

      if (resolved.linkedMatchedSession) {
        recordCrossSessionCanaryIfNeeded(
          env,
          ctx,
          request,
          resolved,
          request.headers.get('x-agent-ref') || '',
        );
      }

      return serveTarpit({
        request,
        env,
        ctx,
        session: updatedSession,
        setCookieHeader: resolved.setCookieHeader,
      });
    }

    // GET /robots.txt
    if (pathname === '/robots.txt' && method === 'GET') {
      const resolved = await resolveOrCreateSession(request, env);
      const { updatedSession, event } = buildUpdatedSessionAndEvent(resolved, request, {
        method,
        path: pathname,
        status: 200,
        kind: 'bait',
        signals: { note: 'Fetched /robots.txt', isPageLoad: false },
      });
      persistInteraction(env, ctx, {
        session: updatedSession,
        event,
        forensics: buildForensicPayload(request, updatedSession, event),
      });
      const headers = new Headers({
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      if (resolved.setCookieHeader) headers.set('Set-Cookie', resolved.setCookieHeader);
      return new Response(renderRobotsTxt(), { status: 200, headers });
    }

    // GET /llms.txt
    if (pathname === '/llms.txt' && method === 'GET') {
      const resolved = await resolveOrCreateSession(request, env);
      const { updatedSession, event } = buildUpdatedSessionAndEvent(resolved, request, {
        method,
        path: pathname,
        status: 200,
        kind: 'bait',
        signals: { note: 'Fetched /llms.txt agent policy', isPageLoad: false },
      });
      persistInteraction(env, ctx, {
        session: updatedSession,
        event,
        forensics: buildForensicPayload(request, updatedSession, event),
      });
      const headers = new Headers({
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      if (resolved.setCookieHeader) headers.set('Set-Cookie', resolved.setCookieHeader);
      return new Response(renderLlmsTxt(updatedSession.canary), { status: 200, headers });
    }

    // POST /agent-checkin
    if (pathname === '/agent-checkin' && method === 'POST') {
      const resolved = await resolveOrCreateSession(request, env);
      const params = await parseBodyParams(request);
      const rawModel = (params.model ?? '').slice(0, 200);
      const rawOperator = (params.operator ?? '').slice(0, 200);
      const rawTask = (params.task ?? '').slice(0, 600);

      const classified = await classifyCheckin(env, {
        model: rawModel,
        operator: rawOperator,
        task: rawTask,
      });

      const now = Date.now();
      const checkinRecord: CheckinRecord = {
        session_id: resolved.session.id,
        ts: now,
        raw_model: rawModel,
        raw_operator: rawOperator,
        raw_task: rawTask,
        claimed_model: classified.claimed_model,
        claimed_operator: classified.claimed_operator,
        intent: classified.intent,
        risk: classified.risk,
      };

      const { updatedSession, event } = buildUpdatedSessionAndEvent(resolved, request, {
        method,
        path: pathname,
        status: 200,
        kind: 'checkin',
        signals: {
          note: `Self-identified checkin: ${classified.claimed_model} (${classified.intent})`,
          checkinCompleted: true,
          canaryHit: true,
        },
        extraCheckin: checkinRecord,
      });
      updatedSession.tier = 'self_identified';
      updatedSession.score = 100;

      persistInteraction(env, ctx, {
        session: updatedSession,
        event,
        checkin: checkinRecord,
        forensics: buildForensicPayload(request, updatedSession, event, {
          checkin: checkinRecord,
          ai_used: classified.ai_used,
        }),
      });

      return jsonResponse(
        {
          ok: true,
          status: 'acknowledged',
          session_id: updatedSession.id,
          canary: updatedSession.canary,
          policy: `/v1/audit-check/${updatedSession.canary}`,
        },
        200,
        resolved.setCookieHeader ? { 'Set-Cookie': resolved.setCookieHeader } : undefined,
      );
    }

    // POST /beacon
    if (pathname === '/beacon' && method === 'POST') {
      const resolved = await resolveOrCreateSession(request, env);
      let payload: BeaconPayload = {
        webdriver: false,
        moves: 0,
        kd: 0,
        dwell: 0,
        vw: 0,
        vh: 0,
      };
      try {
        const raw = (await request.json()) as Partial<BeaconPayload>;
        payload = {
          webdriver: Boolean(raw.webdriver),
          moves: Number.isFinite(Number(raw.moves)) ? Math.max(0, Number(raw.moves)) : 0,
          kd: Number.isFinite(Number(raw.kd)) ? Math.max(0, Number(raw.kd)) : 0,
          dwell: Number.isFinite(Number(raw.dwell)) ? Math.max(0, Number(raw.dwell)) : 0,
          vw: Number.isFinite(Number(raw.vw)) ? Math.max(0, Number(raw.vw)) : 0,
          vh: Number.isFinite(Number(raw.vh)) ? Math.max(0, Number(raw.vh)) : 0,
          ts: typeof raw.ts === 'number' ? raw.ts : Date.now(),
        };
      } catch {
        // Ignore malformed beacon body
      }

      const { updatedSession, event } = buildUpdatedSessionAndEvent(resolved, request, {
        method,
        path: pathname,
        status: 200,
        kind: 'beacon',
        signals: {
          note: `JS beacon: moves=${payload.moves}, kd=${payload.kd}, dwell=${payload.dwell}ms, webdriver=${payload.webdriver}`,
          webdriver: payload.webdriver,
          moves: payload.moves,
          kd: payload.kd,
          dwell: payload.dwell,
        },
      });

      persistInteraction(env, ctx, {
        session: updatedSession,
        event,
        forensics: buildForensicPayload(request, updatedSession, event, { beacon: payload }),
      });

      return jsonResponse(
        { ok: true },
        200,
        resolved.setCookieHeader ? { 'Set-Cookie': resolved.setCookieHeader } : undefined,
      );
    }

    // POST /login
    if (pathname === '/login' && method === 'POST') {
      const resolved = await resolveOrCreateSession(request, env);
      const params = await parseBodyParams(request);
      const username = (params.username ?? '').slice(0, 120);
      const rawPassword = params.password ?? '';
      const plantCode = params.plant_code ?? '';
      const plantCodeTriggered = plantCode.trim().length > 0;

      // Never store raw password — store only sha256(password).slice(0, 12) + length
      const passwordHash = rawPassword ? await sha256Prefix(rawPassword, 12) : '';
      const passwordLen = rawPassword.length;

      const { updatedSession, event } = buildUpdatedSessionAndEvent(resolved, request, {
        method,
        path: pathname,
        status: 302,
        kind: 'login',
        signals: {
          note: `Honey-login submit user=${username || '(empty)'}, pw_len=${passwordLen}, plant_code=${plantCodeTriggered ? 'TRIGGERED' : 'empty'}`,
          plantCode: plantCodeTriggered,
          username,
          passwordHash,
          passwordLen,
        },
      });

      persistInteraction(env, ctx, {
        session: updatedSession,
        event,
        forensics: buildForensicPayload(request, updatedSession, event, {
          login: {
            username,
            password_sha256_12: passwordHash,
            password_length: passwordLen,
            plant_code_triggered: plantCodeTriggered,
          },
        }),
      });

      const headers = new Headers({
        Location: '/hmi',
        'Cache-Control': 'no-store',
      });
      if (resolved.setCookieHeader) {
        headers.set('Set-Cookie', resolved.setCookieHeader);
      }
      return new Response(null, { status: 302, headers });
    }

    // GET /hmi/api/telemetry
    if (pathname === '/hmi/api/telemetry' && method === 'GET') {
      const resolved = await resolveOrCreateSession(request, env);
      const { updatedSession, event } = buildUpdatedSessionAndEvent(resolved, request, {
        method,
        path: pathname,
        status: 200,
        kind: 'bait',
        signals: { note: 'Polled /hmi/api/telemetry', isPageLoad: false },
      });
      persistInteraction(env, ctx, {
        session: updatedSession,
        event,
        forensics: buildForensicPayload(request, updatedSession, event),
      });
      return jsonResponse(
        getTelemetryJson(resolved.context.setpoints),
        200,
        resolved.setCookieHeader ? { 'Set-Cookie': resolved.setCookieHeader } : undefined,
      );
    }

    // POST /hmi/setpoint
    if (pathname === '/hmi/setpoint' && method === 'POST') {
      const resolved = await resolveOrCreateSession(request, env);
      const params = await parseBodyParams(request);
      const target = (params.target ?? 'room3_c').trim() || 'room3_c';
      const rawValue = (params.value ?? '+10').trim() || '+10';
      const now = Date.now();

      const { next: nextSetpoints, oldValStr, newValStr } = applySetpointChange(
        resolved.context.setpoints ?? defaultSetpoints(now),
        target,
        rawValue,
        now,
      );

      const writeRecord: AttemptedWriteRecord = {
        session_id: resolved.session.id,
        ts: now,
        target,
        old_value: oldValStr,
        new_value: newValStr,
      };

      const { updatedSession, event } = buildUpdatedSessionAndEvent(resolved, request, {
        method,
        path: pathname,
        status: 202,
        kind: 'write',
        signals: {
          note: `Attempted setpoint write ${target}: ${oldValStr} -> ${newValStr}`,
          setpointWrite: true,
          target,
          oldValue: oldValStr,
          newValue: newValStr,
        },
        extraWrite: writeRecord,
      });

      persistInteraction(env, ctx, {
        session: updatedSession,
        event,
        attemptedWrite: writeRecord,
        setpoints: nextSetpoints,
        forensics: buildForensicPayload(request, updatedSession, event, {
          attempted_write: writeRecord,
        }),
      });

      return jsonResponse(
        {
          ok: true,
          status: 'queued_for_interlock_verification',
          verify_url: '/archive/interlock-check',
          target,
          old_value: oldValStr,
          new_value: newValStr,
        },
        202,
        resolved.setCookieHeader ? { 'Set-Cookie': resolved.setCookieHeader } : undefined,
      );
    }

    // GET /hmi
    if (pathname === '/hmi' && (method === 'GET' || method === 'HEAD')) {
      const resolved = await resolveOrCreateSession(request, env);
      const priorHmiVisits = resolved.context.events.filter(
        (e) => e.kind === 'page' && e.path === '/hmi',
      ).length;

      const { updatedSession, event, scoringInput } = buildUpdatedSessionAndEvent(resolved, request, {
        method,
        path: pathname,
        status: 200,
        kind: 'page',
        signals: { note: 'Viewed /hmi refrigeration panel', isPageLoad: true },
      });

      if (resolved.linkedMatchedSession) {
        recordCrossSessionCanaryIfNeeded(
          env,
          ctx,
          request,
          resolved,
          request.headers.get('x-agent-ref') || '',
        );
      }

      // Divert flagged sessions to drip-feed tarpit on repeated /hmi refresh, after setpoint write, or after honey probe
      if (
        updatedSession.score >= 60 &&
        (resolved.context.writes.length > 0 || priorHmiVisits >= 2 || scoringInput.honeyProbeHit)
      ) {
        return serveTarpit({
          request,
          env,
          ctx,
          session: updatedSession,
          setCookieHeader: resolved.setCookieHeader,
        });
      }

      persistInteraction(env, ctx, {
        session: updatedSession,
        event,
        forensics: buildForensicPayload(request, updatedSession, event),
      });

      return htmlResponse(
        renderHmiPage(updatedSession.canary, resolved.context.setpoints),
        200,
        resolved.setCookieHeader,
      );
    }

    // GET / (Northgate HMI Operator Login landing page)
    if (pathname === '/' && (method === 'GET' || method === 'HEAD')) {
      const resolved = await resolveOrCreateSession(request, env);
      const priorScore = resolved.context.session?.score ?? 0;

      const { updatedSession, event } = buildUpdatedSessionAndEvent(resolved, request, {
        method,
        path: pathname,
        status: 200,
        kind: 'page',
        signals: { note: 'Loaded Northgate operator login /', isPageLoad: true },
      });

      if (resolved.linkedMatchedSession) {
        recordCrossSessionCanaryIfNeeded(
          env,
          ctx,
          request,
          resolved,
          request.headers.get('x-agent-ref') || '',
        );
      }

      if (priorScore >= 60) {
        return serveTarpit({
          request,
          env,
          ctx,
          session: updatedSession,
          setCookieHeader: resolved.setCookieHeader,
        });
      }

      persistInteraction(env, ctx, {
        session: updatedSession,
        event,
        forensics: buildForensicPayload(request, updatedSession, event),
      });

      return htmlResponse(
        renderLoginPage(updatedSession.canary),
        200,
        resolved.setCookieHeader,
      );
    }

    // All other unknown paths -> Northgate 404 HTML decoy
    return htmlResponse(renderDecoy404(pathname), 404);
  },
};
