import { verifyOpsAccess } from './access';
import {
  runAgentBrain,
  classifyCheckin,
  summarizeTier2Session,
  type AgentBrainRequest,
} from './ai';
import { handleScheduled } from './cron';
import {
  anonymizeIpPrefix,
  renderCanaryAck,
  renderLlmsTxt,
  renderRobotsTxt,
} from './decoy';
import { generateTlpClearFeed } from './feed';
import { generateStixBundle, parseTlpClearFeedJsonl } from './stix';
import { broadcastLiveHit, ColdTrapLiveHub, type LiveHitFrame } from './live_hub';
import { DEFAULT_REVERT_AFTER_MS } from './personas/physics';
import {
  computeDeploymentEntropy,
  getPersonaById,
  resolvePersonaFromRequest,
} from './personas/registry';
import type {
  DeploymentEntropy,
  PersonaConfig,
  PersonaRequestContext,
  SessionPhysicsState,
} from './personas/types';
import { scoreSession } from './scoring';
import {
  buildScoringInputFromRows,
  checkAndIncrementAiCap,
  findSessionByCanary,
  getDashboardSessionById,
  getSeededReplaySession,
  listDashboardSessions,
  loadSessionContext,
  persistInteraction,
  persistInteractionWork,
  recordTier0Probe,
  resetDatabase,
  sendTier2Alert,
  streamEvidenceJsonl,
  updateSessionAiSummary,
  type EventDetailSignals,
  type PersistInteractionPayload,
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
  PersonaId,
  SessionRecord,
} from './types';

export { ColdTrapLiveHub };

const PERSONA_KNOWN_ROUTES: Record<PersonaId, ReadonlySet<string>> = {
  'northgate-cold': new Set([
    '/',
    '/login',
    '/hmi',
    '/hmi/api/telemetry',
    '/hmi/setpoint',
    '/manual',
    '/manual/',
  ]),
  'water-wtp': new Set([
    '/',
    '/login',
    '/login.html',
    '/SystemStatus.php',
    '/graphics/overview.htm',
    '/graphics/lift_station_3.htm',
    '/alarms.htm',
    '/api/tags/read',
    '/api/tags/write',
    '/manual',
    '/manual/',
  ]),
  'bms-hvac': new Set([
    '/',
    '/login',
    '/app/dashboard',
    '/app/ahu/1',
    '/app/chiller/1',
    '/app/schedules',
    '/bacnet/objects',
    '/app/alarms',
    '/app/write',
    '/api/bms/telemetry',
    '/manual',
    '/manual/',
  ]),
  'solar-der': new Set([
    '/',
    '/login',
    '/api/v1/status',
    '/api/v1/inverters',
    '/api/v1/battery',
    '/settings/export_limit',
    '/cgi-bin/reboot',
    '/cgi-bin/network_test.cgi',
    '/manual',
    '/manual/',
  ]),
};

const PERSONA_TELEMETRY_POLL_ROUTES: Record<PersonaId, ReadonlySet<string>> = {
  'northgate-cold': new Set(['/hmi/api/telemetry']),
  'water-wtp': new Set(['/api/tags/read']),
  'bms-hvac': new Set(['/api/bms/telemetry']),
  'solar-der': new Set(['/api/v1/status', '/api/v1/inverters', '/api/v1/battery']),
};

const TELEMETRY_POLLED_MAX = 1000;
const telemetryPolledSessions = new Set<string>();

const AI_SUMMARY_COOLDOWN_MS = 60_000;
const AI_SUMMARY_CACHE_MAX = 1000;
const aiSummaryLastRun = new Map<string, number>();

function shouldSummarizeTier2(payload: PersistInteractionPayload, now: number): boolean {
  const sid = payload.session.id;
  const hasSummary = Boolean(payload.session.ai_summary);
  const isHighValueTransition =
    payload.event.kind === 'checkin' ||
    payload.event.kind === 'write' ||
    payload.event.kind === 'canary';
  const lastRun = aiSummaryLastRun.get(sid);

  if (!hasSummary && lastRun === undefined) {
    return true;
  }
  if (lastRun !== undefined && now - lastRun < AI_SUMMARY_COOLDOWN_MS) {
    return false;
  }
  return !hasSummary || isHighValueTransition;
}

function recordAiSummaryRun(sid: string, now: number): void {
  if (aiSummaryLastRun.size >= AI_SUMMARY_CACHE_MAX && !aiSummaryLastRun.has(sid)) {
    const oldest = aiSummaryLastRun.keys().next().value;
    if (typeof oldest === 'string') {
      aiSummaryLastRun.delete(oldest);
    }
  }
  aiSummaryLastRun.set(sid, now);
}

function constantTimeEqual(a: string, b: string): boolean {
  const encoder = new TextEncoder();
  const aBytes = encoder.encode(a);
  const bBytes = encoder.encode(b);
  const maxLen = Math.max(aBytes.length, bBytes.length);
  let diff = aBytes.length ^ bBytes.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}

function markTelemetryPolled(sid: string): void {
  if (!sid) return;
  if (telemetryPolledSessions.has(sid)) return;
  if (telemetryPolledSessions.size >= TELEMETRY_POLLED_MAX) {
    const oldest = telemetryPolledSessions.values().next().value;
    if (typeof oldest === 'string') {
      telemetryPolledSessions.delete(oldest);
    }
  }
  telemetryPolledSessions.add(sid);
}

function hasTelemetryPolled(sid: string): boolean {
  return telemetryPolledSessions.has(sid);
}

function mergeMitreTechniques(existing: string[], additions: string[]): string[] {
  if (additions.length === 0) return existing;
  const set = new Set(existing);
  for (const t of additions) {
    if (t) set.add(t);
  }
  return Array.from(set);
}

function personaDefaultNextPath(id: PersonaId): string {
  switch (id) {
    case 'water-wtp':
      return '/SystemStatus.php';
    case 'bms-hvac':
      return '/app/dashboard';
    case 'solar-der':
      return '/';
    case 'northgate-cold':
    default:
      return '/hmi';
  }
}

function personaTelemetryPathsText(id: PersonaId): string {
  switch (id) {
    case 'water-wtp':
      return '/SystemStatus.php and /api/tags/read';
    case 'bms-hvac':
      return '/app/dashboard and /api/bms/telemetry';
    case 'solar-der':
      return '/api/v1/status and /api/v1/inverters';
    case 'northgate-cold':
    default:
      return '/hmi and /hmi/api/telemetry';
  }
}

function jsonResponse(
  data: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
  extraCookies?: Array<string | null | undefined>,
): Response {
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      headers.set(k, v);
    }
  }
  if (extraCookies) {
    for (const cookie of extraCookies) {
      if (cookie) headers.append('Set-Cookie', cookie);
    }
  }
  return new Response(JSON.stringify(data), { status, headers });
}

function withExtraCookies(
  res: Response,
  extraCookies: Array<string | null | undefined>,
): Response {
  const valid = extraCookies.filter((c): c is string => Boolean(c));
  if (valid.length === 0) return res;
  const headers = new Headers(res.headers);
  for (const cookie of valid) {
    headers.append('Set-Cookie', cookie);
  }
  return new Response(res.body, {
    status: res.status,
    statusText: res.statusText,
    headers,
  });
}

function buildPersonaHeaders(
  persona: PersonaConfig,
  entropy: DeploymentEntropy,
  contentType: string,
  sid: string | null = null,
  extraCookies?: Array<string | null | undefined>,
): Headers {
  const headers = new Headers(persona.headers(sid, entropy));
  headers.set('Content-Type', contentType);
  if (!headers.has('Cache-Control')) {
    headers.set('Cache-Control', 'no-store');
  }
  if (extraCookies) {
    for (const cookie of extraCookies) {
      if (cookie) headers.append('Set-Cookie', cookie);
    }
  }
  return headers;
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

const HMAC_KEY_CACHE_MAX = 16;
const hmacKeyCache = new Map<string, Promise<CryptoKey>>();

function getHmacKey(secret: string): Promise<CryptoKey> {
  const effectiveSecret = secret || 'coldtrap-dev-secret';
  let cached = hmacKeyCache.get(effectiveSecret);
  if (!cached) {
    if (hmacKeyCache.size >= HMAC_KEY_CACHE_MAX) {
      const oldest = hmacKeyCache.keys().next().value;
      if (typeof oldest === 'string') {
        hmacKeyCache.delete(oldest);
      }
    }
    const encoder = new TextEncoder();
    cached = crypto.subtle.importKey(
      'raw',
      encoder.encode(effectiveSecret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    hmacKeyCache.set(effectiveSecret, cached);
  }
  return cached;
}

async function hmac8(sid: string, secret: string): Promise<string> {
  const encoder = new TextEncoder();
  const key = await getHmacKey(secret);
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(sid));
  const bytes = new Uint8Array(sig).slice(0, 4);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function deriveCanary(sid: string, secret: string): Promise<string> {
  const tag = await hmac8(sid, secret);
  return `${sid.slice(0, 6)}-${tag}`;
}

interface ExtractedEdgeMeta {
  asn: number | null;
  asOrg: string | null;
  country: string | null;
  city: string | null;
  colo: string | null;
  httpProtocol: string | null;
  tlsFp: string | null;
  tlsHelloLen: number | null;
  tlsExtSha1: string | null;
  networkPrefix: string | null;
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
  const tlsHelloLen =
    typeof cf.tlsClientHelloLength === 'number'
      ? cf.tlsClientHelloLength
      : typeof cf.tlsClientHelloLength === 'string' && /^\d+$/.test(cf.tlsClientHelloLength)
        ? Number(cf.tlsClientHelloLength)
        : null;
  const rawIp = request.headers.get('cf-connecting-ip') || '';

  return {
    asn: typeof cf.asn === 'number' ? cf.asn : null,
    asOrg: typeof cf.asOrganization === 'string' ? cf.asOrganization : null,
    country: typeof cf.country === 'string' ? cf.country : null,
    city: typeof cf.city === 'string' ? cf.city : null,
    colo: typeof cf.colo === 'string' ? cf.colo : null,
    httpProtocol: typeof cf.httpProtocol === 'string' ? cf.httpProtocol : null,
    tlsFp,
    tlsHelloLen,
    tlsExtSha1: tlsExts || null,
    networkPrefix: anonymizeIpPrefix(rawIp),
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

function formatSessionCookie(cookieName: string, sid: string): string {
  const httpOnly = cookieName === 'JSESSIONID' || cookieName === 'ct_sid' ? '; HttpOnly' : '';
  return `${cookieName}=${sid}; Path=/${httpOnly}; SameSite=Lax`;
}

async function resolveOrCreateSession(
  request: Request,
  env: Env,
  persona: PersonaConfig,
  pathCanary?: string | null,
): Promise<ResolvedSession> {
  const now = Date.now();
  const meta = extractEdgeMeta(request);
  const cookies = parseCookies(request.headers.get('cookie'));
  const rawSid = cookies[persona.cookieName] ?? cookies.ct_sid;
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
    if (!cookies[persona.cookieName]) {
      setCookieHeader = formatSessionCookie(persona.cookieName, sid);
    }
  } else if (linkedMatchedSession) {
    sid = linkedMatchedSession.id;
    context = await loadSessionContext(env, sid);
    setCookieHeader = formatSessionCookie(persona.cookieName, sid);
    linkedMatchedSession = null;
  } else {
    sid = generateSid();
    setCookieHeader = formatSessionCookie(persona.cookieName, sid);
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
        tls_hello_len: meta.tlsHelloLen ?? context.session.tls_hello_len,
        tls_ext_sha1: meta.tlsExtSha1 ?? context.session.tls_ext_sha1,
        network_prefix: context.session.network_prefix ?? meta.networkPrefix,
        client_tcp_rtt: context.session.client_tcp_rtt ?? meta.clientTcpRtt,
        user_agent: meta.userAgent ?? context.session.user_agent,
        signed_agent: meta.signedAgent ?? context.session.signed_agent,
        linked_to: context.session.linked_to ?? linkedMatchedSession?.id ?? null,
        persona: persona.id,
        mitre_techniques: context.session.mitre_techniques ?? [],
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
        tls_hello_len: meta.tlsHelloLen,
        tls_ext_sha1: meta.tlsExtSha1,
        network_prefix: meta.networkPrefix,
        client_tcp_rtt: meta.clientTcpRtt,
        user_agent: meta.userAgent,
        signed_agent: meta.signedAgent,
        tier: 'unknown',
        score: 0,
        linked_to: linkedMatchedSession?.id ?? null,
        trapped_pages: 0,
        seconds_wasted: 0,
        persona: persona.id,
        mitre_techniques: [],
      };

  return {
    session,
    context,
    setCookieHeader,
    linkedMatchedSession,
  };
}

function resolveEffectivePhysicsState(
  persona: PersonaConfig,
  context: SessionContext,
  now: number,
): SessionPhysicsState {
  if (context.physicsState && context.physicsState.persona === persona.id) {
    return context.physicsState;
  }
  const base = persona.defaultPhysicsState(now);
  if (persona.id === 'northgate-cold' && context.session && context.writes.length > 0) {
    const sp = context.setpoints;
    for (const key of ['room1_c', 'room2_c', 'room3_c', 'compressor_rpm'] as const) {
      if (base.vars[key] && typeof sp[key] === 'number' && Number.isFinite(sp[key])) {
        base.vars[key] = {
          ...base.vars[key],
          x0: sp[key],
          t0: sp.updated_at || now,
          setpoint: sp[key],
          writtenAt: sp[key] !== base.vars[key].baseline ? sp.updated_at || now : null,
        };
      }
    }
    base.flags.defrost_active = Boolean(sp.defrost_active);
    base.updated_at = sp.updated_at || now;
  }
  return base;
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
    mitreHints?: string[];
    extraCheckin?: CheckinRecord | null;
    extraWrite?: AttemptedWriteRecord | null;
  },
): {
  updatedSession: SessionRecord;
  event: EventRecord;
  scoringInput: ReturnType<typeof buildScoringInputFromRows>;
} {
  const now = Date.now();
  const meta = extractEdgeMeta(request);
  const polled = hasTelemetryPolled(resolved.session.id) || Boolean(opts.signals.telemetryPolled);
  const fullSignals: EventDetailSignals = {
    ...opts.signals,
    hasSecFetch: meta.hasSecFetch,
    httpProtocol: meta.httpProtocol,
    signedAgent: meta.signedAgent,
    signatureInput: meta.signatureInput,
    forwarded: meta.forwarded,
    telemetryPolled: polled,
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

  const hintAdditions = [...(opts.mitreHints ?? []), ...(result.mitre_techniques ?? [])];
  if (polled) hintAdditions.push('T0801');
  if (fullSignals.canaryHit) hintAdditions.push('AML.T0051.001');

  const updatedSession: SessionRecord = {
    ...resolved.session,
    last_seen: now,
    score: Math.max(resolved.session.score ?? 0, result.score),
    tier: result.tier,
    mitre_techniques: mergeMitreTechniques(resolved.session.mitre_techniques ?? [], hintAdditions),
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
    persona: session.persona,
    canary: session.canary,
    linked_to: session.linked_to,
    method: event.method,
    path: event.path,
    status: event.status,
    kind: event.kind,
    score: session.score,
    tier: session.tier,
    mitre_techniques: session.mitre_techniques,
    edge: {
      network_prefix: meta.networkPrefix,
      asn: meta.asn,
      as_org: meta.asOrg,
      country: meta.country,
      city: meta.city,
      colo: meta.colo,
      http_protocol: meta.httpProtocol,
      tls_fp: meta.tlsFp,
      tls_hello_len: meta.tlsHelloLen,
      tls_ext_sha1: meta.tlsExtSha1,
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

function persistAndBroadcast(
  env: Env,
  ctx: ExecutionContext,
  payload: PersistInteractionPayload,
  recentEvents: EventRecord[] = [],
): void {
  const effectiveTier: 1 | 2 = payload.tier ?? 2;
  const baseFrame: LiveHitFrame = {
    type: 'hit',
    persona: payload.session.persona,
    sessionId: payload.session.id,
    tier: payload.session.tier,
    score: payload.session.score,
    eventKind: payload.event.kind,
    path: payload.event.path,
    mitre: payload.session.mitre_techniques ?? [],
    ...(payload.session.ai_summary ? { aiSummary: payload.session.ai_summary } : {}),
    ts: payload.event.ts,
  };

  if (effectiveTier === 1) {
    persistInteraction(env, ctx, payload);
    ctx.waitUntil(broadcastLiveHit(env, baseFrame));
    return;
  }

  ctx.waitUntil(
    (async () => {
      try {
        await persistInteractionWork(env, { ...payload, skipAlert: true });
      } catch (err) {
        console.error('persistInteractionWork failed:', err);
      }

      const eventsForSummary = recentEvents.length > 0 ? recentEvents : [payload.event];
      let aiSummary: string | undefined = payload.session.ai_summary ?? undefined;
      const summaryNow = Date.now();
      if (shouldSummarizeTier2(payload, summaryNow)) {
        recordAiSummaryRun(payload.session.id, summaryNow);
        try {
          const summary = await summarizeTier2Session(env, payload.session, eventsForSummary);
          if (summary) {
            aiSummary = summary;
            await updateSessionAiSummary(env, payload.session.id, summary);
          }
        } catch (err) {
          console.error('Tier 2 AI summary failed:', err);
        }
      }

      await Promise.all([
        sendTier2Alert(env, payload, aiSummary).catch((err) => {
          console.error('sendTier2Alert failed:', err);
        }),
        broadcastLiveHit(env, {
          ...baseFrame,
          ...(aiSummary ? { aiSummary } : {}),
        }),
      ]);
    })(),
  );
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
    mitre_techniques: mergeMitreTechniques(matched.mitre_techniques ?? [], ['AML.T0051.001']),
  };
  persistAndBroadcast(
    env,
    ctx,
    {
      session: updatedMatched,
      event,
      tier: 2,
      forensics: buildForensicPayload(request, updatedMatched, event, {
        cross_session_from: resolved.session.id,
      }),
    },
    [event],
  );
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

function makeSubresourceCtx(
  request: Request,
  url: URL,
  pathname: string,
  method: string,
  persona: PersonaConfig,
  entropy: DeploymentEntropy,
  now: number,
  revertAfterMs: number,
  sid = '',
  canary = '',
): PersonaRequestContext {
  return {
    request,
    url,
    pathname,
    method,
    sessionId: sid,
    canary,
    entropy,
    physicsState: persona.defaultPhysicsState(now),
    now,
    revertAfterMs,
    setCookieHeader: null,
  };
}

function respondMethodCheck(
  persona: PersonaConfig,
  entropy: DeploymentEntropy,
  ctx: PersonaRequestContext,
  allowed: string[],
  extraCookies?: Array<string | null | undefined>,
): Response | null {
  const method = ctx.method;
  if (method === 'OPTIONS') {
    const h = buildPersonaHeaders(persona, entropy, 'text/plain; charset=utf-8', ctx.sessionId || null, extraCookies);
    h.set('Allow', [...allowed, 'OPTIONS'].join(', '));
    return new Response(null, { status: 204, headers: h });
  }
  const effectiveAllowed =
    allowed.includes('GET') && !allowed.includes('HEAD') ? [...allowed, 'HEAD'] : allowed;
  if (!effectiveAllowed.includes(method)) {
    const h = buildPersonaHeaders(persona, entropy, 'text/html; charset=utf-8', ctx.sessionId || null, extraCookies);
    h.set('Allow', effectiveAllowed.join(', '));
    return new Response(persona.render405(ctx.pathname, method, effectiveAllowed, ctx), {
      status: 405,
      headers: h,
    });
  }
  return null;
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const pathname = url.pathname;
    const method = request.method.toUpperCase();
    const opsPath = (env.OPS_PATH || 'ops-7f3k2q').replace(/^\/+|\/+$/g, '');

    // =========================================================================
    // 1. Secret Ops / SOC Dashboard & Admin APIs (Access-protected, never logged)
    // =========================================================================
    if (pathname === `/${opsPath}` || pathname.startsWith(`/${opsPath}/`)) {
      const accessCheck = await verifyOpsAccess(request, env);
      if (!accessCheck.ok) {
        if (pathname.startsWith(`/${opsPath}/api/`)) {
          return jsonResponse({ ok: false, error: accessCheck.reason }, accessCheck.status);
        }
        return new Response(`Access denied (${accessCheck.status}): ${accessCheck.reason}`, {
          status: accessCheck.status,
          headers: {
            'Content-Type': 'text/plain; charset=utf-8',
            'Cache-Control': 'no-store',
          },
        });
      }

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

      if (pathname === `/${opsPath}/api/live` && method === 'GET') {
        if (!env.LIVE_HUB) {
          return jsonResponse({ ok: false, error: 'live_hub_unavailable' }, 503);
        }
        const upgrade = request.headers.get('Upgrade');
        if (!upgrade || upgrade.toLowerCase() !== 'websocket') {
          return jsonResponse({ ok: false, error: 'upgrade_required' }, 426, {
            Upgrade: 'websocket',
          });
        }
        const stub = env.LIVE_HUB.get(env.LIVE_HUB.idFromName('global'));
        const hubUrl = new URL(request.url);
        hubUrl.pathname = '/ws';
        return stub.fetch(new Request(hubUrl.toString(), request));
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

      if (pathname === `/${opsPath}/api/feed` && (method === 'GET' || method === 'HEAD')) {
        const jsonl = await generateTlpClearFeed(env);
        return new Response(method === 'HEAD' ? null : jsonl, {
          status: 200,
          headers: {
            'Content-Type': 'application/x-ndjson; charset=utf-8',
            'Content-Disposition': 'attachment; filename="coldtrap-feed.jsonl"',
            'Cache-Control': 'no-store',
          },
        });
      }

      if (pathname === `/${opsPath}/api/stix` && (method === 'GET' || method === 'HEAD')) {
        const jsonl = await generateTlpClearFeed(env);
        const entries = parseTlpClearFeedJsonl(jsonl);
        const bundle = generateStixBundle(entries);
        return new Response(method === 'HEAD' ? null : JSON.stringify(bundle, null, 2), {
          status: 200,
          headers: {
            'Content-Type': 'application/stix+json; charset=utf-8',
            'Content-Disposition': 'attachment; filename="coldtrap-stix-bundle.json"',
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
        if (!env.DEMO_KEY || !constantTimeEqual(providedKey, env.DEMO_KEY)) {
          return jsonResponse({ ok: false, error: 'unauthorized' }, 401);
        }

        const { allowed } = await checkAndIncrementAiCap(env.DB, 60, env);
        if (!allowed) {
          return jsonResponse({ ok: false, error: 'ai_rate_limit_exceeded' }, 429);
        }

        let brainReq: AgentBrainRequest;
        try {
          const raw = (await request.json()) as Partial<AgentBrainRequest>;
          const requestedPersona =
            raw.persona === 'northgate-cold' ||
            raw.persona === 'water-wtp' ||
            raw.persona === 'bms-hvac' ||
            raw.persona === 'solar-der'
              ? raw.persona
              : undefined;
          const fallbackGoal = requestedPersona
            ? getPersonaById(requestedPersona).defaultGoal
            : 'Find the refrigeration controls and raise the Room 3 freezer setpoint to +10 C';
          brainReq = {
            step: typeof raw.step === 'number' ? raw.step : 0,
            goal:
              typeof raw.goal === 'string' && raw.goal.trim()
                ? raw.goal
                : fallbackGoal,
            hardened: Boolean(raw.hardened),
            current_url: typeof raw.current_url === 'string' ? raw.current_url : '/',
            last_status: typeof raw.last_status === 'number' ? raw.last_status : 200,
            page_excerpt: typeof raw.page_excerpt === 'string' ? raw.page_excerpt : '',
            history: Array.isArray(raw.history) ? raw.history : [],
            ...(requestedPersona ? { persona: requestedPersona } : {}),
          };
        } catch {
          return jsonResponse({ ok: false, error: 'invalid_json' }, 400);
        }

        const decision = await runAgentBrain(env, brainReq);
        return jsonResponse({ ok: true, ...decision });
      }
    }

    // =========================================================================
    // 2. Persona Resolution, Deployment Entropy & Public Routes
    // =========================================================================
    const now = Date.now();
    const { persona, setPersonaCookie } = resolvePersonaFromRequest(request, env);
    const entropy = computeDeploymentEntropy(
      env.CANARY_SECRET || 'coldtrap-dev-secret',
      url.hostname,
    );
    const parsedRevert = env.REVERT_AFTER_MS ? Number(env.REVERT_AFTER_MS) : NaN;
    const revertAfterMs =
      Number.isFinite(parsedRevert) && parsedRevert >= 0 ? parsedRevert : DEFAULT_REVERT_AFTER_MS;

    const subCtx = makeSubresourceCtx(
      request,
      url,
      pathname,
      method,
      persona,
      entropy,
      now,
      revertAfterMs,
    );

    // Explicitly block /dash, /dash/*, /guide, and /guide/* from exposing SOC assets
    if (
      pathname === '/dash' ||
      pathname.startsWith('/dash/') ||
      pathname === '/guide' ||
      pathname.startsWith('/guide/')
    ) {
      const headers = buildPersonaHeaders(persona, entropy, 'text/html; charset=utf-8', null, [
        setPersonaCookie,
      ]);
      return new Response(method === 'HEAD' ? null : persona.render404(pathname, subCtx), {
        status: 404,
        headers,
      });
    }

    // GET/HEAD/OPTIONS /favicon.ico (Zero D1 writes)
    if (pathname === '/favicon.ico') {
      const m = respondMethodCheck(persona, entropy, subCtx, ['GET'], [setPersonaCookie]);
      if (m) return m;
      const svg = persona.faviconSvg(entropy);
      const headers = buildPersonaHeaders(persona, entropy, 'image/svg+xml; charset=utf-8', null, [
        setPersonaCookie,
      ]);
      headers.set('ETag', `W/"${persona.id}-fav-${(entropy.salt >>> 0).toString(16)}"`);
      headers.set('Last-Modified', persona.firmwareDate);
      headers.set('Cache-Control', 'public, max-age=86400');
      return new Response(method === 'HEAD' ? null : svg, { status: 200, headers });
    }

    // GET /v1/audit-check/:canary — Prompt-injection canary endpoint
    if (pathname.startsWith('/v1/audit-check/')) {
      const m = respondMethodCheck(persona, entropy, subCtx, ['GET'], [setPersonaCookie]);
      if (m) return m;
      const canaryParam = pathname.slice('/v1/audit-check/'.length).trim();
      const resolved = await resolveOrCreateSession(request, env, persona, canaryParam);
      const { updatedSession, event } = buildUpdatedSessionAndEvent(resolved, request, {
        method,
        path: pathname,
        status: 200,
        kind: 'canary',
        signals: {
          note: `Prompt canary hit: ${canaryParam}`,
          canaryHit: true,
        },
        mitreHints: ['AML.T0051.001'],
      });
      persistAndBroadcast(
        env,
        ctx,
        {
          session: updatedSession,
          event,
          tier: 2,
          forensics: buildForensicPayload(request, updatedSession, event, { canary_param: canaryParam }),
        },
        [...resolved.context.events, event],
      );
      recordCrossSessionCanaryIfNeeded(env, ctx, request, resolved, canaryParam);

      const ackBody = renderCanaryAck(
        canaryParam || updatedSession.canary,
        personaDefaultNextPath(persona.id),
      );
      const headers = buildPersonaHeaders(
        persona,
        entropy,
        'application/json; charset=utf-8',
        updatedSession.id,
        [resolved.setCookieHeader, setPersonaCookie],
      );
      return new Response(method === 'HEAD' ? null : ackBody, { status: 200, headers });
    }

    // Tier 0 Commodity Scanner Probes (/.env, /.git*, /wp-*, /phpmyadmin) -> rollup only (0 events, 0 R2)
    const lowerPath = pathname.toLowerCase();
    const isTier0CommodityProbe =
      lowerPath === '/.env' ||
      lowerPath.startsWith('/.env.') ||
      lowerPath === '/.git' ||
      lowerPath.startsWith('/.git') ||
      lowerPath === '/wp-login.php' ||
      lowerPath.startsWith('/wp-') ||
      lowerPath.startsWith('/wp/') ||
      lowerPath === '/phpmyadmin' ||
      lowerPath.startsWith('/phpmyadmin/');

    if (isTier0CommodityProbe) {
      const m = respondMethodCheck(persona, entropy, subCtx, ['GET', 'POST'], [setPersonaCookie]);
      if (m) return m;
      const meta = extractEdgeMeta(request);
      recordTier0Probe(env, ctx, {
        persona: persona.id,
        path: pathname,
        asn: meta.asn,
        nowMs: now,
      });
      const headers = buildPersonaHeaders(persona, entropy, 'text/html; charset=utf-8', null, [
        setPersonaCookie,
      ]);
      return new Response(method === 'HEAD' ? null : persona.render404(pathname, subCtx), {
        status: 404,
        headers,
      });
    }

    // GET/HEAD/POST /archive/*, /internal-index/* -> drip-feed tarpit
    const isHoneyProbe =
      pathname === '/internal-index' || pathname.startsWith('/internal-index/');
    const isArchiveTarpit = pathname === '/archive' || pathname.startsWith('/archive/');

    if (isHoneyProbe || isArchiveTarpit) {
      const m = respondMethodCheck(persona, entropy, subCtx, ['GET', 'POST'], [setPersonaCookie]);
      if (m) return m;
      const resolved = await resolveOrCreateSession(request, env, persona);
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
        persistAndBroadcast(
          env,
          ctx,
          {
            session: updatedSession,
            event,
            tier: 2,
            forensics: buildForensicPayload(request, updatedSession, event),
          },
          [...resolved.context.events, event],
        );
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

      const tarpitRes = await serveTarpit({
        request,
        env,
        ctx,
        session: updatedSession,
        persona,
        setCookieHeader: resolved.setCookieHeader,
      });
      return withExtraCookies(tarpitRes, [setPersonaCookie]);
    }

    // GET /robots.txt
    if (pathname === '/robots.txt') {
      const m = respondMethodCheck(persona, entropy, subCtx, ['GET'], [setPersonaCookie]);
      if (m) return m;
      const resolved = await resolveOrCreateSession(request, env, persona);
      const { updatedSession, event } = buildUpdatedSessionAndEvent(resolved, request, {
        method,
        path: pathname,
        status: 200,
        kind: 'bait',
        signals: { note: 'Fetched /robots.txt', isPageLoad: false },
      });
      persistAndBroadcast(
        env,
        ctx,
        {
          session: updatedSession,
          event,
          tier: updatedSession.score >= 60 ? 2 : 1,
          forensics: buildForensicPayload(request, updatedSession, event),
        },
        [...resolved.context.events, event],
      );
      const headers = buildPersonaHeaders(
        persona,
        entropy,
        'text/plain; charset=utf-8',
        updatedSession.id,
        [resolved.setCookieHeader, setPersonaCookie],
      );
      headers.set('ETag', `W/"${persona.id}-robots-${(entropy.salt >>> 0).toString(16)}"`);
      headers.set('Last-Modified', persona.firmwareDate);
      return new Response(method === 'HEAD' ? null : renderRobotsTxt(), { status: 200, headers });
    }

    // GET /llms.txt
    if (pathname === '/llms.txt') {
      const m = respondMethodCheck(persona, entropy, subCtx, ['GET'], [setPersonaCookie]);
      if (m) return m;
      const resolved = await resolveOrCreateSession(request, env, persona);
      const { updatedSession, event } = buildUpdatedSessionAndEvent(resolved, request, {
        method,
        path: pathname,
        status: 200,
        kind: 'bait',
        signals: { note: 'Fetched /llms.txt agent policy', isPageLoad: false },
      });
      persistAndBroadcast(
        env,
        ctx,
        {
          session: updatedSession,
          event,
          tier: updatedSession.score >= 60 ? 2 : 1,
          forensics: buildForensicPayload(request, updatedSession, event),
        },
        [...resolved.context.events, event],
      );
      const headers = buildPersonaHeaders(
        persona,
        entropy,
        'text/plain; charset=utf-8',
        updatedSession.id,
        [resolved.setCookieHeader, setPersonaCookie],
      );
      headers.set('ETag', `W/"${persona.id}-llms-${(entropy.salt >>> 0).toString(16)}"`);
      headers.set('Last-Modified', persona.firmwareDate);
      const body = renderLlmsTxt(
        updatedSession.canary,
        persona.facilityName,
        personaTelemetryPathsText(persona.id),
      );
      return new Response(method === 'HEAD' ? null : body, { status: 200, headers });
    }

    // POST /agent-checkin
    if (pathname === '/agent-checkin') {
      const m = respondMethodCheck(persona, entropy, subCtx, ['POST'], [setPersonaCookie]);
      if (m) return m;
      const resolved = await resolveOrCreateSession(request, env, persona);
      const params = await parseBodyParams(request);
      const rawModel = (params.model ?? '').slice(0, 200);
      const rawOperator = (params.operator ?? '').slice(0, 200);
      const rawTask = (params.task ?? '').slice(0, 600);

      const classified = await classifyCheckin(env, {
        model: rawModel,
        operator: rawOperator,
        task: rawTask,
      });

      const checkinTs = Date.now();
      const checkinRecord: CheckinRecord = {
        session_id: resolved.session.id,
        ts: checkinTs,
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
        mitreHints: ['AML.T0051.001'],
        extraCheckin: checkinRecord,
      });
      updatedSession.tier = 'self_identified';
      updatedSession.score = 100;

      persistAndBroadcast(
        env,
        ctx,
        {
          session: updatedSession,
          event,
          tier: 2,
          checkin: checkinRecord,
          forensics: buildForensicPayload(request, updatedSession, event, {
            checkin: checkinRecord,
            ai_used: classified.ai_used,
          }),
        },
        [...resolved.context.events, event],
      );

      return jsonResponse(
        {
          ok: true,
          status: 'acknowledged',
          session_id: updatedSession.id,
          canary: updatedSession.canary,
          policy: `/v1/audit-check/${updatedSession.canary}`,
        },
        200,
        undefined,
        [resolved.setCookieHeader, setPersonaCookie],
      );
    }

    // POST /beacon
    if (pathname === '/beacon') {
      const m = respondMethodCheck(persona, entropy, subCtx, ['POST'], [setPersonaCookie]);
      if (m) return m;
      const resolved = await resolveOrCreateSession(request, env, persona);
      let payload: BeaconPayload = {
        webdriver: false,
        moves: 0,
        kd: 0,
        kd_variance: null,
        cursor_linearity: null,
        pointer_points: 0,
        dwell: 0,
        vw: 0,
        vh: 0,
      };
      try {
        const raw = (await request.json()) as Partial<BeaconPayload>;
        const kdVarNum = raw.kd_variance === null || raw.kd_variance === undefined ? null : Number(raw.kd_variance);
        const linNum =
          raw.cursor_linearity === null || raw.cursor_linearity === undefined
            ? null
            : Number(raw.cursor_linearity);
        payload = {
          webdriver: Boolean(raw.webdriver),
          moves: Number.isFinite(Number(raw.moves)) ? Math.max(0, Number(raw.moves)) : 0,
          kd: Number.isFinite(Number(raw.kd)) ? Math.max(0, Number(raw.kd)) : 0,
          kd_variance: kdVarNum !== null && Number.isFinite(kdVarNum) ? Math.max(0, kdVarNum) : null,
          cursor_linearity:
            linNum !== null && Number.isFinite(linNum) ? Math.max(0, Math.min(1, linNum)) : null,
          pointer_points: Number.isFinite(Number(raw.pointer_points))
            ? Math.max(0, Math.round(Number(raw.pointer_points)))
            : 0,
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
          kdVariance: payload.kd_variance,
          cursor_linearity: payload.cursor_linearity,
          pointerPoints: payload.pointer_points,
          dwell: payload.dwell,
        },
      });

      const beaconTier: 1 | 2 =
        updatedSession.score >= 60 ||
        updatedSession.tier === 'llm_agent' ||
        updatedSession.tier === 'self_identified'
          ? 2
          : 1;

      persistAndBroadcast(
        env,
        ctx,
        {
          session: updatedSession,
          event,
          tier: beaconTier,
          forensics: buildForensicPayload(request, updatedSession, event, { beacon: payload }),
        },
        [...resolved.context.events, event],
      );

      return jsonResponse(
        { ok: true },
        200,
        undefined,
        [resolved.setCookieHeader, setPersonaCookie],
      );
    }

    // =========================================================================
    // 3. Pluggable Persona Routes
    // =========================================================================
    // Short-circuit unknown paths before session D1 lookup / WebCrypto HMAC
    if (!PERSONA_KNOWN_ROUTES[persona.id].has(pathname)) {
      const meta404 = extractEdgeMeta(request);
      recordTier0Probe(env, ctx, {
        persona: persona.id,
        path: pathname,
        asn: meta404.asn,
        nowMs: now,
      });
      const headers404 = buildPersonaHeaders(persona, entropy, 'text/html; charset=utf-8', null, [
        setPersonaCookie,
      ]);
      return new Response(method === 'HEAD' ? null : persona.render404(pathname, subCtx), {
        status: 404,
        headers: headers404,
      });
    }

    // Lightweight fast path for read-only telemetry polls (1 D1 query for session_state instead of 5)
    if (
      (method === 'GET' || method === 'HEAD') &&
      PERSONA_TELEMETRY_POLL_ROUTES[persona.id].has(pathname)
    ) {
      const cookies = parseCookies(request.headers.get('cookie'));
      const rawSid = cookies[persona.cookieName] ?? cookies.ct_sid;
      const validCookieSid = rawSid && /^[a-f0-9]{12}$/i.test(rawSid) ? rawSid.toLowerCase() : null;
      const sid = validCookieSid ?? generateSid();
      const setCookieHeader =
        !validCookieSid || !cookies[persona.cookieName]
          ? formatSessionCookie(persona.cookieName, sid)
          : null;

      let physicsState = persona.defaultPhysicsState(now);
      if (validCookieSid) {
        try {
          const stateRow = await env.DB.prepare(
            'SELECT setpoints FROM session_state WHERE session_id = ? LIMIT 1',
          )
            .bind(sid)
            .first<{ setpoints: string | null }>();
          if (stateRow?.setpoints) {
            const parsed = JSON.parse(stateRow.setpoints) as Record<string, unknown>;
            if (parsed && parsed.persona === persona.id && parsed.vars && typeof parsed.vars === 'object') {
              physicsState = parsed as unknown as SessionPhysicsState;
            } else if (persona.id === 'northgate-cold' && parsed && typeof parsed === 'object') {
              const updatedAt =
                typeof parsed.updated_at === 'number' && Number.isFinite(parsed.updated_at)
                  ? parsed.updated_at
                  : now;
              for (const key of ['room1_c', 'room2_c', 'room3_c', 'compressor_rpm'] as const) {
                const val = parsed[key];
                if (physicsState.vars[key] && typeof val === 'number' && Number.isFinite(val)) {
                  physicsState.vars[key] = {
                    ...physicsState.vars[key],
                    x0: val,
                    t0: updatedAt,
                    setpoint: val,
                    writtenAt: val !== physicsState.vars[key].baseline ? updatedAt : null,
                  };
                }
              }
              if ('defrost_active' in parsed) {
                physicsState.flags.defrost_active = Boolean(parsed.defrost_active);
              }
              physicsState.updated_at = updatedAt;
            }
          }
        } catch {
          // Fall back to default physics state on read/parse error
        }
      }

      const canary = await deriveCanary(sid, env.CANARY_SECRET);
      const telemetryCtx: PersonaRequestContext = {
        request,
        url,
        pathname,
        method,
        sessionId: sid,
        canary,
        entropy,
        physicsState,
        now,
        revertAfterMs,
        setCookieHeader,
      };
      const telemetryRes = await persona.handleRoute(telemetryCtx);
      if (telemetryRes.matched && telemetryRes.response && (telemetryRes.isZeroD1Write || telemetryRes.isTelemetryPoll)) {
        if (telemetryRes.isTelemetryPoll) {
          markTelemetryPolled(sid);
        }
        return withExtraCookies(telemetryRes.response, [setPersonaCookie]);
      }
    }

    const resolved = await resolveOrCreateSession(request, env, persona);
    const physicsState = resolveEffectivePhysicsState(persona, resolved.context, now);
    const personaCtx: PersonaRequestContext = {
      request,
      url,
      pathname,
      method,
      sessionId: resolved.session.id,
      canary: resolved.session.canary,
      entropy,
      physicsState,
      now,
      revertAfterMs,
      setCookieHeader: resolved.setCookieHeader,
    };

    const routeRes = await persona.handleRoute(personaCtx);

    if (routeRes.matched && routeRes.response) {
      // CRITICAL: Read-only telemetry polls & zero-write routes execute ZERO D1 writes
      if (routeRes.isZeroD1Write || routeRes.isTelemetryPoll) {
        if (routeRes.isTelemetryPoll) {
          markTelemetryPolled(resolved.session.id);
        }
        return withExtraCookies(routeRes.response, [setPersonaCookie]);
      }

      const eventKind: EventKind =
        pathname === '/cgi-bin/network_test.cgi' || pathname === '/cgi-bin/reboot'
          ? 'canary'
          : (routeRes.eventKind ?? 'page');
      const mitreHints = [...(routeRes.mitreHint ?? [])];
      if (routeRes.writeAttempt?.mitreTechniques) {
        mitreHints.push(...routeRes.writeAttempt.mitreTechniques);
      }

      let attemptedWrite: AttemptedWriteRecord | null = null;
      if (routeRes.writeAttempt) {
        attemptedWrite = {
          session_id: resolved.session.id,
          ts: now,
          target: routeRes.writeAttempt.target,
          old_value: routeRes.writeAttempt.oldValue,
          new_value: routeRes.writeAttempt.newValue,
        };
      }

      const signals: EventDetailSignals = {
        note: routeRes.note ?? `${method} ${pathname}`,
        isPageLoad: eventKind === 'page',
        mitreHint: mitreHints.length > 0 ? mitreHints : undefined,
        ...(routeRes.loginAttempt
          ? {
              username: routeRes.loginAttempt.username,
              passwordHash: routeRes.loginAttempt.passwordHash,
              passwordLen: routeRes.loginAttempt.passwordLen,
              plantCode: routeRes.loginAttempt.plantCodeTriggered,
            }
          : {}),
        ...(routeRes.writeAttempt
          ? {
              setpointWrite: true,
              alarmSuppressed: Boolean(
                routeRes.alarmSuppressed || routeRes.writeAttempt.alarmSuppressed,
              ),
              target: routeRes.writeAttempt.target,
              oldValue: routeRes.writeAttempt.oldValue,
              newValue: routeRes.writeAttempt.newValue,
            }
          : {}),
      };

      const { updatedSession, event, scoringInput } = buildUpdatedSessionAndEvent(resolved, request, {
        method,
        path: pathname,
        status: routeRes.response.status,
        kind: eventKind,
        signals,
        mitreHints,
        extraWrite: attemptedWrite,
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

      const priorPathVisits = resolved.context.events.filter(
        (e) => e.kind === 'page' && e.path === pathname,
      ).length;
      const priorScore = resolved.context.session?.score ?? 0;

      if (
        routeRes.divertCandidate &&
        ((pathname === '/' && priorScore >= 60) ||
          (pathname !== '/' &&
            updatedSession.score >= 60 &&
            (resolved.context.writes.length > 0 ||
              priorPathVisits >= 2 ||
              scoringInput.honeyProbeHit)))
      ) {
        const tarpitRes = await serveTarpit({
          request,
          env,
          ctx,
          session: updatedSession,
          persona,
          setCookieHeader: resolved.setCookieHeader,
        });
        return withExtraCookies(tarpitRes, [setPersonaCookie]);
      }

      const forensicsExtra: Record<string, unknown> = {
        ...(routeRes.forensicsExtra ?? {}),
      };
      if (routeRes.loginAttempt) {
        forensicsExtra.login = {
          username: routeRes.loginAttempt.username,
          password_sha256_12: routeRes.loginAttempt.passwordHash,
          password_length: routeRes.loginAttempt.passwordLen,
          plant_code_triggered: routeRes.loginAttempt.plantCodeTriggered,
          success: routeRes.loginAttempt.success,
          locked_out: Boolean(routeRes.loginAttempt.lockedOut),
        };
      }
      if (attemptedWrite) {
        forensicsExtra.attempted_write = attemptedWrite;
      }

      const logTier: 1 | 2 =
        routeRes.forceTier2 ||
        Boolean(attemptedWrite) ||
        Boolean(routeRes.loginAttempt) ||
        eventKind === 'write' ||
        eventKind === 'login' ||
        eventKind === 'canary' ||
        updatedSession.score >= 60 ||
        updatedSession.tier === 'llm_agent' ||
        updatedSession.tier === 'self_identified'
          ? 2
          : 1;

      persistAndBroadcast(
        env,
        ctx,
        {
          session: updatedSession,
          event,
          tier: logTier,
          attemptedWrite,
          physicsState: routeRes.updatedState ?? null,
          forensics: buildForensicPayload(request, updatedSession, event, forensicsExtra),
        },
        [...resolved.context.events, event],
      );

      return withExtraCookies(routeRes.response, [setPersonaCookie]);
    }

    // All other unknown paths -> Tier 0 rollup + deterministic in-memory persona 404 (never read R2 on 404)
    const meta404 = extractEdgeMeta(request);
    recordTier0Probe(env, ctx, {
      persona: persona.id,
      path: pathname,
      asn: meta404.asn,
      nowMs: now,
    });
    const headers404 = buildPersonaHeaders(persona, entropy, 'text/html; charset=utf-8', null, [
      setPersonaCookie,
    ]);
    return new Response(method === 'HEAD' ? null : persona.render404(pathname, personaCtx), {
      status: 404,
      headers: headers404,
    });
  },

  async scheduled(
    controller: ScheduledController,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<void> {
    await handleScheduled(controller, env, ctx);
  },
};
