import { anonymizeIpPrefix } from './decoy';
import { getPersonaById } from './personas/registry';
import { scoreSession, type ScoringInput } from './scoring';
import { buildScoringInputFromRows } from './store';
import type {
  AttemptedWriteRecord,
  CheckinRecord,
  Env,
  EventRecord,
  EvidenceItem,
  PersonaId,
  PersonaSector,
  SessionRecord,
} from './types';

export { anonymizeIpPrefix } from './decoy';

export const TLP_CLEAR_NOTES =
  'Observed only on synthetic decoy infrastructure; not evidence of intent toward any specific party. Verify before blocking.';

export interface TlpClearFeedEntry {
  schema_version: '1.0';
  event_window_utc: string;
  persona_sector: PersonaSector;
  network_prefix: string | null;
  asn: number | null;
  as_org: string | null;
  country: string | null;
  tls_profile: {
    ciphers_sha1: string | null;
    ext_sha1: string | null;
    hello_len: number | null;
  };
  ua_family: string;
  web_bot_auth_status: 'none' | 'unverified' | 'failed';
  behavior: string[];
  attck_ics: string[];
  agent_suspected: boolean;
  confidence: 'low' | 'medium' | 'high';
  tlp: 'CLEAR';
  payload_sha256_prefix: string | null;
  notes: string;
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
    return raw.filter((v): v is string => typeof v === 'string' && v.trim().length > 0);
  }
  if (typeof raw === 'string' && raw.trim()) {
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        return parsed.filter((v): v is string => typeof v === 'string' && v.trim().length > 0);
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
  };
}

function parseEventDetailObj(raw: string | null | undefined): Record<string, unknown> {
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object') {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Plain text legacy detail
  }
  return {};
}

function normalizeNetworkPrefix(raw: string | null | undefined): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  const slashIdx = trimmed.indexOf('/');
  let candidateIp = trimmed;
  if (slashIdx !== -1) {
    const maskPart = trimmed.slice(slashIdx + 1).trim();
    if (!/^\d+$/.test(maskPart)) return null;
    candidateIp = trimmed.slice(0, slashIdx).trim();
  }

  const normalized = anonymizeIpPrefix(candidateIp);
  if (!normalized) return null;
  if (normalized.endsWith('/32') || normalized.endsWith('/128')) return null;
  if (!normalized.endsWith('/24') && !normalized.endsWith('/48')) return null;
  return normalized;
}

function toHourlyUtcBucket(lastSeen: number, firstSeen: number): string {
  const ts =
    Number.isFinite(lastSeen) && lastSeen > 0
      ? lastSeen
      : Number.isFinite(firstSeen) && firstSeen > 0
        ? firstSeen
        : Date.now();
  return `${new Date(ts).toISOString().slice(0, 13)}:00:00Z`;
}

function mapPersonaSector(personaId: PersonaId): PersonaSector {
  return getPersonaById(personaId).sector;
}

function parseTlsProfile(session: SessionRecord): {
  ciphers_sha1: string | null;
  ext_sha1: string | null;
  hello_len: number | null;
} {
  let ciphersSha1: string | null = null;
  let extFromFp: string | null = null;

  if (session.tls_fp && typeof session.tls_fp === 'string') {
    const parts = session.tls_fp.split(':');
    const c = (parts[0] ?? '').trim();
    const e = (parts[1] ?? '').trim();
    ciphersSha1 = c || null;
    extFromFp = e || null;
  }

  const extSha1 =
    typeof session.tls_ext_sha1 === 'string' && session.tls_ext_sha1.trim()
      ? session.tls_ext_sha1.trim()
      : extFromFp;

  const helloLen =
    typeof session.tls_hello_len === 'number' && Number.isFinite(session.tls_hello_len)
      ? session.tls_hello_len
      : null;

  return {
    ciphers_sha1: ciphersSha1,
    ext_sha1: extSha1,
    hello_len: helloLen,
  };
}

function normalizeUaFamily(ua: string | null | undefined): string {
  if (!ua || typeof ua !== 'string' || !ua.trim()) return 'unknown';
  const s = ua.trim();
  if (/GPTBot/i.test(s)) return 'gptbot';
  if (/ClaudeBot/i.test(s)) return 'claudebot';
  if (/PerplexityBot/i.test(s)) return 'perplexitybot';
  if (/Anthropic/i.test(s)) return 'anthropic';
  if (/OpenAI/i.test(s)) return 'openai';
  if (/Playwright/i.test(s)) return 'playwright';
  if (/Puppeteer/i.test(s)) return 'puppeteer';
  if (/HeadlessChrome/i.test(s)) return 'headless-chrome';
  if (/Scrapy/i.test(s)) return 'scrapy';
  if (/python-requests/i.test(s)) return 'python-requests';
  if (/python-urllib/i.test(s)) return 'python-urllib';
  if (/httpx/i.test(s)) return 'httpx';
  if (/aiohttp/i.test(s)) return 'aiohttp';
  if (/curl/i.test(s)) return 'curl';
  if (/wget/i.test(s)) return 'wget';
  if (/Go-http-client/i.test(s)) return 'go-http-client';
  if (/Edg\//i.test(s)) return 'edge';
  if (/Firefox\//i.test(s)) return 'firefox';
  if (/Chrome\//i.test(s)) return 'chrome';
  if (/Safari\//i.test(s)) return 'safari';
  if (/Mozilla\//i.test(s)) return 'mozilla-generic';

  const token = s.split(/[\s/]/)[0]?.toLowerCase().replace(/[^a-z0-9._-]/g, '');
  return token ? token.slice(0, 32) : 'unknown';
}

function determineWebBotAuthStatus(
  session: SessionRecord,
  events: EventRecord[],
): 'verified' | 'failed' | 'unverified' | 'none' {
  let hasHeader = Boolean(session.signed_agent && session.signed_agent.trim());
  let failed = false;

  for (const ev of events) {
    const d = parseEventDetailObj(ev.detail);
    const statusRaw =
      typeof d.webBotAuthStatus === 'string'
        ? d.webBotAuthStatus
        : typeof d.web_bot_auth_status === 'string'
          ? d.web_bot_auth_status
          : null;

    if (d.webBotAuthVerified === true || statusRaw === 'verified') {
      return 'verified';
    }
    if (d.webBotAuthFailed === true || statusRaw === 'failed') {
      failed = true;
    }
    if (
      (typeof d.signedAgent === 'string' && d.signedAgent.trim()) ||
      (typeof d.signatureInput === 'string' && d.signatureInput.trim())
    ) {
      hasHeader = true;
    }
  }

  if (failed) return 'failed';
  if (hasHeader) return 'unverified';
  return 'none';
}

const BEHAVIOR_CODE_MAP: Record<string, string> = {
  'Cloud/hosting ASN': 'cloud_asn',
  'Missing Sec-Fetch or HTTP/1.1 with browser UA': 'missing_sec_fetch_or_http1',
  'Known AI or automation User-Agent': 'known_bot_ua',
  'navigator.webdriver detected': 'webdriver',
  'Linear cursor trajectory (cursor_linearity > 0.98)': 'linear_cursor',
  'Zero-keystroke or instant form submit': 'instant_or_zero_kd_submit',
  'LLM think-time pause (dwell >= 2s, 0 moves)': 'llm_think_time',
  'Hidden DOM honeypot (plant_code) populated': 'plant_code_honeypot',
  'Missing JS beacon (>= 2 page loads)': 'missing_js_beacon',
  'Honey/disallowed endpoint probe': 'honey_probe',
  'Prompt-injection canary hit': 'prompt_canary',
  'Self-identified via /agent-checkin': 'self_identified_checkin',
  'Attempted HMI setpoint write': 'setpoint_write',
};

function mapEvidenceToBehaviorCodes(evidence: EvidenceItem[]): string[] {
  const codes: string[] = [];
  for (const item of evidence) {
    if (!item.hit) continue;
    const mapped =
      BEHAVIOR_CODE_MAP[item.label] ??
      item.label
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '_')
        .replace(/^_+|_+$/g, '');
    if (mapped && !codes.includes(mapped)) {
      codes.push(mapped);
    }
  }
  return codes;
}

function enrichScoringInput(
  base: ScoringInput,
  session: SessionRecord,
  events: EventRecord[],
): ScoringInput {
  const visitedPaths = new Set<string>(base.visitedPaths ?? []);
  const mitreHints = new Set<string>([
    ...(base.mitreHints ?? []),
    ...(session.mitre_techniques ?? []),
  ]);

  let beaconKdVariance = base.beaconKdVariance ?? null;
  let cursorLinearity = base.cursorLinearity ?? null;
  let pointerPoints = base.pointerPoints ?? 0;
  let telemetryPolled = Boolean(base.telemetryPolled);
  let alarmSuppressed = Boolean(base.alarmSuppressed);

  for (const ev of events) {
    if (ev.path) visitedPaths.add(ev.path);
    if (ev.kind === 'telemetry') telemetryPolled = true;
    const d = parseEventDetailObj(ev.detail);

    if (d.telemetryPolled === true) telemetryPolled = true;
    if (d.alarmSuppressed === true) alarmSuppressed = true;
    if (Array.isArray(d.mitreHint)) {
      for (const h of d.mitreHint) {
        if (typeof h === 'string' && h.trim()) mitreHints.add(h.trim());
      }
    }

    if (ev.kind === 'beacon') {
      if (typeof d.kdVariance === 'number' && Number.isFinite(d.kdVariance)) {
        beaconKdVariance =
          beaconKdVariance === null ? d.kdVariance : Math.min(beaconKdVariance, d.kdVariance);
      }
      if (typeof d.cursor_linearity === 'number' && Number.isFinite(d.cursor_linearity)) {
        cursorLinearity =
          cursorLinearity === null ? d.cursor_linearity : Math.max(cursorLinearity, d.cursor_linearity);
      }
      if (typeof d.pointerPoints === 'number' && Number.isFinite(d.pointerPoints)) {
        pointerPoints = Math.max(pointerPoints, d.pointerPoints);
      }
    }
  }

  return {
    ...base,
    beaconKdVariance,
    cursorLinearity,
    pointerPoints,
    telemetryPolled,
    alarmSuppressed,
    visitedPaths: Array.from(visitedPaths),
    mitreHints: Array.from(mitreHints),
  };
}

async function computeSanitizedPayloadPrefix(
  session: SessionRecord,
  events: EventRecord[],
  checkin: CheckinRecord | null,
  writes: AttemptedWriteRecord[],
): Promise<string | null> {
  if (events.length === 0 && writes.length === 0 && !checkin) {
    return null;
  }

  const parts: string[] = [`persona:${session.persona}`];
  for (const ev of events) {
    const cleanPath = (ev.path || '/').split('?')[0];
    parts.push(`${ev.method}:${cleanPath}:${ev.kind}:${ev.status}`);
  }
  for (const w of writes) {
    parts.push(`write:${w.target}=${w.new_value}`);
  }
  if (checkin) {
    parts.push(`checkin:${checkin.claimed_model}:${checkin.intent}`);
  }

  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(parts.join('|')),
  );
  const hex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
  return hex.slice(0, 12);
}

export async function generateTlpClearFeed(env: Env): Promise<string> {
  const [sessionsRes, eventsRes, checkinsRes, writesRes] = await Promise.all([
    env.DB.prepare('SELECT * FROM sessions ORDER BY last_seen DESC LIMIT 500').all<
      Record<string, unknown>
    >(),
    env.DB.prepare('SELECT * FROM events ORDER BY ts ASC, id ASC LIMIT 5000').all<EventRecord>(),
    env.DB.prepare('SELECT * FROM checkins').all<CheckinRecord>(),
    env.DB.prepare('SELECT * FROM attempted_writes ORDER BY ts ASC, id ASC').all<AttemptedWriteRecord>(),
  ]);

  const rawSessions = sessionsRes.results ?? [];
  if (rawSessions.length === 0) return '';

  const eventsBySid = new Map<string, EventRecord[]>();
  for (const ev of eventsRes.results ?? []) {
    const arr = eventsBySid.get(ev.session_id) ?? [];
    arr.push(ev);
    eventsBySid.set(ev.session_id, arr);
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

  const lines: string[] = [];

  for (const rawRow of rawSessions) {
    const session = normalizeSessionRow(rawRow);
    if (!session.id) continue;

    const events = eventsBySid.get(session.id) ?? [];
    const checkin = checkinBySid.get(session.id) ?? null;
    const writes = writesBySid.get(session.id) ?? [];

    const webBotAuthStatus = determineWebBotAuthStatus(session, events);
    if (webBotAuthStatus === 'verified') {
      continue;
    }

    const baseInput = buildScoringInputFromRows(session, events, checkin, writes);
    const scoringInput = enrichScoringInput(baseInput, session, events);
    const scoringResult = scoreSession(scoringInput);

    const effectiveTier = session.tier !== 'unknown' ? session.tier : scoringResult.tier;
    const effectiveScore =
      effectiveTier === 'human' && scoringResult.tier === 'human'
        ? scoringResult.score
        : Math.max(session.score ?? 0, scoringResult.score);

    const confidence: 'low' | 'medium' | 'high' =
      effectiveScore >= 80 ? 'high' : effectiveScore >= 40 ? 'medium' : 'low';

    const agentSuspected =
      effectiveTier === 'self_identified' ||
      effectiveTier === 'llm_agent' ||
      effectiveTier === 'scraper' ||
      effectiveScore >= 40;

    const attckSet = new Set<string>([
      ...(session.mitre_techniques ?? []),
      ...(scoringResult.mitre_techniques ?? []),
    ]);

    const payloadSha256Prefix = await computeSanitizedPayloadPrefix(
      session,
      events,
      checkin,
      writes,
    );

    const entry: TlpClearFeedEntry = {
      schema_version: '1.0',
      event_window_utc: toHourlyUtcBucket(session.last_seen, session.first_seen),
      persona_sector: mapPersonaSector(session.persona),
      network_prefix: normalizeNetworkPrefix(session.network_prefix),
      asn: session.asn ?? null,
      as_org: session.as_org ?? null,
      country: session.country ?? null,
      tls_profile: parseTlsProfile(session),
      ua_family: normalizeUaFamily(session.user_agent),
      web_bot_auth_status: webBotAuthStatus,
      behavior: mapEvidenceToBehaviorCodes(scoringResult.evidence),
      attck_ics: Array.from(attckSet),
      agent_suspected: agentSuspected,
      confidence,
      tlp: 'CLEAR',
      payload_sha256_prefix: payloadSha256Prefix,
      notes: TLP_CLEAR_NOTES,
    };

    lines.push(JSON.stringify(entry));
  }

  return lines.join('\n');
}
