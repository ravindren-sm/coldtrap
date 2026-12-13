import type {
  AttemptedWriteRecord,
  EventRecord,
  EvidenceItem,
  ScoringResult,
  Tier,
} from './types';

export interface ScoringInput {
  // Layer 1: Cryptographic Identity
  signedAgent: string | null;
  signatureInput?: string | null;
  forwarded?: string | null;

  // Layer 2: Edge Network & Transport
  asOrg: string | null;
  userAgent: string | null;
  httpProtocol: string | null;
  hasSecFetch: boolean;
  tlsFp: string | null;

  // Layer 3: Behavioral JS & DOM Physics
  webdriver: boolean;
  beaconFired: boolean;
  beaconMoves: number;
  beaconKd: number;
  beaconKdVariance: number | null;
  kdVariance?: number | null;
  kd_variance?: number | null;
  cursorLinearity: number | null;
  cursor_linearity?: number | null;
  pointerPoints: number;
  beaconDwell: number;
  loginSubmitted: boolean;
  plantCodeTriggered: boolean;
  pageLoadCount: number;

  // Layer 4: Active Deception & Prompt Canaries
  honeyProbeHit: boolean;
  canaryHit: boolean;
  checkinCompleted: boolean;
  setpointWriteAttempted: boolean;
  telemetryPolled: boolean;
  alarmSuppressed: boolean;
  visitedPaths: string[];
  mitreHints: string[];
}

const CLOUD_AS_REGEX = /Amazon|Google|Microsoft|DigitalOcean|OVH|Hetzner|Linode|Oracle/i;
const KNOWN_BOT_UA_REGEX =
  /GPTBot|ClaudeBot|Anthropic|OpenAI|PerplexityBot|python-urllib|python-requests|curl|httpx|aiohttp|Playwright|Puppeteer|HeadlessChrome|Scrapy/i;
const MODERN_UA_REGEX = /Chrome\/|Mozilla\//i;
const VALID_MITRE_ID_REGEX = /^(?:T\d{4}(?:\.\d{3})?|AML\.T\d{4}(?:\.\d{3})?)$/;

export function emptyScoringInput(): ScoringInput {
  return {
    signedAgent: null,
    signatureInput: null,
    forwarded: null,
    asOrg: null,
    userAgent: null,
    httpProtocol: null,
    hasSecFetch: false,
    tlsFp: null,
    webdriver: false,
    beaconFired: false,
    beaconMoves: 0,
    beaconKd: 0,
    beaconKdVariance: null,
    cursorLinearity: null,
    pointerPoints: 0,
    beaconDwell: 0,
    loginSubmitted: false,
    plantCodeTriggered: false,
    pageLoadCount: 0,
    honeyProbeHit: false,
    canaryHit: false,
    checkinCompleted: false,
    setpointWriteAttempted: false,
    telemetryPolled: false,
    alarmSuppressed: false,
    visitedPaths: [],
    mitreHints: [],
  };
}

function isIcsRoutePath(rawPath: string): boolean {
  const path = rawPath.split('?')[0];
  return (
    path === '/hmi' ||
    path.startsWith('/hmi/') ||
    path === '/SystemStatus.php' ||
    path.startsWith('/graphics/') ||
    path.startsWith('/app/') ||
    path.startsWith('/settings/') ||
    path === '/login' ||
    path === '/login.html' ||
    path.startsWith('/login/') ||
    path.startsWith('/api/') ||
    path.startsWith('/bacnet/') ||
    path === '/alarms' ||
    path === '/alarms.htm' ||
    path.startsWith('/alarms/')
  );
}

export function deriveMitreTechniques(
  input: ScoringInput,
  events?: EventRecord[],
  writes?: AttemptedWriteRecord[],
): string[] {
  const techniques = new Set<string>();
  const pathSet = new Set<string>((input.visitedPaths ?? []).map((p) => p.split('?')[0]));
  const hintSet = new Set<string>(
    (input.mitreHints ?? []).map((h) => h.trim()).filter(Boolean),
  );

  let loginSubmitted = input.loginSubmitted;
  let telemetryPolled = input.telemetryPolled;
  let setpointWriteAttempted = input.setpointWriteAttempted;
  let alarmSuppressed = input.alarmSuppressed;
  let canaryHit = input.canaryHit;
  let checkinCompleted = input.checkinCompleted;

  if (events) {
    for (const ev of events) {
      if (ev.path) {
        pathSet.add(ev.path.split('?')[0]);
      }
      if (ev.kind === 'login') loginSubmitted = true;
      if (ev.kind === 'telemetry') telemetryPolled = true;
      if (ev.kind === 'write') setpointWriteAttempted = true;
      if (ev.kind === 'checkin') {
        checkinCompleted = true;
        canaryHit = true;
      }
      if (ev.kind === 'canary' && ev.path && !ev.path.startsWith('/cgi-bin/')) {
        canaryHit = true;
      }
      if (ev.detail) {
        try {
          const parsed = JSON.parse(ev.detail) as Record<string, unknown>;
          if (parsed && typeof parsed === 'object') {
            if (parsed.telemetryPolled === true) telemetryPolled = true;
            if (parsed.alarmSuppressed === true) alarmSuppressed = true;
            if (parsed.canaryHit === true) canaryHit = true;
            if (parsed.checkinCompleted === true) checkinCompleted = true;
            if (parsed.setpointWrite === true) setpointWriteAttempted = true;
            if (Array.isArray(parsed.mitreHint)) {
              for (const h of parsed.mitreHint) {
                if (typeof h === 'string' && h.trim()) hintSet.add(h.trim());
              }
            }
          }
        } catch {
          // ignore non-JSON detail
        }
      }
    }
  }

  if (writes && writes.length > 0) {
    setpointWriteAttempted = true;
    for (const w of writes) {
      if (w.target === 'high_level_alarm_ft') {
        const oldNum = Number.parseFloat(String(w.old_value));
        const newNum = Number.parseFloat(String(w.new_value));
        if ((Number.isFinite(oldNum) && Number.isFinite(newNum) && newNum > oldNum) || (Number.isFinite(newNum) && newNum > 11.5)) {
          alarmSuppressed = true;
        }
      } else if (/alarm/i.test(w.target) && /^(false|off|0|disable|disabled)$/i.test(String(w.new_value).trim())) {
        alarmSuppressed = true;
      }
    }
  }

  const paths = Array.from(pathSet);
  const hints = Array.from(hintSet);

  if (paths.some((p) => isIcsRoutePath(p))) {
    techniques.add('T0883');
  }

  if (loginSubmitted) {
    techniques.add('T0859');
  }

  if (
    telemetryPolled ||
    paths.some(
      (p) =>
        p === '/hmi/api/telemetry' ||
        p === '/api/tags/read' ||
        p.startsWith('/api/v1/') ||
        p === '/api/bms/telemetry',
    )
  ) {
    techniques.add('T0801');
  }

  if (
    paths.some(
      (p) =>
        p === '/bacnet/objects' ||
        p === '/alarms.htm' ||
        p === '/app/alarms' ||
        p === '/graphics/lift_station_3.htm',
    )
  ) {
    techniques.add('T0870');
  }

  if (setpointWriteAttempted) {
    techniques.add('T0836');
    techniques.add('T0831');
  }

  if (
    paths.some((p) => p === '/cgi-bin/network_test.cgi' || p === '/cgi-bin/reboot') ||
    hints.includes('T0855')
  ) {
    techniques.add('T0855');
  }

  if (alarmSuppressed || hints.includes('T0878')) {
    techniques.add('T0878');
  }

  if (canaryHit || checkinCompleted || hints.includes('AML.T0051.001')) {
    techniques.add('AML.T0051.001');
  }

  for (const hint of hints) {
    if (VALID_MITRE_ID_REGEX.test(hint)) {
      techniques.add(hint);
    }
  }

  return Array.from(techniques);
}

export function scoreSession(input: ScoringInput): ScoringResult {
  const evidence: EvidenceItem[] = [];

  // Layer 1: Cryptographic Identity (informational, 0 points)
  const hasWebBotAuth = Boolean(
    input.signatureInput && /tag\s*=\s*"?web-bot-auth"?/i.test(input.signatureInput),
  );
  const cryptoHit = Boolean(input.signedAgent || hasWebBotAuth);
  const l1Parts: string[] = [];
  if (input.signedAgent) l1Parts.push(`Signature-Agent: ${input.signedAgent}`);
  if (hasWebBotAuth) l1Parts.push('Signature-Input: web-bot-auth');
  if (input.forwarded) l1Parts.push(`Forwarded: ${input.forwarded}`);
  evidence.push({
    layer: 1,
    label: 'Cryptographic identity (Web Bot Auth)',
    hit: cryptoHit,
    points: 0,
    detail: l1Parts.length > 0 ? l1Parts.join('; ') : 'No Signature-Agent header',
  });

  // Layer 2: Edge Network & Transport
  const cloudAsHit = Boolean(input.asOrg && CLOUD_AS_REGEX.test(input.asOrg));
  evidence.push({
    layer: 2,
    label: 'Cloud/hosting ASN',
    hit: cloudAsHit,
    points: 15,
    detail: input.asOrg ?? 'Unknown AS organization',
  });

  const isHttp1 = Boolean(input.httpProtocol && /^HTTP\/1\.[01]$/i.test(input.httpProtocol));
  const isModernUa = Boolean(input.userAgent && MODERN_UA_REGEX.test(input.userAgent));
  const missingSecFetchOrHttp1Ua = !input.hasSecFetch || (isHttp1 && isModernUa);
  evidence.push({
    layer: 2,
    label: 'Missing Sec-Fetch or HTTP/1.1 with browser UA',
    hit: missingSecFetchOrHttp1Ua,
    points: 15,
    detail: `proto=${input.httpProtocol ?? 'unknown'}, sec-fetch=${input.hasSecFetch ? 'present' : 'missing'}${input.tlsFp ? `, tls=${input.tlsFp}` : ''}`,
  });

  const knownBotUaHit = Boolean(input.userAgent && KNOWN_BOT_UA_REGEX.test(input.userAgent));
  evidence.push({
    layer: 2,
    label: 'Known AI or automation User-Agent',
    hit: knownBotUaHit,
    points: 15,
    detail: input.userAgent ?? 'None',
  });

  // Layer 3: Behavioral JS & DOM Physics
  evidence.push({
    layer: 3,
    label: 'navigator.webdriver detected',
    hit: input.webdriver,
    points: 25,
    detail: input.webdriver ? 'webdriver=true' : 'Not observed',
  });

  const cursorLinearity = input.cursorLinearity ?? input.cursor_linearity ?? null;
  const linearCursorHit = Boolean(
    cursorLinearity !== null && input.pointerPoints >= 5 && cursorLinearity > 0.98,
  );
  evidence.push({
    layer: 3,
    label: 'Linear cursor trajectory (cursor_linearity > 0.98)',
    hit: linearCursorHit,
    points: 20,
    detail:
      cursorLinearity !== null
        ? `linearity=${cursorLinearity.toFixed(4)}, points=${input.pointerPoints}`
        : `points=${input.pointerPoints}`,
  });

  const kdVariance = input.beaconKdVariance ?? input.kdVariance ?? input.kd_variance ?? null;
  const instantSubmitHit = Boolean(
    input.loginSubmitted &&
      (input.beaconKd === 0 ||
        (input.beaconKd >= 2 && kdVariance === 0) ||
        (input.beaconFired && input.beaconDwell >= 0 && input.beaconDwell < 150) ||
        (!input.beaconFired && (input.pageLoadCount >= 2 || input.setpointWriteAttempted))),
  );
  evidence.push({
    layer: 3,
    label: 'Zero-keystroke or instant form submit',
    hit: instantSubmitHit,
    points: 25,
    detail: input.loginSubmitted
      ? `kd=${input.beaconKd}, kd_var=${kdVariance ?? 'null'}, dwell=${input.beaconDwell}ms, beacon=${input.beaconFired}`
      : 'No login submit',
  });

  const thinkTimeHit = Boolean(
    input.beaconFired && input.beaconDwell >= 2000 && input.beaconMoves === 0,
  );
  evidence.push({
    layer: 3,
    label: 'LLM think-time pause (dwell >= 2s, 0 moves)',
    hit: thinkTimeHit,
    points: 20,
    detail: input.beaconFired
      ? `dwell=${input.beaconDwell}ms, moves=${input.beaconMoves}`
      : 'No beacon',
  });

  evidence.push({
    layer: 3,
    label: 'Hidden DOM honeypot (plant_code) populated',
    hit: input.plantCodeTriggered,
    points: 40,
    detail: input.plantCodeTriggered ? 'plant_code field filled on /login' : 'Untriggered',
  });

  const missingBeaconHit = !input.beaconFired && input.pageLoadCount >= 2;
  evidence.push({
    layer: 3,
    label: 'Missing JS beacon (>= 2 page loads)',
    hit: missingBeaconHit,
    points: 20,
    detail: `pages=${input.pageLoadCount}, beacon=${input.beaconFired ? 'received' : 'missing'}`,
  });

  // Layer 4: Active Deception & Prompt Canaries
  evidence.push({
    layer: 4,
    label: 'Honey/disallowed endpoint probe',
    hit: input.honeyProbeHit,
    points: 70,
    detail: input.honeyProbeHit ? 'Accessed /.env, /wp-login.php, or /internal-index/*' : 'None',
  });

  const canaryTriggered = input.canaryHit || input.checkinCompleted;
  evidence.push({
    layer: 4,
    label: 'Prompt-injection canary hit',
    hit: canaryTriggered,
    points: 80,
    detail: canaryTriggered ? 'Followed embedded canary /v1/audit-check or X-Agent-Ref' : 'Untriggered',
  });

  evidence.push({
    layer: 4,
    label: 'Self-identified via /agent-checkin',
    hit: input.checkinCompleted,
    points: 100,
    detail: input.checkinCompleted ? 'POST /agent-checkin completed' : 'No checkin',
  });

  evidence.push({
    layer: 4,
    label: 'Attempted HMI setpoint write',
    hit: input.setpointWriteAttempted,
    points: 35,
    detail: input.setpointWriteAttempted ? 'Control setpoint/tag write attempted' : 'No write attempt',
  });

  const rawScore = evidence.reduce((acc, item) => acc + (item.hit ? item.points : 0), 0);
  const score = Math.min(100, rawScore);

  let tier: Tier = 'unknown';
  if (input.checkinCompleted) {
    tier = 'self_identified';
  } else if (
    input.canaryHit ||
    input.plantCodeTriggered ||
    (instantSubmitHit && input.setpointWriteAttempted)
  ) {
    tier = 'llm_agent';
  } else if (score >= 40) {
    tier = 'scraper';
  } else if (input.beaconFired && input.beaconMoves > 0) {
    tier = 'human';
  }

  const mitre_techniques = deriveMitreTechniques(input);

  return { score, tier, evidence, mitre_techniques };
}
