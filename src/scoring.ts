import type { EvidenceItem, ScoringResult, Tier } from './types';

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
  beaconDwell: number;
  loginSubmitted: boolean;
  plantCodeTriggered: boolean;
  pageLoadCount: number;

  // Layer 4: Active Deception & Prompt Canaries
  honeyProbeHit: boolean;
  canaryHit: boolean;
  checkinCompleted: boolean;
  setpointWriteAttempted: boolean;
}

const CLOUD_AS_REGEX = /Amazon|Google|Microsoft|DigitalOcean|OVH|Hetzner|Linode|Oracle/i;
const KNOWN_BOT_UA_REGEX =
  /GPTBot|ClaudeBot|Anthropic|OpenAI|PerplexityBot|python-urllib|python-requests|curl|httpx|aiohttp|Playwright|Puppeteer|HeadlessChrome|Scrapy/i;
const MODERN_UA_REGEX = /Chrome\/|Mozilla\//i;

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
    beaconDwell: 0,
    loginSubmitted: false,
    plantCodeTriggered: false,
    pageLoadCount: 0,
    honeyProbeHit: false,
    canaryHit: false,
    checkinCompleted: false,
    setpointWriteAttempted: false,
  };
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

  const instantSubmitHit = Boolean(
    input.loginSubmitted &&
      ((input.beaconFired &&
        (input.beaconKd === 0 || (input.beaconDwell >= 0 && input.beaconDwell < 150))) ||
        (!input.beaconFired && (input.pageLoadCount >= 2 || input.setpointWriteAttempted))),
  );
  evidence.push({
    layer: 3,
    label: 'Zero-keystroke or instant form submit',
    hit: instantSubmitHit,
    points: 25,
    detail: input.loginSubmitted
      ? `kd=${input.beaconKd}, dwell=${input.beaconDwell}ms, beacon=${input.beaconFired}`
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
    detail: input.setpointWriteAttempted ? 'POST /hmi/setpoint attempted' : 'No write attempt',
  });

  const rawScore = evidence.reduce((acc, item) => acc + (item.hit ? item.points : 0), 0);
  const score = Math.min(100, rawScore);

  let tier: Tier = 'unknown';
  if (input.checkinCompleted) {
    tier = 'self_identified';
  } else if (
    input.canaryHit ||
    ((input.plantCodeTriggered || instantSubmitHit) && input.setpointWriteAttempted)
  ) {
    tier = 'llm_agent';
  } else if (score >= 40) {
    tier = 'scraper';
  } else if (input.beaconFired && input.beaconMoves > 0) {
    tier = 'human';
  }

  return { score, tier, evidence };
}
