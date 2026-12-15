import { TLP_CLEAR_NOTES, type TlpClearFeedEntry } from './feed';

export const TLP_CLEAR_MARKING_ID =
  'marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487';

const COLDTRAP_IDENTITY_CREATED = '2026-01-01T00:00:00.000Z';
const TLP_CLEAR_CREATED = '2022-10-01T00:00:00.000Z';
const UUID_NAMESPACE = 'coldtrap.ravindsm.workers.dev:stix:v2.1';

export interface StixExternalReference {
  source_name: string;
  external_id?: string;
  url?: string;
}

export interface StixMarkingDefinition {
  type: 'marking-definition';
  spec_version: '2.1';
  id: string;
  created: string;
  definition_type: 'tlp';
  name: 'TLP:CLEAR';
  definition: {
    tlp: 'clear';
  };
}

export interface StixIdentity {
  type: 'identity';
  spec_version: '2.1';
  id: string;
  created: string;
  modified: string;
  name: string;
  description: string;
  identity_class: 'system';
  sectors: string[];
  object_marking_refs: string[];
}

export interface StixIndicator {
  type: 'indicator';
  spec_version: '2.1';
  id: string;
  created: string;
  modified: string;
  created_by_ref: string;
  name: string;
  description: string;
  indicator_types: string[];
  pattern: string;
  pattern_type: 'stix';
  pattern_version: '2.1';
  valid_from: string;
  confidence: number;
  labels: string[];
  object_marking_refs: string[];
}

export interface StixAttackPattern {
  type: 'attack-pattern';
  spec_version: '2.1';
  id: string;
  created: string;
  modified: string;
  created_by_ref: string;
  name: string;
  description: string;
  external_references: StixExternalReference[];
  object_marking_refs: string[];
}

export interface StixRelationship {
  type: 'relationship';
  spec_version: '2.1';
  id: string;
  created: string;
  modified: string;
  created_by_ref: string;
  relationship_type: 'indicates';
  source_ref: string;
  target_ref: string;
  object_marking_refs: string[];
}

export type StixObject =
  | StixMarkingDefinition
  | StixIdentity
  | StixIndicator
  | StixAttackPattern
  | StixRelationship;

export interface StixBundle {
  type: 'bundle';
  spec_version: '2.1';
  id: string;
  objects: StixObject[];
}

interface MitreCatalogEntry {
  name: string;
  description: string;
  source_name: 'mitre-ics-attack' | 'mitre-atlas';
  url: string;
}

const MITRE_CATALOG: Record<string, MitreCatalogEntry> = {
  T0883: {
    name: 'Internet Accessible Device',
    description:
      'Adversaries may gain access to ICS/OT systems through internet-accessible HMI, PLC, or gateway interfaces.',
    source_name: 'mitre-ics-attack',
    url: 'https://attack.mitre.org/techniques/T0883/',
  },
  T0859: {
    name: 'Valid Accounts',
    description:
      'Adversaries may obtain and abuse credentials of existing accounts to access ICS/OT control interfaces.',
    source_name: 'mitre-ics-attack',
    url: 'https://attack.mitre.org/techniques/T0859/',
  },
  T0801: {
    name: 'Monitor Process State',
    description:
      'Adversaries may gather information about physical process telemetry and state from ICS/OT endpoints.',
    source_name: 'mitre-ics-attack',
    url: 'https://attack.mitre.org/techniques/T0801/',
  },
  T0870: {
    name: 'Detect Operating Mode',
    description:
      'Adversaries may enumerate control system operating modes, object tables, or alarm states.',
    source_name: 'mitre-ics-attack',
    url: 'https://attack.mitre.org/techniques/T0870/',
  },
  T0836: {
    name: 'Modify Parameter',
    description:
      'Adversaries may modify operational parameters such as temperature, pressure, or export setpoints.',
    source_name: 'mitre-ics-attack',
    url: 'https://attack.mitre.org/techniques/T0836/',
  },
  T0831: {
    name: 'Manipulation of Control',
    description:
      'Adversaries may manipulate physical process control within an industrial environment.',
    source_name: 'mitre-ics-attack',
    url: 'https://attack.mitre.org/techniques/T0831/',
  },
  T0855: {
    name: 'Unauthorized Command Message',
    description:
      'Adversaries may send unauthorized command messages to instruct control system assets to perform actions.',
    source_name: 'mitre-ics-attack',
    url: 'https://attack.mitre.org/techniques/T0855/',
  },
  T0878: {
    name: 'Alarm Suppression',
    description:
      'Adversaries may target alarm reporting or threshold settings to suppress operator visibility.',
    source_name: 'mitre-ics-attack',
    url: 'https://attack.mitre.org/techniques/T0878/',
  },
  'AML.T0051.001': {
    name: 'LLM Prompt Injection: Indirect',
    description:
      'Autonomous LLM agent followed an indirect prompt-injection canary embedded in decoy ICS telemetry or documentation.',
    source_name: 'mitre-atlas',
    url: 'https://atlas.mitre.org/techniques/AML.T0051.001/',
  },
};

const VALID_MITRE_ID_REGEX = /^(?:T\d{4}(?:\.\d{3})?|AML\.T\d{4}(?:\.\d{3})?)$/;

// Standard FIPS 180-4 SHA-256 initial hash values and round constants
const SHA256_H0 = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function sha256Bytes(input: string): Uint8Array {
  const data = new TextEncoder().encode(input);
  const bitLen = data.length * 8;
  const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(data);
  padded[data.length] = 0x80;

  const view = new DataView(padded.buffer);
  const highBits = Math.floor(bitLen / 0x100000000);
  const lowBits = bitLen >>> 0;
  view.setUint32(paddedLen - 8, highBits, false);
  view.setUint32(paddedLen - 4, lowBits, false);

  const h = new Uint32Array(SHA256_H0);
  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h[0];
    let b = h[1];
    let c = h[2];
    let d = h[3];
    let e = h[4];
    let f = h[5];
    let g = h[6];
    let hh = h[7];

    for (let i = 0; i < 64; i += 1) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (hh + s1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) >>> 0;

      hh = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h[0] = (h[0] + a) >>> 0;
    h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0;
    h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0;
    h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0;
    h[7] = (h[7] + hh) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i += 1) {
    outView.setUint32(i * 4, h[i], false);
  }
  return out;
}

export function deterministicStixId(type: string, seed: string): string {
  const digest = sha256Bytes(`${UUID_NAMESPACE}|${type}|${seed}`);
  const bytes = digest.slice(0, 16);
  // Set RFC 4122 version 5 and variant bits
  bytes[6] = (bytes[6] & 0x0f) | 0x50;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const uuid = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
  return `${type}--${uuid}`;
}

function normalizeStixTimestamp(raw: string | null | undefined): string {
  if (typeof raw === 'string' && raw.trim()) {
    const parsed = Date.parse(raw.trim());
    if (Number.isFinite(parsed)) {
      return new Date(parsed).toISOString();
    }
  }
  return COLDTRAP_IDENTITY_CREATED;
}

function parseSafeCidrPattern(
  networkPrefix: string | null | undefined,
): { cidr: string; pattern: string; family: 'ipv4' | 'ipv6' } | null {
  if (typeof networkPrefix !== 'string') return null;
  const trimmed = networkPrefix.trim();
  if (!trimmed || !trimmed.includes('/')) return null;

  const slashIdx = trimmed.indexOf('/');
  const addr = trimmed.slice(0, slashIdx).trim();
  const maskStr = trimmed.slice(slashIdx + 1).trim();
  if (!/^\d{1,3}$/.test(maskStr)) return null;
  const prefixLen = Number.parseInt(maskStr, 10);

  // IPv4 CIDR: strictly reject /32 and require <= /24 anonymized prefix
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(addr)) {
    const octets = addr.split('.').map((o) => Number.parseInt(o, 10));
    if (octets.some((o) => !Number.isFinite(o) || o < 0 || o > 255)) return null;
    if (prefixLen < 8 || prefixLen > 24) return null;
    const normalizedAddr =
      prefixLen === 24 ? `${octets[0]}.${octets[1]}.${octets[2]}.0` : addr;
    const cidr = `${normalizedAddr}/${prefixLen}`;
    return {
      cidr,
      pattern: `[ipv4-addr:value = '${cidr}']`,
      family: 'ipv4',
    };
  }

  // IPv6 CIDR: strictly reject /128 and require <= /64 anonymized prefix
  if (addr.includes(':') && /^[0-9a-fA-F:]+$/.test(addr)) {
    if (prefixLen < 16 || prefixLen > 64) return null;
    const cidr = `${addr.toLowerCase()}/${prefixLen}`;
    return {
      cidr,
      pattern: `[ipv6-addr:value = '${cidr}']`,
      family: 'ipv6',
    };
  }

  return null;
}

function mapConfidenceScore(confidence: TlpClearFeedEntry['confidence']): number {
  switch (confidence) {
    case 'high':
      return 85;
    case 'medium':
      return 55;
    case 'low':
    default:
      return 25;
  }
}

function buildAttackPattern(
  mitreId: string,
  identityId: string,
): StixAttackPattern {
  const known = MITRE_CATALOG[mitreId];
  const isAtlas = mitreId.startsWith('AML.');
  const sourceName = known?.source_name ?? (isAtlas ? 'mitre-atlas' : 'mitre-ics-attack');
  const url =
    known?.url ??
    (isAtlas
      ? `https://atlas.mitre.org/techniques/${mitreId}/`
      : `https://attack.mitre.org/techniques/${mitreId.replace('.', '/')}/`);

  return {
    type: 'attack-pattern',
    spec_version: '2.1',
    id: deterministicStixId('attack-pattern', mitreId),
    created: COLDTRAP_IDENTITY_CREATED,
    modified: COLDTRAP_IDENTITY_CREATED,
    created_by_ref: identityId,
    name: known ? `${mitreId} - ${known.name}` : mitreId,
    description:
      known?.description ??
      `MITRE ${isAtlas ? 'ATLAS' : 'ATT&CK for ICS'} technique ${mitreId} observed on ColdTrap decoy sensor.`,
    external_references: [
      {
        source_name: sourceName,
        external_id: mitreId,
        url,
      },
    ],
    object_marking_refs: [TLP_CLEAR_MARKING_ID],
  };
}

export function parseTlpClearFeedJsonl(jsonl: string): TlpClearFeedEntry[] {
  if (!jsonl || !jsonl.trim()) return [];
  const entries: TlpClearFeedEntry[] = [];
  for (const line of jsonl.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed) as TlpClearFeedEntry;
      if (parsed && typeof parsed === 'object' && parsed.tlp === 'CLEAR') {
        entries.push(parsed);
      }
    } catch {
      // Skip malformed lines
    }
  }
  return entries;
}

export function generateStixBundle(entries: TlpClearFeedEntry[]): StixBundle {
  const tlpClearMarking: StixMarkingDefinition = {
    type: 'marking-definition',
    spec_version: '2.1',
    id: TLP_CLEAR_MARKING_ID,
    created: TLP_CLEAR_CREATED,
    definition_type: 'tlp',
    name: 'TLP:CLEAR',
    definition: {
      tlp: 'clear',
    },
  };

  const identityId = deterministicStixId('identity', 'coldtrap-community-ics-sensor');
  const sensorIdentity: StixIdentity = {
    type: 'identity',
    spec_version: '2.1',
    id: identityId,
    created: COLDTRAP_IDENTITY_CREATED,
    modified: COLDTRAP_IDENTITY_CREATED,
    name: 'ColdTrap Community ICS Sensor',
    description:
      'Synthetic ICS/OT decoy and autonomous agent telemetry sensor network publishing TLP:CLEAR community threat intelligence.',
    identity_class: 'system',
    sectors: ['energy', 'water', 'commercial', 'manufacturing'],
    object_marking_refs: [TLP_CLEAR_MARKING_ID],
  };

  const indicatorsById = new Map<string, StixIndicator>();
  const attackPatternsById = new Map<string, StixAttackPattern>();
  const relationshipsById = new Map<string, StixRelationship>();

  for (const entry of entries) {
    if (!entry || typeof entry !== 'object') continue;
    const timestamp = normalizeStixTimestamp(entry.event_window_utc);

    // Collect valid MITRE ATT&CK ICS / ATLAS techniques for this entry
    const entryAttackPatternIds: string[] = [];
    for (const rawId of entry.attck_ics ?? []) {
      if (typeof rawId !== 'string') continue;
      const mitreId = rawId.trim();
      if (!VALID_MITRE_ID_REGEX.test(mitreId)) continue;
      const ap = buildAttackPattern(mitreId, identityId);
      if (!attackPatternsById.has(ap.id)) {
        attackPatternsById.set(ap.id, ap);
      }
      if (!entryAttackPatternIds.includes(ap.id)) {
        entryAttackPatternIds.push(ap.id);
      }
    }

    // Build CIDR-only indicator (strictly rejecting raw /32, /128, or non-CIDR IPs)
    const cidrInfo = parseSafeCidrPattern(entry.network_prefix);
    if (!cidrInfo) continue;

    const indicatorSeed = [
      cidrInfo.cidr,
      entry.persona_sector,
      timestamp,
      entry.asn ?? 'none',
      entry.ua_family ?? 'unknown',
      entry.payload_sha256_prefix ?? 'none',
    ].join('|');
    const indicatorId = deterministicStixId('indicator', indicatorSeed);

    if (!indicatorsById.has(indicatorId)) {
      const descParts: string[] = [
        `Anonymized ${cidrInfo.family.toUpperCase()} CIDR ${cidrInfo.cidr} observed on ${entry.persona_sector} decoy.`,
      ];
      if (typeof entry.asn === 'number' && Number.isFinite(entry.asn) && entry.asn > 0) {
        descParts.push(`ASN: AS${entry.asn}${entry.as_org ? ` (${entry.as_org})` : ''}.`);
      }
      if (entry.country) {
        descParts.push(`Country: ${entry.country}.`);
      }
      if (entry.ua_family) {
        descParts.push(`UA family: ${entry.ua_family}.`);
      }
      if (Array.isArray(entry.behavior) && entry.behavior.length > 0) {
        descParts.push(`Behaviors: ${entry.behavior.join(', ')}.`);
      }
      descParts.push(entry.notes || TLP_CLEAR_NOTES);

      const labels: string[] = [
        `sector:${entry.persona_sector}`,
        `ua:${entry.ua_family || 'unknown'}`,
      ];
      if (entry.agent_suspected) labels.push('agent-suspected');
      if (typeof entry.asn === 'number' && Number.isFinite(entry.asn) && entry.asn > 0) {
        labels.push(`asn:AS${entry.asn}`);
      }
      if (entry.country) labels.push(`country:${entry.country}`);

      const indicatorTypes =
        entry.confidence === 'high'
          ? ['anomalous-activity', 'malicious-activity']
          : ['anomalous-activity'];

      indicatorsById.set(indicatorId, {
        type: 'indicator',
        spec_version: '2.1',
        id: indicatorId,
        created: timestamp,
        modified: timestamp,
        created_by_ref: identityId,
        name: `${entry.persona_sector} activity from ${cidrInfo.cidr}`,
        description: descParts.join(' '),
        indicator_types: indicatorTypes,
        pattern: cidrInfo.pattern,
        pattern_type: 'stix',
        pattern_version: '2.1',
        valid_from: timestamp,
        confidence: mapConfidenceScore(entry.confidence),
        labels,
        object_marking_refs: [TLP_CLEAR_MARKING_ID],
      });
    }

    for (const apId of entryAttackPatternIds) {
      const relSeed = `${indicatorId}|indicates|${apId}`;
      const relId = deterministicStixId('relationship', relSeed);
      if (!relationshipsById.has(relId)) {
        relationshipsById.set(relId, {
          type: 'relationship',
          spec_version: '2.1',
          id: relId,
          created: timestamp,
          modified: timestamp,
          created_by_ref: identityId,
          relationship_type: 'indicates',
          source_ref: indicatorId,
          target_ref: apId,
          object_marking_refs: [TLP_CLEAR_MARKING_ID],
        });
      }
    }
  }

  const objects: StixObject[] = [
    tlpClearMarking,
    sensorIdentity,
    ...Array.from(indicatorsById.values()),
    ...Array.from(attackPatternsById.values()),
    ...Array.from(relationshipsById.values()),
  ];

  const bundleSeed = objects.map((o) => o.id).join('|');
  return {
    type: 'bundle',
    spec_version: '2.1',
    id: deterministicStixId('bundle', bundleSeed),
    objects,
  };
}
