import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import worker from '../src/index';
import { handleScheduled } from '../src/cron';
import type { TlpClearFeedEntry } from '../src/feed';
import {
  TLP_CLEAR_MARKING_ID,
  generateStixBundle,
  parseTlpClearFeedJsonl,
  type StixAttackPattern,
  type StixBundle,
  type StixIndicator,
  type StixMarkingDefinition,
  type StixRelationship,
} from '../src/stix';
import {
  listDashboardSessions,
  resetStoreCachesForTests,
} from '../src/store';
import type { Env, SessionRecord } from '../src/types';

const ROOT = path.resolve(import.meta.dirname, '..');

function makeSession(id: string, overrides: Partial<SessionRecord> = {}): SessionRecord {
  const now = Date.now();
  return {
    id,
    canary: `ct-${id}`,
    first_seen: now - 5_000,
    last_seen: now,
    asn: 16509,
    as_org: 'Amazon.com, Inc.',
    country: 'US',
    city: 'Ashburn',
    colo: 'IAD',
    http_protocol: 'HTTP/2',
    tls_fp: 'TLSv1.3:AEAD-AES128-GCM-SHA256',
    client_tcp_rtt: 14,
    user_agent: 'python-httpx/0.27.0',
    signed_agent: null,
    tier: 'llm_agent',
    score: 92,
    linked_to: null,
    trapped_pages: 3,
    seconds_wasted: 12.4,
    persona: 'northgate-cold',
    mitre_techniques: ['T0883', 'T0836', 'AML.T0051.001'],
    tls_hello_len: 512,
    tls_ext_sha1: 'abc123',
    network_prefix: '54.239.28.0/24',
    ai_summary: null,
    ...overrides,
  };
}

function createV23MockEnv(envOverrides: Partial<Env> = {}) {
  const sessions = new Map<string, Record<string, unknown>>();
  const events: Array<Record<string, unknown>> = [];
  const checkins = new Map<string, Record<string, unknown>>();
  const attemptedWrites: Array<Record<string, unknown>> = [];
  const probeRollups: Array<{ hour_utc: string; persona: string; path_class: string; asn: number; hits: number }> = [];
  const quotaState = new Map<string, number>();
  const r2Store = new Map<string, { body: string; opts?: unknown }>();

  const runSql = (sql: string, params: unknown[]) => {
    const q = sql.replace(/\s+/g, ' ').trim();

    if (/^SELECT/i.test(q)) {
      if (/FROM quota_state WHERE day_utc = \?/i.test(q)) {
        const day = String(params[0] ?? '');
        const rows = quotaState.get(day);
        return {
          first: rows !== undefined ? { rows_written: rows } : null,
          results: rows !== undefined ? [{ rows_written: rows }] : [],
        };
      }
      if (/SUM\(hits\)/i.test(q) && /FROM probe_rollups WHERE hour_utc LIKE \?/i.test(q)) {
        const prefix = String(params[0] ?? '').replace(/%$/, '');
        const total = probeRollups
          .filter((r) => r.hour_utc.startsWith(prefix))
          .reduce((sum, r) => sum + r.hits, 0);
        return { first: { total_hits: total }, results: [{ total_hits: total }] };
      }
      if (/FROM probe_rollups/i.test(q)) {
        return { first: probeRollups[0] ?? null, results: [...probeRollups] };
      }
      if (/FROM sessions WHERE last_seen >= \? AND last_seen < \?/i.test(q)) {
        const startMs = Number(params[0] ?? 0);
        const endMs = Number(params[1] ?? Number.MAX_SAFE_INTEGER);
        const rows = Array.from(sessions.values()).filter((s) => {
          const ls = Number(s.last_seen ?? 0);
          return ls >= startMs && ls < endMs;
        });
        return { first: rows[0] ?? null, results: rows };
      }
      if (/FROM sessions/i.test(q)) {
        const rows = Array.from(sessions.values()).sort(
          (a, b) => Number(b.last_seen ?? 0) - Number(a.last_seen ?? 0),
        );
        return { first: rows[0] ?? null, results: rows };
      }
      if (/FROM events/i.test(q)) {
        return { first: events[0] ?? null, results: [...events] };
      }
      if (/FROM checkins/i.test(q)) {
        const rows = Array.from(checkins.values());
        return { first: rows[0] ?? null, results: rows };
      }
      if (/FROM attempted_writes/i.test(q)) {
        return { first: attemptedWrites[0] ?? null, results: [...attemptedWrites] };
      }
      return { first: null, results: [] };
    }

    if (/INSERT INTO quota_state/i.test(q)) {
      const day = String(params[0] ?? '');
      const delta = Number(params[1] ?? 0);
      quotaState.set(day, (quotaState.get(day) ?? 0) + delta);
    }

    return { first: null, results: [] };
  };

  const makeStatement = (sql: string, boundParams: unknown[] = []) => ({
    bind: (...params: unknown[]) => makeStatement(sql, params),
    first: async () => runSql(sql, boundParams).first,
    all: async () => ({ results: runSql(sql, boundParams).results }),
    run: async () => {
      runSql(sql, boundParams);
      return { success: true, meta: { changes: 1 } };
    },
  });

  const db = {
    prepare: (sql: string) => makeStatement(sql),
    batch: async (stmts: Array<{ run: () => Promise<unknown> }>) => {
      const out = [];
      for (const s of stmts) out.push(await s.run());
      return out;
    },
  } as unknown as D1Database;

  const r2 = {
    put: async (key: string, body: string | ReadableStream | ArrayBuffer, opts?: unknown) => {
      r2Store.set(key, { body: String(body), opts });
      return {};
    },
    get: async (key: string) => {
      const found = r2Store.get(key);
      if (!found) return null;
      return { text: async () => found.body };
    },
  } as unknown as R2Bucket;

  const assets = {
    fetch: async () => new Response('<html>asset</html>', { status: 200 }),
  } as unknown as Fetcher;

  const env: Env = {
    DB: db,
    R2: r2,
    ASSETS: assets,
    OPS_PATH: 'ops-7f3k2q',
    CANARY_SECRET: 'test-secret',
    ...envOverrides,
  };

  const ctx = {
    waitUntil: (p: Promise<unknown>) => {
      void p;
    },
    passThroughOnException: () => {},
  } as unknown as ExecutionContext;

  const seedSession = (session: SessionRecord) => {
    sessions.set(session.id, {
      ...session,
      mitre_techniques: JSON.stringify(session.mitre_techniques),
    });
  };

  return { env, ctx, r2Store, seedSession };
}

test('generateStixBundle emits valid STIX 2.1 with TLP:CLEAR marking, CIDR-only prefixes (zero /32 or /128), attack-patterns, and relationships', () => {
  const entries: TlpClearFeedEntry[] = [
    {
      tlp: 'CLEAR',
      schema_version: 'coldtrap.tlp-clear.v1',
      event_window_utc: '2026-12-14T18:00:00.000Z',
      persona_sector: 'cold-storage',
      asn: 16509,
      as_org: 'Amazon.com, Inc.',
      country: 'US',
      network_prefix: '54.239.28.0/24',
      ua_family: 'python-httpx',
      agent_suspected: true,
      behavior: ['setpoint_write', 'canary_triggered'],
      attck_ics: ['T0883', 'T0836', 'AML.T0051.001'],
      payload_sha256_prefix: 'a1b2c3d4e5f60718',
      confidence: 'high',
      notes: 'Observed only on synthetic decoy infrastructure.',
    },
    {
      tlp: 'CLEAR',
      schema_version: 'coldtrap.tlp-clear.v1',
      event_window_utc: '2026-12-14T18:00:00.000Z',
      persona_sector: 'water-wtp',
      asn: 14061,
      as_org: 'DigitalOcean, LLC',
      country: 'DE',
      network_prefix: '2001:db8:abcd::/48',
      ua_family: 'curl',
      agent_suspected: false,
      behavior: ['recon_scan'],
      attck_ics: ['T0883', 'T0801'],
      payload_sha256_prefix: null,
      confidence: 'medium',
      notes: 'Observed only on synthetic decoy infrastructure.',
    },
    // Unsafe raw /32 IPv4 — MUST be rejected from indicators
    {
      tlp: 'CLEAR',
      schema_version: 'coldtrap.tlp-clear.v1',
      event_window_utc: '2026-12-14T18:00:00.000Z',
      persona_sector: 'bms-hvac',
      asn: 64512,
      as_org: 'Raw Host Net',
      country: 'US',
      network_prefix: '198.51.100.42/32',
      ua_family: 'generic',
      agent_suspected: false,
      behavior: ['recon_scan'],
      attck_ics: ['T0883'],
      payload_sha256_prefix: null,
      confidence: 'low',
      notes: 'Should be dropped.',
    },
    // Unsafe raw /128 IPv6 — MUST be rejected from indicators
    {
      tlp: 'CLEAR',
      schema_version: 'coldtrap.tlp-clear.v1',
      event_window_utc: '2026-12-14T18:00:00.000Z',
      persona_sector: 'solar-der',
      asn: 64513,
      as_org: 'Raw IPv6 Net',
      country: 'NL',
      network_prefix: '2001:db8:1234:5678::99/128',
      ua_family: 'generic',
      agent_suspected: false,
      behavior: ['recon_scan'],
      attck_ics: ['T0883'],
      payload_sha256_prefix: null,
      confidence: 'low',
      notes: 'Should be dropped.',
    },
    // Unsafe bare IP without CIDR — MUST be rejected
    {
      tlp: 'CLEAR',
      schema_version: 'coldtrap.tlp-clear.v1',
      event_window_utc: '2026-12-14T18:00:00.000Z',
      persona_sector: 'cold-storage',
      asn: 64514,
      as_org: 'Bare IP Net',
      country: 'GB',
      network_prefix: '203.0.113.77',
      ua_family: 'generic',
      agent_suspected: false,
      behavior: ['recon_scan'],
      attck_ics: ['T0883'],
      payload_sha256_prefix: null,
      confidence: 'low',
      notes: 'Should be dropped.',
    },
  ];

  const bundleA = generateStixBundle(entries);
  const bundleB = generateStixBundle(entries);

  // STIX 2.1 envelope & determinism
  assert.equal(bundleA.type, 'bundle');
  assert.equal(bundleA.spec_version, '2.1');
  assert.ok(bundleA.id.startsWith('bundle--'));
  assert.deepEqual(bundleA, bundleB, 'STIX bundle generation must be deterministic');

  // TLP:CLEAR marking-definition
  const markings = bundleA.objects.filter(
    (o): o is StixMarkingDefinition => o.type === 'marking-definition',
  );
  assert.equal(markings.length, 1);
  assert.equal(markings[0].id, TLP_CLEAR_MARKING_ID);
  assert.equal(markings[0].spec_version, '2.1');
  assert.equal(markings[0].name, 'TLP:CLEAR');
  assert.equal(markings[0].definition.tlp, 'clear');

  // ColdTrap Community ICS Sensor identity
  const identities = bundleA.objects.filter((o) => o.type === 'identity');
  assert.equal(identities.length, 1);
  assert.equal(identities[0].spec_version, '2.1');
  assert.equal(identities[0].name, 'ColdTrap Community ICS Sensor');

  // Indicators: only the 2 valid CIDR prefixes, zero /32, /128, or bare IPs
  const indicators = bundleA.objects.filter(
    (o): o is StixIndicator => o.type === 'indicator',
  );
  assert.equal(indicators.length, 2, 'Only anonymized CIDR prefixes should produce indicators');
  const patterns = indicators.map((i) => i.pattern).sort();
  assert.deepEqual(patterns, [
    "[ipv4-addr:value = '54.239.28.0/24']",
    "[ipv6-addr:value = '2001:db8:abcd::/48']",
  ]);
  for (const ind of indicators) {
    assert.equal(ind.spec_version, '2.1');
    assert.equal(ind.pattern_type, 'stix');
    assert.equal(ind.pattern_version, '2.1');
    assert.deepEqual(ind.object_marking_refs, [TLP_CLEAR_MARKING_ID]);
  }

  const serialized = JSON.stringify(bundleA);
  assert.ok(!serialized.includes('198.51.100.42'), 'Raw /32 IPv4 must never appear in STIX bundle');
  assert.ok(!serialized.includes('/32'), '/32 CIDR must never appear in STIX bundle');
  assert.ok(!serialized.includes('2001:db8:1234:5678::99'), 'Raw /128 IPv6 must never appear in STIX bundle');
  assert.ok(!serialized.includes('/128'), '/128 CIDR must never appear in STIX bundle');
  assert.ok(!serialized.includes('203.0.113.77'), 'Bare IP must never appear in STIX bundle');

  // Attack-patterns for MITRE ATT&CK ICS & ATLAS
  const attackPatterns = bundleA.objects.filter(
    (o): o is StixAttackPattern => o.type === 'attack-pattern',
  );
  const mitreIds = attackPatterns
    .map((ap) => ap.external_references[0]?.external_id)
    .sort();
  assert.deepEqual(mitreIds, ['AML.T0051.001', 'T0801', 'T0836', 'T0883']);

  const atlasAp = attackPatterns.find(
    (ap) => ap.external_references[0]?.external_id === 'AML.T0051.001',
  );
  assert.equal(atlasAp?.external_references[0]?.source_name, 'mitre-atlas');

  // Relationships linking indicators -> attack-patterns with `indicates`
  const relationships = bundleA.objects.filter(
    (o): o is StixRelationship => o.type === 'relationship',
  );
  // Indicator 1 links to 3 MITRE IDs (T0883, T0836, AML.T0051.001); Indicator 2 links to 2 (T0883, T0801)
  assert.equal(relationships.length, 5);
  const indicatorIds = new Set(indicators.map((i) => i.id));
  const apIds = new Set(attackPatterns.map((ap) => ap.id));
  for (const rel of relationships) {
    assert.equal(rel.spec_version, '2.1');
    assert.equal(rel.relationship_type, 'indicates');
    assert.ok(indicatorIds.has(rel.source_ref), 'relationship source_ref must reference an indicator');
    assert.ok(apIds.has(rel.target_ref), 'relationship target_ref must reference an attack-pattern');
    assert.deepEqual(rel.object_marking_refs, [TLP_CLEAR_MARKING_ID]);
  }

  // Round-trip helper parseTlpClearFeedJsonl ignores malformed lines
  const parsed = parseTlpClearFeedJsonl(`${JSON.stringify(entries[0])}\nnot-json\n`);
  assert.equal(parsed.length, 1);
  assert.equal(parsed[0].network_prefix, '54.239.28.0/24');
});

test('GET /<OPS_PATH>/api/stix is Access-gated and returns application/stix+json; daily cron archives .stix.json to R2', async () => {
  resetStoreCachesForTests();
  const { env, ctx, r2Store, seedSession } = createV23MockEnv();

  seedSession(
    makeSession('stix-sess-1', {
      network_prefix: '54.239.28.0/24',
      mitre_techniques: ['T0883', 'T0836'],
      tier: 'llm_agent',
      score: 90,
      last_seen: Date.now() - 10_000,
    }),
  );

  // 1. Access configured + missing JWT -> 401
  const gatedEnv: Env = {
    ...env,
    ACCESS_TEAM_DOMAIN: 'https://test-team.cloudflareaccess.com',
    ACCESS_AUD: 'test-aud-tag',
  };
  const unauthRes = await worker.fetch(
    new Request('https://coldtrap.example.com/ops-7f3k2q/api/stix', { method: 'GET' }),
    gatedEnv,
    ctx,
  );
  assert.equal(unauthRes.status, 401, 'GET /<OPS_PATH>/api/stix must be gated by Cloudflare Access');

  // 2. Authorized (local-dev bypass) GET -> 200 with application/stix+json
  const okRes = await worker.fetch(
    new Request('https://coldtrap.example.com/ops-7f3k2q/api/stix', { method: 'GET' }),
    env,
    ctx,
  );
  assert.equal(okRes.status, 200);
  assert.match(okRes.headers.get('Content-Type') ?? '', /^application\/stix\+json/i);
  assert.match(
    okRes.headers.get('Content-Disposition') ?? '',
    /attachment;\s*filename="coldtrap-stix-bundle\.json"/,
  );
  assert.equal(okRes.headers.get('Cache-Control'), 'no-store');

  const bundle = (await okRes.json()) as StixBundle;
  assert.equal(bundle.type, 'bundle');
  assert.equal(bundle.spec_version, '2.1');
  assert.ok(bundle.objects.some((o) => o.type === 'marking-definition' && o.id === TLP_CLEAR_MARKING_ID));
  assert.ok(
    bundle.objects.some(
      (o) => o.type === 'indicator' && o.pattern === "[ipv4-addr:value = '54.239.28.0/24']",
    ),
  );
  assert.ok(bundle.objects.some((o) => o.type === 'attack-pattern'));
  assert.ok(bundle.objects.some((o) => o.type === 'relationship' && o.relationship_type === 'indicates'));

  // 3. HEAD returns 200 with application/stix+json and empty body
  const headRes = await worker.fetch(
    new Request('https://coldtrap.example.com/ops-7f3k2q/api/stix', { method: 'HEAD' }),
    env,
    ctx,
  );
  assert.equal(headRes.status, 200);
  assert.match(headRes.headers.get('Content-Type') ?? '', /^application\/stix\+json/i);
  assert.equal(await headRes.text(), '');

  // 4. Daily cron archives feeds/YYYY-MM-DD.stix.json alongside feeds/YYYY-MM-DD.jsonl
  const nowMs = Date.UTC(2026, 11, 15, 0, 5, 0);
  await handleScheduled(
    { scheduledTime: nowMs, cron: '5 0 * * *' } as ScheduledController,
    env,
    ctx,
  );
  assert.ok(r2Store.has('feeds/2026-12-14.jsonl'), 'Cron should write daily JSONL archive');
  const stixArchive = r2Store.get('feeds/2026-12-14.stix.json');
  assert.ok(stixArchive, 'Cron should write daily STIX 2.1 archive feeds/YYYY-MM-DD.stix.json');
  const archivedBundle = JSON.parse(stixArchive.body) as StixBundle;
  assert.equal(archivedBundle.type, 'bundle');
  assert.equal(archivedBundle.spec_version, '2.1');
});

test('listDashboardSessions returns tls_clusters (detecting multi-ASN clusters) and top_asns', async () => {
  resetStoreCachesForTests();
  const { env, seedSession } = createV23MockEnv();
  const sharedFp = 'TLSv1.3:AEAD-CHACHA20-POLY1305-SHA256';
  const otherFp = 'TLSv1.2:ECDHE-RSA-AES128-GCM-SHA256';

  // 3 sessions sharing the same tls_fp + tls_hello_len across 3 distinct ASNs (rotating proxy / botnet cluster)
  seedSession(
    makeSession('cl-1', {
      tls_fp: sharedFp,
      tls_hello_len: 517,
      asn: 16509,
      as_org: 'Amazon.com, Inc.',
      country: 'US',
      persona: 'northgate-cold',
      score: 95,
    }),
  );
  seedSession(
    makeSession('cl-2', {
      tls_fp: sharedFp,
      tls_hello_len: 517,
      asn: 14061,
      as_org: 'DigitalOcean, LLC',
      country: 'DE',
      persona: 'water-wtp',
      score: 82,
    }),
  );
  seedSession(
    makeSession('cl-3', {
      tls_fp: sharedFp,
      tls_hello_len: 517,
      asn: 24940,
      as_org: 'Hetzner Online GmbH',
      country: 'FI',
      persona: 'solar-der',
      score: 77,
    }),
  );

  // 2 sessions on a single ASN with a different TLS fingerprint
  seedSession(
    makeSession('single-1', {
      tls_fp: otherFp,
      tls_hello_len: 320,
      asn: 16509,
      as_org: 'Amazon.com, Inc.',
      country: 'US',
      persona: 'bms-hvac',
      score: 64,
    }),
  );
  seedSession(
    makeSession('single-2', {
      tls_fp: otherFp,
      tls_hello_len: 320,
      asn: 16509,
      as_org: 'Amazon.com, Inc.',
      country: 'US',
      persona: 'northgate-cold',
      score: 58,
    }),
  );

  const payload = await listDashboardSessions(env, 50);

  // tls_clusters assertions
  assert.ok(Array.isArray(payload.tls_clusters));
  assert.equal(payload.tls_clusters.length, 2);

  const multiCluster = payload.tls_clusters[0];
  assert.equal(multiCluster.tls_fp, sharedFp);
  assert.equal(multiCluster.tls_hello_len, 517);
  assert.equal(multiCluster.sessions, 3);
  assert.equal(multiCluster.distinct_asns, 3, 'Should detect multi-ASN cluster sharing the same tls_fp');
  assert.deepEqual(multiCluster.asns, [14061, 16509, 24940]);
  assert.deepEqual(multiCluster.countries, ['DE', 'FI', 'US']);
  assert.deepEqual(multiCluster.personas, ['northgate-cold', 'solar-der', 'water-wtp']);
  assert.equal(multiCluster.max_score, 95);

  const singleCluster = payload.tls_clusters[1];
  assert.equal(singleCluster.tls_fp, otherFp);
  assert.equal(singleCluster.tls_hello_len, 320);
  assert.equal(singleCluster.sessions, 2);
  assert.equal(singleCluster.distinct_asns, 1);
  assert.deepEqual(singleCluster.asns, [16509]);
  assert.equal(singleCluster.max_score, 64);

  // top_asns assertions
  assert.ok(Array.isArray(payload.top_asns));
  assert.equal(payload.top_asns.length, 3);
  assert.equal(payload.top_asns[0].asn, 16509);
  assert.equal(payload.top_asns[0].as_org, 'Amazon.com, Inc.');
  assert.equal(payload.top_asns[0].country, 'US');
  assert.equal(payload.top_asns[0].sessions, 3);
  assert.equal(payload.top_asns[0].max_score, 95);
  assert.equal(payload.top_asns[1].asn, 14061);
  assert.equal(payload.top_asns[1].max_score, 82);
  assert.equal(payload.top_asns[2].asn, 24940);
  assert.equal(payload.top_asns[2].max_score, 77);
});

test('public/dash/index.html includes STIX 2.1 download link, TLS cluster & Top ASN panels, valid JS syntax, and zero unsafe DOM sinks', () => {
  const html = fs.readFileSync(path.join(ROOT, 'public/dash/index.html'), 'utf8');

  // STIX 2.1 download link
  assert.ok(html.includes('id="btn-download-stix"'), 'Missing STIX 2.1 download button ID');
  assert.ok(html.includes('href="api/stix"'), 'Missing api/stix href');
  assert.ok(html.includes('coldtrap-stix-bundle.json'), 'Missing STIX bundle download filename');
  assert.ok(html.includes('Download STIX 2.1 Bundle'), 'Missing STIX 2.1 download label');

  // TLS Fingerprint Clusters & Top ASN Trends panels
  assert.ok(html.includes('id="intel-trends-details"'), 'Missing collapsible intel trends section');
  assert.ok(html.includes('TLS Fingerprint Clusters'), 'Missing TLS Fingerprint Clusters heading');
  assert.ok(html.includes('Top ASN Trends'), 'Missing Top ASN Trends heading');
  assert.ok(html.includes('tls_clusters'), 'Missing tls_clusters wiring');
  assert.ok(html.includes('top_asns'), 'Missing top_asns wiring');
  assert.ok(html.includes('distinct_asns'), 'Missing distinct_asns multi-ASN check');
  assert.ok(html.includes('cluster-multi-badge'), 'Missing multi-ASN cluster highlight badge');
  assert.ok(html.includes('https://radar.cloudflare.com/as'), 'Missing Cloudflare Radar ASN link');

  // Inline <script> blocks must parse cleanly
  const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)].map((m) => m[1]);
  assert.ok(scripts.length >= 1, 'Dashboard must contain at least one inline script');
  for (const script of scripts) {
    assert.doesNotThrow(() => new Function(script), 'Dashboard inline script must parse cleanly');
  }

  // Zero unsafe DOM sinks (strict textContent escaping)
  for (const sink of ['.innerHTML', '.outerHTML', 'insertAdjacentHTML', 'document.write']) {
    assert.ok(!html.includes(sink), `Dashboard must not use unsafe DOM sink ${sink}`);
  }
  assert.ok(html.includes('.textContent ='), 'Dashboard must use strict textContent escaping');
});
