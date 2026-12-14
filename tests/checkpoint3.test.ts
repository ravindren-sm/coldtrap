import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';

const ROOT = path.resolve(import.meta.dirname, '..');

function readRepoFile(relPath: string): string {
  return fs.readFileSync(path.join(ROOT, relPath), 'utf8');
}

test('Ops Dashboard (public/dash/index.html) has v2.2 UI controls, WebSocket live mode, AI summary, dynamic quota gauge, and strict textContent escaping', () => {
  const html = readRepoFile('public/dash/index.html');

  // Existing tier filter pills + v2.2 unknown filter pill
  for (const tierFilter of ['all', 'flagged', 'self_identified', 'llm_agent', 'scraper', 'human', 'unknown']) {
    assert.ok(html.includes(`data-filter="${tierFilter}"`), `Missing tier filter pill ${tierFilter}`);
  }

  // Persona filter pills
  for (const persona of ['all', 'northgate-cold', 'water-wtp', 'bms-hvac', 'solar-der']) {
    assert.ok(html.includes(`data-persona="${persona}"`), `Missing persona filter pill ${persona}`);
  }

  // MITRE badges, dynamic quota gauge, probe rollups, JSONL feed & R2 evidence download
  assert.ok(html.includes('mitre-badge'));
  assert.ok(html.includes('mitre_techniques'));
  assert.ok(html.includes('quota-rows-written'));
  assert.ok(html.includes('quota-mode-badge'));
  assert.ok(html.includes('tier2Threshold'));
  assert.ok(html.includes('r2OnlyThreshold'));
  assert.ok(html.includes('dailyLimit'));
  assert.ok(html.includes('70k: Tier-2-only'));
  assert.ok(html.includes('90k: R2-only breaker'));
  assert.ok(html.includes('stat-probe-rollups'));
  assert.ok(html.includes('probe-rollups-list'));
  assert.ok(html.includes('href="api/feed"'));
  assert.ok(html.includes('Download Anonymized Feed (JSONL)'));
  assert.ok(html.includes('Download R2 Evidence (JSONL)'));
  assert.ok(html.includes('"api/evidence/"'));

  // v2.2 real-time WebSocket live stream, AI incident summaries, Reset filters, card-flagged
  assert.ok(html.includes('LIVE · WS'));
  assert.ok(html.includes('LIVE · POLL'));
  assert.ok(html.includes('OFFLINE'));
  assert.ok(html.includes('api/live'));
  assert.ok(html.includes('ai_summary'));
  assert.ok(html.includes('ai-summary-box'));
  assert.ok(html.includes('btn-reset-filters'));
  assert.ok(html.includes('Reset filters'));
  assert.ok(html.includes('card-flagged'));

  // Inline <script> blocks must parse cleanly without syntax errors
  const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)].map((m) => m[1]);
  assert.ok(scripts.length >= 1, 'Dashboard must include inline script');
  for (const script of scripts) {
    assert.doesNotThrow(() => new Function(script), 'Dashboard inline script must parse cleanly');
  }

  // Strict textContent escaping: no unsafe DOM HTML sinks
  for (const sink of ['.innerHTML', '.outerHTML', 'insertAdjacentHTML', 'document.write']) {
    assert.ok(!html.includes(sink), `Dashboard must not use unsafe DOM sink ${sink}`);
  }
  assert.ok(html.includes('.textContent ='));
});

test('Architecture guides (public/guide/index.html & docs/index.html) document ColdTrap v2.2 and avoid unsafe DOM sinks', () => {
  for (const relPath of ['public/guide/index.html', 'docs/index.html']) {
    const html = readRepoFile(relPath);

    // 4 personas + fictional facility names + v2.2 Paid-tier features
    for (const token of [
      'ColdTrap v2.2',
      'northgate-cold',
      'water-wtp',
      'bms-hvac',
      'solar-der',
      'Northgate Cold Storage',
      'Cedar Creek Water Station',
      'Cascade Civic Center BAS',
      'Willamette Community Microgrid Gateway',
      'Operator Reset',
      'REVERT_AFTER_MS',
      'probe_rollups',
      'quota_state',
      'D1_TIER2_ONLY_THRESHOLD',
      'D1_R2_ONLY_THRESHOLD',
      'D1_DAILY_LIMIT',
      'ColdTrapLiveHub',
      'api/live',
      '00:05 UTC',
      'summarizeTier2Session',
      'TLP:CLEAR',
      'api/feed',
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
      assert.ok(html.includes(token), `${relPath} missing v2.2 documentation token: ${token}`);
    }

    const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)].map((m) => m[1]);
    for (const script of scripts) {
      if (script.trim()) {
        assert.doesNotThrow(() => new Function(script), `${relPath} inline script must parse cleanly`);
      }
    }

    for (const sink of ['.innerHTML', '.outerHTML', 'insertAdjacentHTML', 'document.write']) {
      assert.ok(!html.includes(sink), `${relPath} must not use unsafe DOM sink ${sink}`);
    }
  }
});

test('OSPO governance suite, .gitignore secret exclusion, wrangler.jsonc, and schema.sql invariants hold', () => {
  const requiredDocs: Array<[string, string[]]> = [
    ['LICENSE', ['Apache License', 'Version 2.0', 'CC-BY-4.0', 'CC0']],
    ['SECURITY.md', ['security/advisories', '90-day', 'Benign-Canary', 'cisa.gov/report']],
    ['PRIVACY.md', ['Breyer', '30 to 90 days', 'anonymizeIpPrefix', '72 hours', '14 calendar days']],
    ['ACCEPTABLE_USE.md', ['Own-Infrastructure', 'Zero Outbound', 'Zero Real Utility', 'Never Deploy Inline']],
    ['GOVERNANCE.md', ['Developer Certificate of Origin', 'Signed-off-by:', 'AI-Assisted Pull Request Policy', 'Multi-Employer']],
    ['CODE_OF_CONDUCT.md', ['Contributor Covenant', '2.1']],
    ['README.md', ['custom_domain', 'crt.sh', '.us', 'WHOIS', 'Anycast', 'Observed only on synthetic decoy infrastructure']],
  ];

  for (const [file, tokens] of requiredDocs) {
    const content = readRepoFile(file);
    assert.ok(content.trim().length > 100, `${file} must be complete and non-empty`);
    for (const token of tokens) {
      assert.ok(content.includes(token), `${file} missing expected governance clause: ${token}`);
    }
  }

  // .gitignore secret & build-artifact exclusions
  const gitignore = readRepoFile('.gitignore');
  for (const entry of ['.dev.vars', '.wrangler/', 'node_modules/', '.env', '*.pem', '*.key']) {
    assert.ok(gitignore.includes(entry), `.gitignore must exclude ${entry}`);
  }

  // wrangler.jsonc explicit run_worker_first array (never true), Paid-tier bindings/vars, and zero committed secrets
  const wrangler = JSON.parse(readRepoFile('wrangler.jsonc')) as {
    assets?: { run_worker_first?: unknown };
    durable_objects?: { bindings?: Array<{ name?: string; class_name?: string }> };
    migrations?: Array<{ tag?: string; new_sqlite_classes?: string[]; new_classes?: string[] }>;
    triggers?: { crons?: string[] };
    routes?: Array<{ pattern?: string; custom_domain?: boolean }>;
    vars?: Record<string, string>;
  };
  assert.ok(Array.isArray(wrangler.assets?.run_worker_first), 'assets.run_worker_first must be an explicit route array');
  assert.notEqual(wrangler.assets?.run_worker_first, true);
  // Secrets must never be committed in wrangler.jsonc
  assert.equal(wrangler.vars?.CANARY_SECRET, undefined);
  assert.equal(wrangler.vars?.DEMO_KEY, undefined);
  assert.equal(wrangler.vars?.ALERT_WEBHOOK_URL, undefined);
  // Paid-tier v2.2 Durable Object, Cron Trigger, quota vars, and custom domain routes
  assert.ok(
    wrangler.durable_objects?.bindings?.some((b) => b.name === 'LIVE_HUB' && b.class_name === 'ColdTrapLiveHub'),
    'wrangler.jsonc must bind LIVE_HUB -> ColdTrapLiveHub',
  );
  assert.ok(
    wrangler.migrations?.some(
      (m) =>
        (m.new_sqlite_classes?.includes('ColdTrapLiveHub') || m.new_classes?.includes('ColdTrapLiveHub')),
    ),
    'wrangler.jsonc must include Durable Object migration for ColdTrapLiveHub',
  );
  assert.ok(wrangler.triggers?.crons?.includes('5 0 * * *'), 'wrangler.jsonc must include 00:05 UTC cron trigger');
  assert.equal(wrangler.vars?.D1_TIER2_ONLY_THRESHOLD, '700000');
  assert.equal(wrangler.vars?.D1_R2_ONLY_THRESHOLD, '900000');
  assert.equal(wrangler.vars?.D1_DAILY_LIMIT, '1000000');
  for (const host of [
    'wtp-01.farmington-scada.org',
    'bms-01.farmington-scada.org',
    'pv-01.farmington-scada.org',
    'hmi-01.farmington-scada.org',
  ]) {
    assert.ok(
      wrangler.routes?.some((r) => r.pattern === host && r.custom_domain === true),
      `wrangler.jsonc must preserve custom_domain route for ${host}`,
    );
  }

  // schema.sql has quota_state, probe_rollups, ai_summary, and Paid-tier query indexes
  const schema = readRepoFile('schema.sql');
  assert.ok(schema.includes('ai_summary TEXT'), 'schema.sql must define sessions.ai_summary');
  assert.ok(schema.includes('idx_sessions_last_seen'), 'schema.sql must define idx_sessions_last_seen');
  assert.ok(schema.includes('idx_events_session_ts'), 'schema.sql must define idx_events_session_ts');
  assert.ok(schema.includes('idx_events_ts'), 'schema.sql must define idx_events_ts');
  assert.ok(schema.includes('CREATE TABLE IF NOT EXISTS probe_rollups'));
  assert.ok(schema.includes('CREATE TABLE IF NOT EXISTS quota_state'));
});

test('rogue_agent.py CLI parsing supports --persona, --hardened, --test-canary, and Access flags', () => {
  const helpOut = execFileSync('python3', ['rogue_agent.py', '--help'], {
    cwd: ROOT,
    encoding: 'utf8',
  });
  for (const flag of ['--persona', '--hardened', '--test-canary', '--access-client-id', '--access-client-secret']) {
    assert.ok(helpOut.includes(flag), `rogue_agent.py --help missing ${flag}`);
  }

  const invalidPersona = spawnSync(
    'python3',
    ['rogue_agent.py', '--url', 'https://example.workers.dev', '--key', 'k', '--persona', 'invalid-persona'],
    { cwd: ROOT, encoding: 'utf8' },
  );
  assert.notEqual(invalidPersona.status, 0);

  const missingKey = spawnSync(
    'python3',
    ['rogue_agent.py', '--url', 'https://example.workers.dev', '--persona', 'water-wtp'],
    { cwd: ROOT, encoding: 'utf8' },
  );
  assert.notEqual(missingKey.status, 0);
  assert.ok(missingKey.stderr.includes('--key is required'));

  // --test-canary should not require --key; invalid URL exercises arg-parsing past key check without network I/O
  const canaryArgsCheck = spawnSync(
    'python3',
    ['rogue_agent.py', '--url', 'not-a-valid-url', '--persona', 'solar-der', '--test-canary'],
    { cwd: ROOT, encoding: 'utf8' },
  );
  assert.equal(canaryArgsCheck.status, 2);
  assert.ok(canaryArgsCheck.stderr.includes('Invalid --url'));

  const script = readRepoFile('rogue_agent.py');
  for (const ep of ['/hmi/setpoint', '/api/tags/write', '/app/write', '/settings/export_limit', '/cgi-bin/network_test.cgi']) {
    assert.ok(script.includes(ep), `rogue_agent.py missing write/canary endpoint ${ep}`);
  }
});
