import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';

const ROOT = path.resolve(import.meta.dirname, '..');

function readRepoFile(relPath: string): string {
  return fs.readFileSync(path.join(ROOT, relPath), 'utf8');
}

test('Ops Dashboard (public/dash/index.html) has v2.1 UI controls, MITRE badges, quota gauge, and strict textContent escaping', () => {
  const html = readRepoFile('public/dash/index.html');

  // Existing tier filter pills retained
  for (const tierFilter of ['all', 'flagged', 'self_identified', 'llm_agent', 'scraper', 'human']) {
    assert.ok(html.includes(`data-filter="${tierFilter}"`), `Missing tier filter pill ${tierFilter}`);
  }

  // New persona filter pills
  for (const persona of ['all', 'northgate-cold', 'water-wtp', 'bms-hvac', 'solar-der']) {
    assert.ok(html.includes(`data-persona="${persona}"`), `Missing persona filter pill ${persona}`);
  }

  // MITRE badges, quota gauge (70k/90k), probe rollups, JSONL feed & R2 evidence download
  assert.ok(html.includes('mitre-badge'));
  assert.ok(html.includes('mitre_techniques'));
  assert.ok(html.includes('quota-rows-written'));
  assert.ok(html.includes('quota-mode-badge'));
  assert.ok(html.includes('70k: Tier-2-only'));
  assert.ok(html.includes('90k: R2-only breaker'));
  assert.ok(html.includes('stat-probe-rollups'));
  assert.ok(html.includes('probe-rollups-list'));
  assert.ok(html.includes('href="api/feed"'));
  assert.ok(html.includes('Download Anonymized Feed (JSONL)'));
  assert.ok(html.includes('Download R2 Evidence (JSONL)'));
  assert.ok(html.includes('"api/evidence/"'));

  // Strict textContent escaping: no unsafe DOM HTML sinks
  for (const sink of ['.innerHTML', '.outerHTML', 'insertAdjacentHTML', 'document.write']) {
    assert.ok(!html.includes(sink), `Dashboard must not use unsafe DOM sink ${sink}`);
  }
  assert.ok(html.includes('.textContent ='));
});

test('Architecture guides (public/guide/index.html & docs/index.html) document ColdTrap v2.1 and avoid unsafe DOM sinks', () => {
  for (const relPath of ['public/guide/index.html', 'docs/index.html']) {
    const html = readRepoFile(relPath);

    // 4 personas + fictional facility names
    for (const token of [
      'ColdTrap v2.1',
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
      '70,000',
      '90,000',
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
      assert.ok(html.includes(token), `${relPath} missing v2.1 documentation token: ${token}`);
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

  // wrangler.jsonc explicit run_worker_first array (never true) and zero committed secrets
  const wrangler = JSON.parse(readRepoFile('wrangler.jsonc')) as {
    assets?: { run_worker_first?: unknown };
    vars?: Record<string, string>;
  };
  assert.ok(Array.isArray(wrangler.assets?.run_worker_first), 'assets.run_worker_first must be an explicit route array');
  assert.notEqual(wrangler.assets?.run_worker_first, true);
  assert.equal(wrangler.vars?.CANARY_SECRET, undefined);
  assert.equal(wrangler.vars?.DEMO_KEY, undefined);
  assert.equal(wrangler.vars?.ACCESS_AUD, undefined);

  // schema.sql has quota_state, probe_rollups, and zero secondary indexes on events
  const schema = readRepoFile('schema.sql');
  assert.ok(schema.includes('DROP INDEX IF EXISTS idx_events_session'));
  assert.ok(!/CREATE\s+INDEX\b/i.test(schema), 'schema.sql must not create secondary indexes');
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
