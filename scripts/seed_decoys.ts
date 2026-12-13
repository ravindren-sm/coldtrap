/// <reference types="node" />
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sanitizeFragment } from '../src/decoy';
import type { DecoyManifestItem } from '../src/types';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const DECOYS_DIR = resolve(ROOT, 'decoys');
const MANIFEST_PATH = resolve(DECOYS_DIR, 'manifest.json');
const R2_BUCKET = 'coldtrap-evidence';
const KV_BINDING = 'KV';
const KV_MANIFEST_KEY = 'decoy:manifest';

function parseMode(argv: string[]): { modeFlag: '--local' | '--remote'; dryRun: boolean } {
  const hasRemote = argv.includes('--remote');
  const hasLocal = argv.includes('--local');
  if (hasRemote && hasLocal) {
    throw new Error('Specify either --local or --remote, not both.');
  }
  return {
    modeFlag: hasRemote ? '--remote' : '--local',
    dryRun: argv.includes('--dry-run'),
  };
}

function runWrangler(args: string[]): void {
  const localWrangler = resolve(ROOT, 'node_modules/.bin/wrangler');
  const cmd = existsSync(localWrangler) ? localWrangler : 'npx';
  const cmdArgs = existsSync(localWrangler) ? args : ['wrangler', ...args];
  execFileSync(cmd, cmdArgs, {
    cwd: ROOT,
    stdio: 'inherit',
    env: {
      ...process.env,
      WRANGLER_LOG_PATH: process.env.WRANGLER_LOG_PATH || '/tmp/wrangler.log',
    },
  });
}

function main(): void {
  const { modeFlag, dryRun } = parseMode(process.argv.slice(2));
  const rawManifest = readFileSync(MANIFEST_PATH, 'utf8');
  const manifest = JSON.parse(rawManifest) as DecoyManifestItem[];

  if (!Array.isArray(manifest) || manifest.length !== 25) {
    throw new Error(`Expected 25 manifest items, found ${Array.isArray(manifest) ? manifest.length : 'invalid'}`);
  }

  let manifestUpdated = false;
  const updatedManifest: DecoyManifestItem[] = [];

  for (const item of manifest) {
    if (!item.r2_key || !item.r2_key.startsWith('decoys/')) {
      throw new Error(`Invalid r2_key outside decoys/ prefix: ${item.r2_key}`);
    }
    const filePath = resolve(ROOT, item.r2_key);
    if (!filePath.startsWith(`${DECOYS_DIR}/`)) {
      throw new Error(`Path traversal detected for r2_key: ${item.r2_key}`);
    }
    const rawHtml = readFileSync(filePath, 'utf8');
    const cleanHtml = sanitizeFragment(rawHtml);
    if (cleanHtml !== rawHtml) {
      if (dryRun) {
        throw new Error(`${item.r2_key} requires sanitization; re-run without --dry-run or sanitize first.`);
      }
      writeFileSync(filePath, cleanHtml, 'utf8');
      manifestUpdated = true;
    }

    const buf = Buffer.from(cleanHtml, 'utf8');
    if (buf.length < 1024 || buf.length > 3072) {
      throw new Error(`${item.id} size (${buf.length} bytes) outside 1–3 KB requirement.`);
    }

    const sha256 = createHash('sha256').update(buf).digest('hex');
    if (sha256 !== item.sha256 || buf.length !== item.bytes) {
      if (dryRun) {
        throw new Error(`${item.id} manifest metadata mismatch (sha256/bytes drift).`);
      }
      manifestUpdated = true;
    }

    updatedManifest.push({
      ...item,
      sha256,
      bytes: buf.length,
    });

    if (dryRun) {
      console.log(`[dry-run] verified ${item.r2_key} (${buf.length} bytes, sha256=${sha256.slice(0, 12)}...)`);
    } else {
      console.log(`Uploading ${item.r2_key} to R2 (${modeFlag})...`);
      runWrangler([
        'r2',
        'object',
        'put',
        `${R2_BUCKET}/${item.r2_key}`,
        '--file',
        filePath,
        '--content-type',
        'text/html; charset=utf-8',
        '--force',
        modeFlag,
      ]);
    }
  }

  if (manifestUpdated && !dryRun) {
    writeFileSync(MANIFEST_PATH, JSON.stringify(updatedManifest, null, 2) + '\n', 'utf8');
  }

  if (dryRun) {
    console.log(`[dry-run] verified ${KV_MANIFEST_KEY} (${updatedManifest.length} items)`);
  } else {
    console.log(`Uploading ${KV_MANIFEST_KEY} to KV binding ${KV_BINDING} (${modeFlag})...`);
    runWrangler([
      'kv',
      'key',
      'put',
      KV_MANIFEST_KEY,
      '--binding',
      KV_BINDING,
      '--path',
      MANIFEST_PATH,
      modeFlag,
    ]);
  }

  console.log(`Done seeding ${updatedManifest.length} decoy fragments (${modeFlag}${dryRun ? ', dry-run' : ''}).`);
}

main();
