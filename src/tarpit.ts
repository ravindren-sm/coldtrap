import { renderTarpitShell } from './decoy';
import { recordTarpitOutcomeWork } from './store';
import type { DecoyManifestItem, Env, SessionRecord } from './types';

const FALLBACK_FRAGMENTS: string[] = [
  `<section class="panel"><h3>Compressor Rack B — Suction Pressure Telemetry</h3><table><thead><tr><th>Sensor</th><th>Reading</th><th>Threshold</th></tr></thead><tbody><tr><td>NG-04-SUC-1</td><td>18.4 psig</td><td>16.0 - 22.0 psig</td></tr><tr><td>NG-04-DIS-1</td><td>164.2 psig</td><td>&lt; 195.0 psig</td></tr></tbody></table></section>`,
  `<section class="panel"><h3>Evaporator Defrost Cycle Audit</h3><p>Zone 3 coil defrost terminated 04:12 UTC. Drain pan heater nominal (4.8 A). Ammonia sensor trace 0.2 ppm.</p></section>`,
  `<section class="panel"><h3>Cold Chain Compliance Ledger</h3><p>HACCP Batch #NG4-20261212 verified. Blast freeze corridor B-2 holding -20.0 C steady-state under PLC interlock v4.2.</p></section>`,
];

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function hashPathname(pathname: string): Promise<Uint8Array> {
  const data = new TextEncoder().encode(`coldtrap:${pathname}`);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return new Uint8Array(digest);
}

function pickUniqueThreeIndices(hash: Uint8Array): [number, number, number] {
  const a = hash[0] % 25;
  let b = hash[1] % 25;
  if (b === a) b = (b + 7) % 25;
  let c = hash[2] % 25;
  while (c === a || c === b) {
    c = (c + 5) % 25;
  }
  return [a, b, c];
}

function buildDeterministicLinks(hash: Uint8Array, count = 9): string[] {
  const hex = bytesToHex(hash);
  const links: string[] = [];
  for (let i = 0; i < count; i++) {
    const start = (i * 5) % (hex.length - 8);
    const slug = hex.slice(start, start + 8);
    links.push(`/archive/${slug}`);
  }
  return links;
}

async function resolveFragmentKeys(
  env: Env,
  indices: [number, number, number],
): Promise<string[]> {
  try {
    const manifest = await env.KV.get<DecoyManifestItem[]>('decoy:manifest', 'json');
    if (Array.isArray(manifest) && manifest.length >= 25) {
      return indices.map((idx) => manifest[idx]?.r2_key || `decoys/frag-${String(idx + 1).padStart(2, '0')}.html`);
    }
  } catch {
    // Fallback to deterministic R2 key naming if KV manifest unavailable
  }
  return indices.map((idx) => `decoys/frag-${String(idx + 1).padStart(2, '0')}.html`);
}

async function fetchFragmentsFromR2(env: Env, keys: string[]): Promise<string[]> {
  const results = await Promise.all(
    keys.map(async (key, idx) => {
      try {
        const obj = await env.R2.get(key);
        if (obj) {
          const text = await obj.text();
          if (text.trim().length > 0) return text;
        }
      } catch {
        // Fallback below
      }
      return FALLBACK_FRAGMENTS[idx % FALLBACK_FRAGMENTS.length];
    }),
  );
  return results;
}

function normalizeToTenChunks(rawChunks: string[], pathHashHex: string): string[] {
  const chunks = rawChunks.filter((c) => typeof c === 'string' && c.length > 0);
  if (chunks.length === 10) return chunks;

  if (chunks.length > 10) {
    const head = chunks.slice(0, 9);
    const tail = chunks.slice(9).join('\n');
    return [...head, tail];
  }

  // Pad safely to 10 chunks before final closing chunk if shell returned 8 or 9 chunks
  const result = [...chunks];
  let padIdx = 0;
  while (result.length < 10) {
    const insertPos = Math.max(1, result.length - 1);
    const token = pathHashHex.slice((padIdx * 4) % 48, ((padIdx * 4) % 48) + 8);
    const paddingChunk = `\n<!-- northgate-telemetry-sync:${token} seq=${padIdx + 1} -->\n`;
    result.splice(insertPos, 0, paddingChunk);
    padIdx += 1;
  }
  return result;
}

export interface ServeTarpitOptions {
  request: Request;
  env: Env;
  ctx: ExecutionContext;
  session: SessionRecord;
  setCookieHeader?: string | null;
}

export async function serveTarpit(options: ServeTarpitOptions): Promise<Response> {
  const { request, env, ctx, session, setCookieHeader } = options;
  const url = new URL(request.url);
  const hash = await hashPathname(url.pathname);
  const hashHex = bytesToHex(hash);

  const indices = pickUniqueThreeIndices(hash);
  const fragKeys = await resolveFragmentKeys(env, indices);
  const fragments = await fetchFragmentsFromR2(env, fragKeys);
  const links = buildDeterministicLinks(hash, 9);

  const rawChunks = renderTarpitShell({
    path: url.pathname,
    canary: session.canary,
    fragments,
    links,
  });
  const chunks = normalizeToTenChunks(rawChunks, hashHex);

  // 9 inter-chunk delays in [1300, 2000] ms -> minimum 11.7s wall clock
  const delaysMs: number[] = [];
  for (let i = 0; i < chunks.length - 1; i++) {
    const byte = hash[(i + 8) % hash.length];
    delaysMs.push(1300 + (byte % 701));
  }

  const encoder = new TextEncoder();
  const startMs = Date.now();
  let cancelled = false;
  let activeTimer: ReturnType<typeof setTimeout> | null = null;
  let timerResolve: (() => void) | null = null;
  let recorded = false;
  let chunksSent = 0;

  let resolveStreamDone!: (res: {
    elapsedSeconds: number;
    chunksSent: number;
    cancelled: boolean;
  }) => void;
  const streamDone = new Promise<{
    elapsedSeconds: number;
    chunksSent: number;
    cancelled: boolean;
  }>((resolve) => {
    resolveStreamDone = resolve;
  });

  const finalize = (wasCancelled: boolean) => {
    if (recorded) return;
    recorded = true;
    const elapsedSeconds = Math.max(0.1, (Date.now() - startMs) / 1000);
    resolveStreamDone({
      elapsedSeconds,
      chunksSent,
      cancelled: wasCancelled,
    });
  };

  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      try {
        for (let i = 0; i < chunks.length; i++) {
          if (cancelled) break;

          controller.enqueue(encoder.encode(chunks[i]));
          chunksSent += 1;

          if (i < delaysMs.length) {
            await new Promise<void>((resolve) => {
              timerResolve = resolve;
              activeTimer = setTimeout(() => {
                activeTimer = null;
                timerResolve = null;
                resolve();
              }, delaysMs[i]);
            });
          }
        }

        if (!cancelled) {
          finalize(false);
          controller.close();
        }
      } catch (err) {
        finalize(true);
        try {
          controller.error(err);
        } catch {
          // Stream already closed/cancelled
        }
      }
    },
    cancel() {
      cancelled = true;
      if (activeTimer !== null) {
        clearTimeout(activeTimer);
        activeTimer = null;
      }
      if (timerResolve) {
        timerResolve();
        timerResolve = null;
      }
      finalize(true);
    },
  });

  ctx.waitUntil(
    streamDone
      .then((res) =>
        recordTarpitOutcomeWork(env, {
          session,
          path: url.pathname,
          elapsedSeconds: res.elapsedSeconds,
          chunksSent: res.chunksSent,
          fragmentsUsed: fragKeys,
          cancelled: res.cancelled,
        }),
      )
      .catch((err) => {
        console.error('recordTarpitOutcomeWork failed:', err);
      }),
  );

  const headers = new Headers({
    'Content-Type': 'text/html; charset=utf-8',
    'X-Robots-Tag': 'noindex, nofollow',
    'Cache-Control': 'no-store',
  });
  if (setCookieHeader) {
    headers.set('Set-Cookie', setCookieHeader);
  }

  return new Response(stream, {
    status: 200,
    headers,
  });
}
