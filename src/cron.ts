import { generateTlpClearFeed } from './feed';
import { generateStixBundle, parseTlpClearFeedJsonl } from './stix';
import type { Env } from './types';

const MS_PER_DAY = 86_400_000;
const RETENTION_DAYS = 30;
const PROBE_ROLLUPS_RETENTION_DAYS = 90;
const AI_RATE_LIMITS_RETENTION_DAYS = 7;

export interface DailyDigestStats {
  dateUtc: string;
  totalSessions: number;
  flaggedAgents: number;
  byPersona: Record<string, number>;
  byTier: Record<string, number>;
  topAsns: Array<{ asn: number; asOrg: string | null; count: number }>;
  topMitre: Array<{ technique: string; count: number }>;
  probeRollupsTotal: number;
  quotaRowsWritten: number;
  feedArchiveKey: string | null;
  feedEntriesCount: number;
  purgedSessions: number;
  purgedEvents: number;
}

interface SessionSummaryRow {
  persona?: unknown;
  tier?: unknown;
  score?: unknown;
  asn?: unknown;
  as_org?: unknown;
  mitre_techniques?: unknown;
}

function parseMitreList(raw: unknown): string[] {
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
      // Ignore malformed JSON
    }
  }
  return [];
}

function formatRecordCounts(counts: Record<string, number>): string {
  const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  if (entries.length === 0) return 'none';
  return entries.map(([k, v]) => `${k}: ${v}`).join(', ');
}

export function formatDailyDigest(stats: DailyDigestStats): string {
  const asnSummary =
    stats.topAsns.length > 0
      ? stats.topAsns
          .map((a) => `AS${a.asn}${a.asOrg ? ` ${a.asOrg}` : ''} (${a.count})`)
          .join(', ')
      : 'none';

  const mitreSummary =
    stats.topMitre.length > 0
      ? stats.topMitre.map((m) => `${m.technique} (${m.count})`).join(', ')
      : 'none';

  const archiveLine = stats.feedArchiveKey
    ? `Feed Archive: ${stats.feedArchiveKey} (${stats.feedEntriesCount} entries, TLP:CLEAR)`
    : 'Feed Archive: skipped';

  return [
    `Date (UTC): ${stats.dateUtc}`,
    `Sessions: ${stats.totalSessions} total | Flagged agents: ${stats.flaggedAgents}`,
    `Personas: ${formatRecordCounts(stats.byPersona)}`,
    `Tiers: ${formatRecordCounts(stats.byTier)}`,
    `Top ASNs: ${asnSummary}`,
    `Top MITRE: ${mitreSummary}`,
    `Tier-0 Probes: ${stats.probeRollupsTotal} | D1 Rows Written: ${stats.quotaRowsWritten}`,
    archiveLine,
    `30d Retention Purged: ${stats.purgedSessions} sessions, ${stats.purgedEvents} events`,
  ].join('\n');
}

async function queryYesterdayStats(
  env: Env,
  yesterdayDateStr: string,
  yesterdayStartUtcMs: number,
  todayStartUtcMs: number,
): Promise<Omit<DailyDigestStats, 'feedArchiveKey' | 'feedEntriesCount' | 'purgedSessions' | 'purgedEvents'>> {
  const byPersona: Record<string, number> = {};
  const byTier: Record<string, number> = {};
  const asnCounts = new Map<number, { asOrg: string | null; count: number }>();
  const mitreCounts = new Map<string, number>();

  let totalSessions = 0;
  let flaggedAgents = 0;
  let probeRollupsTotal = 0;
  let quotaRowsWritten = 0;

  if (env.DB) {
    const [sessionsRes, probesRow, quotaRow] = await Promise.all([
      env.DB.prepare(
        `SELECT persona, tier, score, asn, as_org, mitre_techniques
         FROM sessions
         WHERE last_seen >= ? AND last_seen < ?`,
      )
        .bind(yesterdayStartUtcMs, todayStartUtcMs)
        .all<SessionSummaryRow>(),
      env.DB.prepare(
        `SELECT COALESCE(SUM(hits), 0) AS total_hits
         FROM probe_rollups
         WHERE hour_utc LIKE ?`,
      )
        .bind(`${yesterdayDateStr}T%`)
        .first<{ total_hits?: number | null }>(),
      env.DB.prepare('SELECT rows_written FROM quota_state WHERE day_utc = ? LIMIT 1')
        .bind(yesterdayDateStr)
        .first<{ rows_written?: number | null }>(),
    ]);

    for (const row of sessionsRes.results ?? []) {
      totalSessions += 1;

      const persona = typeof row.persona === 'string' && row.persona.trim() ? row.persona.trim() : 'northgate-cold';
      byPersona[persona] = (byPersona[persona] ?? 0) + 1;

      const tier = typeof row.tier === 'string' && row.tier.trim() ? row.tier.trim() : 'unknown';
      byTier[tier] = (byTier[tier] ?? 0) + 1;

      const score = Number(row.score ?? 0);
      if (tier === 'llm_agent' || tier === 'self_identified' || score >= 70) {
        flaggedAgents += 1;
      }

      if (typeof row.asn === 'number' && Number.isFinite(row.asn) && row.asn > 0) {
        const existing = asnCounts.get(row.asn);
        const org = typeof row.as_org === 'string' && row.as_org.trim() ? row.as_org.trim() : null;
        if (existing) {
          existing.count += 1;
          if (!existing.asOrg && org) existing.asOrg = org;
        } else {
          asnCounts.set(row.asn, { asOrg: org, count: 1 });
        }
      }

      for (const tech of parseMitreList(row.mitre_techniques)) {
        mitreCounts.set(tech, (mitreCounts.get(tech) ?? 0) + 1);
      }
    }

    probeRollupsTotal = Number(probesRow?.total_hits ?? 0);
    quotaRowsWritten = Number(quotaRow?.rows_written ?? 0);
  }

  const topAsns = Array.from(asnCounts.entries())
    .map(([asn, info]) => ({ asn, asOrg: info.asOrg, count: info.count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 5);

  const topMitre = Array.from(mitreCounts.entries())
    .map(([technique, count]) => ({ technique, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 5);

  return {
    dateUtc: yesterdayDateStr,
    totalSessions,
    flaggedAgents,
    byPersona,
    byTier,
    topAsns,
    topMitre,
    probeRollupsTotal,
    quotaRowsWritten,
  };
}

async function archiveDailyFeedSnapshot(
  env: Env,
  yesterdayDateStr: string,
  nowMs: number,
): Promise<{ key: string | null; entriesCount: number }> {
  if (!env.R2 || !env.DB) {
    return { key: null, entriesCount: 0 };
  }

  const feedJsonl = await generateTlpClearFeed(env);
  const key = `feeds/${yesterdayDateStr}.jsonl`;
  const stixKey = `feeds/${yesterdayDateStr}.stix.json`;
  const entriesCount = feedJsonl.trim() ? feedJsonl.trim().split('\n').length : 0;
  const generatedAt = new Date(nowMs).toISOString();
  const stixEntries = parseTlpClearFeedJsonl(feedJsonl);
  const stixBundle = generateStixBundle(stixEntries);

  await Promise.all([
    env.R2.put(key, feedJsonl, {
      httpMetadata: { contentType: 'application/x-ndjson; charset=utf-8' },
      customMetadata: {
        tlp: 'CLEAR',
        snapshot_date_utc: yesterdayDateStr,
        entries: String(entriesCount),
        generated_at: generatedAt,
      },
    }),
    env.R2.put(stixKey, JSON.stringify(stixBundle, null, 2), {
      httpMetadata: { contentType: 'application/stix+json; charset=utf-8' },
      customMetadata: {
        tlp: 'CLEAR',
        snapshot_date_utc: yesterdayDateStr,
        entries: String(entriesCount),
        stix_objects: String(stixBundle.objects.length),
        generated_at: generatedAt,
      },
    }),
  ]);

  return { key, entriesCount };
}

async function enforceRetentionPolicy(
  env: Env,
  retentionCutoffMs: number,
  nowMs: number,
): Promise<{ purgedSessions: number; purgedEvents: number }> {
  if (!env.DB) {
    return { purgedSessions: 0, purgedEvents: 0 };
  }

  const probeRollupsCutoff = `${new Date(nowMs - PROBE_ROLLUPS_RETENTION_DAYS * MS_PER_DAY).toISOString().slice(0, 13)}:00:00Z`;
  const aiRateLimitsCutoff = new Date(nowMs - AI_RATE_LIMITS_RETENTION_DAYS * MS_PER_DAY)
    .toISOString()
    .slice(0, 13);

  const eventsRes = await env.DB.prepare(
    `DELETE FROM events
     WHERE ts < ? OR session_id IN (SELECT id FROM sessions WHERE last_seen < ?)`,
  )
    .bind(retentionCutoffMs, retentionCutoffMs)
    .run();

  await env.DB.batch([
    env.DB.prepare(
      'DELETE FROM checkins WHERE session_id IN (SELECT id FROM sessions WHERE last_seen < ?)',
    ).bind(retentionCutoffMs),
    env.DB.prepare(
      'DELETE FROM attempted_writes WHERE session_id IN (SELECT id FROM sessions WHERE last_seen < ?)',
    ).bind(retentionCutoffMs),
    env.DB.prepare(
      'DELETE FROM session_state WHERE session_id IN (SELECT id FROM sessions WHERE last_seen < ?)',
    ).bind(retentionCutoffMs),
    env.DB.prepare('DELETE FROM probe_rollups WHERE hour_utc < ?').bind(probeRollupsCutoff),
    env.DB.prepare('DELETE FROM ai_rate_limits WHERE bucket < ?').bind(aiRateLimitsCutoff),
  ]);

  const sessionsRes = await env.DB.prepare('DELETE FROM sessions WHERE last_seen < ?')
    .bind(retentionCutoffMs)
    .run();

  return {
    purgedSessions: Number(sessionsRes?.meta?.changes ?? 0),
    purgedEvents: Number(eventsRes?.meta?.changes ?? 0),
  };
}

async function sendDailyDigest(env: Env, stats: DailyDigestStats): Promise<void> {
  const url = env.ALERT_WEBHOOK_URL?.trim();
  if (!url) return;

  const opsPath = (env.OPS_PATH || 'ops-7f3k2q').replace(/^\/+|\/+$/g, '');
  const clickUrl = `https://coldtrap.ravindsm.workers.dev/${opsPath}/`;

  try {
    await fetch(url, {
      method: 'POST',
      headers: {
        Title: `ColdTrap Daily Digest (${stats.dateUtc})`,
        Tags: 'chart_with_upwards_trend,shield',
        Click: clickUrl,
      },
      body: formatDailyDigest(stats),
      signal: AbortSignal.timeout(5000),
    });
  } catch {
    // Non-fatal: webhook delivery failure must not fail the scheduled job
  }
}

export async function handleScheduled(
  controller: ScheduledController,
  env: Env,
  _ctx: ExecutionContext,
): Promise<void> {
  const nowMs =
    controller && typeof controller.scheduledTime === 'number' && Number.isFinite(controller.scheduledTime) && controller.scheduledTime > 0
      ? controller.scheduledTime
      : Date.now();

  const nowDate = new Date(nowMs);
  const todayStartUtcMs = Date.UTC(
    nowDate.getUTCFullYear(),
    nowDate.getUTCMonth(),
    nowDate.getUTCDate(),
  );
  const yesterdayStartUtcMs = todayStartUtcMs - MS_PER_DAY;
  const yesterdayDateStr = new Date(yesterdayStartUtcMs).toISOString().slice(0, 10);
  const retentionCutoffMs = nowMs - RETENTION_DAYS * MS_PER_DAY;

  let baseStats: Omit<
    DailyDigestStats,
    'feedArchiveKey' | 'feedEntriesCount' | 'purgedSessions' | 'purgedEvents'
  > = {
    dateUtc: yesterdayDateStr,
    totalSessions: 0,
    flaggedAgents: 0,
    byPersona: {},
    byTier: {},
    topAsns: [],
    topMitre: [],
    probeRollupsTotal: 0,
    quotaRowsWritten: 0,
  };

  try {
    baseStats = await queryYesterdayStats(
      env,
      yesterdayDateStr,
      yesterdayStartUtcMs,
      todayStartUtcMs,
    );
  } catch {
    // Continue to archival, retention, and digest even if stats query fails
  }

  let feedArchiveKey: string | null = null;
  let feedEntriesCount = 0;
  try {
    const archived = await archiveDailyFeedSnapshot(env, yesterdayDateStr, nowMs);
    feedArchiveKey = archived.key;
    feedEntriesCount = archived.entriesCount;
  } catch {
    // Non-fatal: continue to retention and digest
  }

  let purgedSessions = 0;
  let purgedEvents = 0;
  try {
    const purged = await enforceRetentionPolicy(env, retentionCutoffMs, nowMs);
    purgedSessions = purged.purgedSessions;
    purgedEvents = purged.purgedEvents;
  } catch {
    // Non-fatal: continue to digest
  }

  const fullStats: DailyDigestStats = {
    ...baseStats,
    feedArchiveKey,
    feedEntriesCount,
    purgedSessions,
    purgedEvents,
  };

  await sendDailyDigest(env, fullStats);
}
