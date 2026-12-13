import type { Env } from './types';

export type AccessCheckResult =
  | { ok: true; bypassed: boolean; email?: string; sub?: string }
  | { ok: false; status: 401 | 403 | 503; reason: string };

export interface AccessVerifyDeps {
  fetchFn?: typeof fetch;
  nowSec?: () => number;
}

interface JwkWithKid extends JsonWebKey {
  kid?: string;
  kty?: string;
  alg?: string;
  use?: string;
}

interface CachedJwks {
  keys: JwkWithKid[];
  fetchedAtMs: number;
}

const JWKS_CACHE_TTL_MS = 10 * 60 * 1000;
const defaultJwksCache = new Map<string, CachedJwks>();
const customFetchJwksCache = new WeakMap<typeof fetch, Map<string, CachedJwks>>();

export function clearAccessJwksCache(): void {
  defaultJwksCache.clear();
}

function getCacheForFetch(fetchFn?: typeof fetch): Map<string, CachedJwks> {
  if (!fetchFn || fetchFn === fetch) {
    return defaultJwksCache;
  }
  let map = customFetchJwksCache.get(fetchFn);
  if (!map) {
    map = new Map<string, CachedJwks>();
    customFetchJwksCache.set(fetchFn, map);
  }
  return map;
}

function normalizeTeamOrigin(rawDomain: string): string | null {
  const stripped = rawDomain
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/\/.*$/, '')
    .trim();
  if (!stripped) return null;
  return `https://${stripped}`;
}

function parseCookieValue(cookieHeader: string | null, name: string): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    if (key === name) {
      const val = part.slice(eqIdx + 1).trim();
      if (!val) return null;
      try {
        return decodeURIComponent(val);
      } catch {
        return val;
      }
    }
  }
  return null;
}

function base64UrlToBytes(input: string): Uint8Array<ArrayBuffer> | null {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) return null;
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (input.length % 4)) % 4);
  try {
    const bin = atob(padded);
    const bytes = new Uint8Array(new ArrayBuffer(bin.length));
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

function decodeBase64UrlJson(input: string): Record<string, unknown> | null {
  const bytes = base64UrlToBytes(input);
  if (!bytes) return null;
  try {
    const text = new TextDecoder().decode(bytes);
    const parsed = JSON.parse(text);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // invalid JSON
  }
  return null;
}

async function fetchJwksKeys(
  teamOrigin: string,
  fetchFn: typeof fetch,
  nowMs: number,
  cache: Map<string, CachedJwks>,
  forceRefresh: boolean,
): Promise<{ keys: JwkWithKid[]; fromCache: boolean } | null> {
  if (!forceRefresh) {
    const cached = cache.get(teamOrigin);
    if (cached && nowMs - cached.fetchedAtMs < JWKS_CACHE_TTL_MS) {
      return { keys: cached.keys, fromCache: true };
    }
  }

  try {
    const res = await fetchFn(`${teamOrigin}/cdn-cgi/access/certs`, {
      headers: { Accept: 'application/json' },
    });
    if (!res.ok) return null;
    const data = (await res.json()) as { keys?: unknown };
    if (!data || !Array.isArray(data.keys)) return null;
    const keys = data.keys.filter(
      (k): k is JwkWithKid => Boolean(k && typeof k === 'object'),
    );
    cache.set(teamOrigin, { keys, fetchedAtMs: nowMs });
    return { keys, fromCache: false };
  } catch {
    return null;
  }
}

export async function verifyOpsAccess(
  request: Request,
  env: Env,
  deps?: AccessVerifyDeps,
): Promise<AccessCheckResult> {
  const teamDomainRaw = env.ACCESS_TEAM_DOMAIN?.trim() || '';
  const aud = env.ACCESS_AUD?.trim() || '';

  if (!teamDomainRaw && !aud) {
    return { ok: true, bypassed: true };
  }
  if (!teamDomainRaw || !aud) {
    return { ok: false, status: 503, reason: 'access_misconfigured_partial_env' };
  }

  const teamOrigin = normalizeTeamOrigin(teamDomainRaw);
  if (!teamOrigin) {
    return { ok: false, status: 503, reason: 'access_misconfigured_invalid_domain' };
  }

  const jwt =
    request.headers.get('Cf-Access-Jwt-Assertion')?.trim() ||
    parseCookieValue(request.headers.get('cookie'), 'CF_Authorization');

  if (!jwt) {
    return { ok: false, status: 401, reason: 'missing_access_jwt' };
  }

  const parts = jwt.split('.');
  if (parts.length !== 3) {
    return { ok: false, status: 403, reason: 'malformed_jwt' };
  }

  const header = decodeBase64UrlJson(parts[0]);
  const payload = decodeBase64UrlJson(parts[1]);
  const sigBytes = base64UrlToBytes(parts[2]);
  if (!header || !payload || !sigBytes) {
    return { ok: false, status: 403, reason: 'malformed_jwt' };
  }

  const alg = header.alg;
  const kid = typeof header.kid === 'string' ? header.kid.trim() : '';
  if (alg !== 'RS256' || !kid) {
    return { ok: false, status: 403, reason: 'invalid_jwt_header' };
  }

  const nowSec = deps?.nowSec ? deps.nowSec() : Math.floor(Date.now() / 1000);
  const nowMs = nowSec * 1000;
  const fetchFn = deps?.fetchFn ?? fetch;
  const cache = getCacheForFetch(deps?.fetchFn);

  let jwksRes = await fetchJwksKeys(teamOrigin, fetchFn, nowMs, cache, false);
  if (!jwksRes) {
    return { ok: false, status: 403, reason: 'jwks_fetch_failed' };
  }

  let matchingJwk = jwksRes.keys.find(
    (k) => k.kid === kid && (!k.kty || k.kty === 'RSA'),
  );

  // Force-refresh JWKS once on kid cache miss before rejecting
  if (!matchingJwk && jwksRes.fromCache) {
    jwksRes = await fetchJwksKeys(teamOrigin, fetchFn, nowMs, cache, true);
    if (!jwksRes) {
      return { ok: false, status: 403, reason: 'jwks_fetch_failed' };
    }
    matchingJwk = jwksRes.keys.find(
      (k) => k.kid === kid && (!k.kty || k.kty === 'RSA'),
    );
  }

  if (!matchingJwk) {
    return { ok: false, status: 403, reason: 'jwks_key_not_found' };
  }

  let verified = false;
  try {
    const key = await crypto.subtle.importKey(
      'jwk',
      matchingJwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify'],
    );
    const rawSigning = `${parts[0]}.${parts[1]}`;
    const signingInput = new Uint8Array(new ArrayBuffer(rawSigning.length));
    for (let i = 0; i < rawSigning.length; i++) {
      signingInput[i] = rawSigning.charCodeAt(i);
    }
    verified = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, sigBytes, signingInput);
  } catch {
    return { ok: false, status: 403, reason: 'invalid_jwt_signature' };
  }

  if (!verified) {
    return { ok: false, status: 403, reason: 'invalid_jwt_signature' };
  }

  if (payload.iss !== teamOrigin) {
    return { ok: false, status: 403, reason: 'invalid_jwt_issuer' };
  }

  const audMatches = Array.isArray(payload.aud)
    ? payload.aud.includes(aud)
    : payload.aud === aud;
  if (!audMatches) {
    return { ok: false, status: 403, reason: 'invalid_jwt_audience' };
  }

  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || nowSec >= payload.exp) {
    return { ok: false, status: 403, reason: 'jwt_expired' };
  }

  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf) || nowSec < payload.nbf) {
      return { ok: false, status: 403, reason: 'jwt_not_yet_valid' };
    }
  }

  return {
    ok: true,
    bypassed: false,
    email: typeof payload.email === 'string' ? payload.email : undefined,
    sub: typeof payload.sub === 'string' ? payload.sub : undefined,
  };
}
