import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyOpsAccess } from '../src/access';
import type { Env } from '../src/types';

function makeMockEnv(overrides: Partial<Env> = {}): Env {
  return {
    ASSETS: { fetch: async () => new Response('Not Found', { status: 404 }) } as unknown as Fetcher,
    AI: { run: async () => ({}) } as unknown as Ai,
    KV: { get: async () => null } as unknown as KVNamespace,
    DB: {} as unknown as D1Database,
    R2: {} as unknown as R2Bucket,
    OPS_PATH: 'ops-7f3k2q',
    CANARY_SECRET: 'test-canary-secret',
    DEMO_KEY: 'test-demo-key',
    ...overrides,
  };
}

function base64UrlEncode(input: Uint8Array | string): string {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

async function generateRsaKeyPair(kid: string) {
  const keyPair = await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  );
  const publicJwk = (await crypto.subtle.exportKey('jwk', keyPair.publicKey)) as JsonWebKey & {
    kid?: string;
    alg?: string;
    use?: string;
  };
  publicJwk.kid = kid;
  publicJwk.alg = 'RS256';
  publicJwk.use = 'sig';
  return {
    privateKey: keyPair.privateKey,
    publicKey: keyPair.publicKey,
    jwk: publicJwk,
  };
}

async function signJwt(
  privateKey: CryptoKey,
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
): Promise<string> {
  const encodedHeader = base64UrlEncode(JSON.stringify(header));
  const encodedPayload = base64UrlEncode(JSON.stringify(payload));
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const sigBuf = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    privateKey,
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${base64UrlEncode(new Uint8Array(sigBuf))}`;
}

test('verifyOpsAccess bypasses only when both ACCESS_TEAM_DOMAIN and ACCESS_AUD are unset/empty', async () => {
  const req = new Request('https://example.com/ops-7f3k2q/');

  const resUnset = await verifyOpsAccess(req, makeMockEnv());
  assert.equal(resUnset.ok, true);
  if (resUnset.ok) {
    assert.equal(resUnset.bypassed, true);
  }

  const resEmpty = await verifyOpsAccess(
    req,
    makeMockEnv({ ACCESS_TEAM_DOMAIN: '   ', ACCESS_AUD: '' }),
  );
  assert.equal(resEmpty.ok, true);
  if (resEmpty.ok) {
    assert.equal(resEmpty.bypassed, true);
  }
});

test('verifyOpsAccess fails closed (503) when only one of ACCESS_TEAM_DOMAIN or ACCESS_AUD is configured', async () => {
  const req = new Request('https://example.com/ops-7f3k2q/');

  const onlyDomain = await verifyOpsAccess(
    req,
    makeMockEnv({ ACCESS_TEAM_DOMAIN: 'team-partial.cloudflareaccess.com', ACCESS_AUD: '' }),
  );
  assert.equal(onlyDomain.ok, false);
  if (!onlyDomain.ok) {
    assert.equal(onlyDomain.status, 503);
  }

  const onlyAud = await verifyOpsAccess(
    req,
    makeMockEnv({ ACCESS_TEAM_DOMAIN: '', ACCESS_AUD: 'aud-tag-only' }),
  );
  assert.equal(onlyAud.ok, false);
  if (!onlyAud.ok) {
    assert.equal(onlyAud.status, 503);
  }
});

test('verifyOpsAccess returns 401 when JWT header and CF_Authorization cookie are missing', async () => {
  const req = new Request('https://example.com/ops-7f3k2q/');
  const env = makeMockEnv({
    ACCESS_TEAM_DOMAIN: 'team-missing-jwt.cloudflareaccess.com',
    ACCESS_AUD: 'aud-123',
  });
  const res = await verifyOpsAccess(req, env, {
    fetchFn: async () => new Response('should not fetch', { status: 500 }),
  });
  assert.equal(res.ok, false);
  if (!res.ok) {
    assert.equal(res.status, 401);
  }
});

test('verifyOpsAccess validates real RS256 JWT via header and CF_Authorization cookie', async () => {
  const { privateKey, jwk } = await generateRsaKeyPair('kid-valid-1');
  const now = 1_760_000_000;
  const teamOrigin = 'https://team-valid-1.cloudflareaccess.com';
  const aud = 'aud-valid-1';

  const token = await signJwt(
    privateKey,
    { alg: 'RS256', kid: 'kid-valid-1', typ: 'JWT' },
    {
      iss: teamOrigin,
      aud: [aud],
      exp: now + 300,
      nbf: now - 10,
      email: 'operator@example.org',
      sub: 'user-sub-42',
    },
  );

  let fetchedUrl = '';
  const fetchFn: typeof fetch = async (input) => {
    fetchedUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    return new Response(JSON.stringify({ keys: [jwk] }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  // Test normalized teamDomain with https:// and trailing slash + header JWT
  const envWithSlash = makeMockEnv({
    ACCESS_TEAM_DOMAIN: 'https://team-valid-1.cloudflareaccess.com/',
    ACCESS_AUD: aud,
  });
  const resHeader = await verifyOpsAccess(
    new Request('https://example.com/ops-7f3k2q/', {
      headers: { 'Cf-Access-Jwt-Assertion': token },
    }),
    envWithSlash,
    { fetchFn, nowSec: () => now },
  );
  assert.equal(fetchedUrl, `${teamOrigin}/cdn-cgi/access/certs`);
  assert.equal(resHeader.ok, true);
  if (resHeader.ok) {
    assert.equal(resHeader.bypassed, false);
    assert.equal(resHeader.email, 'operator@example.org');
    assert.equal(resHeader.sub, 'user-sub-42');
  }

  // Test CF_Authorization cookie fallback
  const resCookie = await verifyOpsAccess(
    new Request('https://example.com/ops-7f3k2q/', {
      headers: { Cookie: `foo=bar; CF_Authorization=${token}; baz=qux` },
    }),
    makeMockEnv({
      ACCESS_TEAM_DOMAIN: 'team-valid-1.cloudflareaccess.com',
      ACCESS_AUD: aud,
    }),
    { fetchFn, nowSec: () => now },
  );
  assert.equal(resCookie.ok, true);
  if (resCookie.ok) {
    assert.equal(resCookie.bypassed, false);
    assert.equal(resCookie.email, 'operator@example.org');
  }
});

test('verifyOpsAccess caches JWKS for 10 min and refreshes on kid miss or TTL expiry', async () => {
  const k1 = await generateRsaKeyPair('kid-cache-1');
  const k2 = await generateRsaKeyPair('kid-cache-2');
  const teamDomain = 'team-jwks-cache.cloudflareaccess.com';
  const teamOrigin = `https://${teamDomain}`;
  const aud = 'aud-cache';
  let currentNow = 1_760_000_000;
  let fetchCount = 0;
  let serveSecondKey = false;

  const fetchFn: typeof fetch = async () => {
    fetchCount += 1;
    const keys = serveSecondKey ? [k1.jwk, k2.jwk] : [k1.jwk];
    return new Response(JSON.stringify({ keys }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  const env = makeMockEnv({ ACCESS_TEAM_DOMAIN: teamDomain, ACCESS_AUD: aud });

  const token1 = await signJwt(
    k1.privateKey,
    { alg: 'RS256', kid: 'kid-cache-1' },
    { iss: teamOrigin, aud, exp: currentNow + 3600, sub: 'u1' },
  );

  // 1st call fetches JWKS
  const r1 = await verifyOpsAccess(
    new Request('https://example.com/ops-7f3k2q/', {
      headers: { 'Cf-Access-Jwt-Assertion': token1 },
    }),
    env,
    { fetchFn, nowSec: () => currentNow },
  );
  assert.equal(r1.ok, true);
  assert.equal(fetchCount, 1);

  // 2nd call within 10 min hits cache (no fetch)
  currentNow += 300;
  const r2 = await verifyOpsAccess(
    new Request('https://example.com/ops-7f3k2q/', {
      headers: { 'Cf-Access-Jwt-Assertion': token1 },
    }),
    env,
    { fetchFn, nowSec: () => currentNow },
  );
  assert.equal(r2.ok, true);
  assert.equal(fetchCount, 1);

  // 3rd call with rotated kid forces JWKS refresh
  serveSecondKey = true;
  const token2 = await signJwt(
    k2.privateKey,
    { alg: 'RS256', kid: 'kid-cache-2' },
    { iss: teamOrigin, aud, exp: currentNow + 3600, sub: 'u2' },
  );
  const r3 = await verifyOpsAccess(
    new Request('https://example.com/ops-7f3k2q/', {
      headers: { 'Cf-Access-Jwt-Assertion': token2 },
    }),
    env,
    { fetchFn, nowSec: () => currentNow },
  );
  assert.equal(r3.ok, true);
  assert.equal(fetchCount, 2);

  // 4th call after > 600s TTL refreshes JWKS again
  currentNow += 601;
  const r4 = await verifyOpsAccess(
    new Request('https://example.com/ops-7f3k2q/', {
      headers: { 'Cf-Access-Jwt-Assertion': token2 },
    }),
    env,
    { fetchFn, nowSec: () => currentNow },
  );
  assert.equal(r4.ok, true);
  assert.equal(fetchCount, 3);
});

test('verifyOpsAccess rejects wrong aud, wrong iss, expired exp, future nbf, tampered signature, and unknown kid with 403', async () => {
  const { privateKey, jwk } = await generateRsaKeyPair('kid-reject-1');
  const now = 1_760_000_000;
  const teamDomain = 'team-reject.cloudflareaccess.com';
  const teamOrigin = `https://${teamDomain}`;
  const aud = 'aud-expected';

  const env = makeMockEnv({ ACCESS_TEAM_DOMAIN: teamDomain, ACCESS_AUD: aud });
  const fetchFn: typeof fetch = async () =>
    new Response(JSON.stringify({ keys: [jwk] }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });

  const makeReq = (jwt: string) =>
    new Request('https://example.com/ops-7f3k2q/', {
      headers: { 'Cf-Access-Jwt-Assertion': jwt },
    });

  // Wrong aud
  const badAud = await signJwt(
    privateKey,
    { alg: 'RS256', kid: 'kid-reject-1' },
    { iss: teamOrigin, aud: 'aud-wrong', exp: now + 300 },
  );
  const resAud = await verifyOpsAccess(makeReq(badAud), env, { fetchFn, nowSec: () => now });
  assert.equal(resAud.ok, false);
  if (!resAud.ok) assert.equal(resAud.status, 403);

  // Wrong iss
  const badIss = await signJwt(
    privateKey,
    { alg: 'RS256', kid: 'kid-reject-1' },
    { iss: 'https://evil.cloudflareaccess.com', aud, exp: now + 300 },
  );
  const resIss = await verifyOpsAccess(makeReq(badIss), env, { fetchFn, nowSec: () => now });
  assert.equal(resIss.ok, false);
  if (!resIss.ok) assert.equal(resIss.status, 403);

  // Expired exp (now >= exp)
  const expired = await signJwt(
    privateKey,
    { alg: 'RS256', kid: 'kid-reject-1' },
    { iss: teamOrigin, aud, exp: now },
  );
  const resExp = await verifyOpsAccess(makeReq(expired), env, { fetchFn, nowSec: () => now });
  assert.equal(resExp.ok, false);
  if (!resExp.ok) assert.equal(resExp.status, 403);

  // Future nbf
  const futureNbf = await signJwt(
    privateKey,
    { alg: 'RS256', kid: 'kid-reject-1' },
    { iss: teamOrigin, aud, exp: now + 600, nbf: now + 60 },
  );
  const resNbf = await verifyOpsAccess(makeReq(futureNbf), env, { fetchFn, nowSec: () => now });
  assert.equal(resNbf.ok, false);
  if (!resNbf.ok) assert.equal(resNbf.status, 403);

  // Tampered signature
  const valid = await signJwt(
    privateKey,
    { alg: 'RS256', kid: 'kid-reject-1' },
    { iss: teamOrigin, aud, exp: now + 300, sub: 'legit' },
  );
  const parts = valid.split('.');
  const tamperedPayload = base64UrlEncode(
    JSON.stringify({ iss: teamOrigin, aud, exp: now + 300, sub: 'admin' }),
  );
  const tampered = `${parts[0]}.${tamperedPayload}.${parts[2]}`;
  const resTampered = await verifyOpsAccess(makeReq(tampered), env, { fetchFn, nowSec: () => now });
  assert.equal(resTampered.ok, false);
  if (!resTampered.ok) assert.equal(resTampered.status, 403);

  // Unknown kid even after refresh
  const unknownKid = await signJwt(
    privateKey,
    { alg: 'RS256', kid: 'kid-nonexistent' },
    { iss: teamOrigin, aud, exp: now + 300 },
  );
  const resKid = await verifyOpsAccess(makeReq(unknownKid), env, { fetchFn, nowSec: () => now });
  assert.equal(resKid.ok, false);
  if (!resKid.ok) assert.equal(resKid.status, 403);

  // Non-RS256 alg
  const wrongAlg = await signJwt(
    privateKey,
    { alg: 'HS256', kid: 'kid-reject-1' },
    { iss: teamOrigin, aud, exp: now + 300 },
  );
  const resAlg = await verifyOpsAccess(makeReq(wrongAlg), env, { fetchFn, nowSec: () => now });
  assert.equal(resAlg.ok, false);
  if (!resAlg.ok) assert.equal(resAlg.status, 403);
});
