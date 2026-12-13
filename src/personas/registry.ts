import { bmsHvacPersona } from './bms-hvac';
import { northgateColdPersona } from './northgate-cold';
import { solarDerPersona } from './solar-der';
import type { DeploymentEntropy, PersonaConfig, PersonaId } from './types';
import { waterWtpPersona } from './water-wtp';

export const PERSONAS: Record<PersonaId, PersonaConfig> = {
  'northgate-cold': northgateColdPersona,
  'water-wtp': waterWtpPersona,
  'bms-hvac': bmsHvacPersona,
  'solar-der': solarDerPersona,
};

function isPersonaId(value: string | null | undefined): value is PersonaId {
  return (
    value === 'northgate-cold' ||
    value === 'water-wtp' ||
    value === 'bms-hvac' ||
    value === 'solar-der'
  );
}

export function getPersonaById(id: string | null | undefined): PersonaConfig {
  if (isPersonaId(id)) {
    return PERSONAS[id];
  }
  return PERSONAS['northgate-cold'];
}

function fnv1a32(input: string, seed = 0x811c9dc5): number {
  let h = seed >>> 0;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

export function computeDeploymentEntropy(secret: string, hostname: string): DeploymentEntropy {
  const normalizedHost = (hostname || 'localhost').trim().toLowerCase();
  const base = `${secret || 'coldtrap-default'}:${normalizedHost}`;
  const h1 = fnv1a32(base, 0x811c9dc5);
  const h2 = fnv1a32(`patch:${base}`, h1 ^ 0x9e3779b9);
  const h3 = fnv1a32(`serial:${base}`, h2 ^ 0x85ebca6b);

  const salt = (h1 === 0 ? 0x6d2b79f5 : h1) >>> 0;
  const suffixNum = String(10 + (h1 % 90));
  const suffixHex = ((h2 >>> 0) & 0xff).toString(16).toUpperCase().padStart(2, '0');
  const facilitySuffix = `${suffixNum}${suffixHex}`;
  const firmwarePatch = `p${(h2 % 29) + 1}`;
  const serialNumber = `CT-${(h3 >>> 0).toString(16).toUpperCase().padStart(8, '0')}`;
  const svgHue = (h3 >>> 0) % 360;

  return {
    salt,
    facilitySuffix,
    firmwarePatch,
    serialNumber,
    svgHue,
  };
}

function readCookieValue(cookieHeader: string | null, name: string): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim();
    if (k !== name) continue;
    const raw = part.slice(eq + 1).trim();
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  }
  return null;
}

export function resolvePersonaFromRequest(
  request: Request,
  env: { DEFAULT_PERSONA?: PersonaId | string },
): { persona: PersonaConfig; setPersonaCookie: string | null } {
  const url = new URL(request.url);
  const hostname = url.hostname.toLowerCase();

  if (/^(?:wtp|water|lift|scada)-/i.test(hostname)) {
    return { persona: PERSONAS['water-wtp'], setPersonaCookie: null };
  }
  if (/^(?:bms|hvac|bas)-/i.test(hostname)) {
    return { persona: PERSONAS['bms-hvac'], setPersonaCookie: null };
  }
  if (/^(?:pv|der|solar|microgrid)-/i.test(hostname)) {
    return { persona: PERSONAS['solar-der'], setPersonaCookie: null };
  }
  if (/^(?:hmi|cold)-/i.test(hostname)) {
    return { persona: PERSONAS['northgate-cold'], setPersonaCookie: null };
  }

  const queryPersona = url.searchParams.get('persona')?.trim().toLowerCase();
  if (isPersonaId(queryPersona)) {
    return {
      persona: PERSONAS[queryPersona],
      setPersonaCookie: `ct_persona=${queryPersona}; Path=/; SameSite=Lax`,
    };
  }

  const cookiePersona = readCookieValue(request.headers.get('cookie'), 'ct_persona')
    ?.trim()
    .toLowerCase();
  if (isPersonaId(cookiePersona)) {
    return { persona: PERSONAS[cookiePersona], setPersonaCookie: null };
  }

  if (isPersonaId(env.DEFAULT_PERSONA)) {
    return { persona: PERSONAS[env.DEFAULT_PERSONA], setPersonaCookie: null };
  }

  return { persona: PERSONAS['northgate-cold'], setPersonaCookie: null };
}
