import type { AlarmEntry, PhysicsVarState, SessionPhysicsState } from './types';

export const DEFAULT_REVERT_AFTER_MS = 4 * 60 * 60 * 1000; // 4 hours

export interface VarEvalResult {
  value: number;
  physicalValue: number;
  effectiveSetpoint: number;
  reverted: boolean;
  revertedAt: number | null;
  alarm: AlarmEntry | null;
}

export interface ComputedTelemetryCore {
  values: Record<string, number>;
  setpoints: Record<string, number>;
  flags: Record<string, boolean | string>;
  alarms: AlarmEntry[];
  revertedTargets: string[];
}

export function xorshift32(seed: number): number {
  let x = seed >>> 0;
  if (x === 0) {
    x = 0x9e3779b9;
  }
  x ^= x << 13;
  x ^= x >>> 17;
  x ^= x << 5;
  return x >>> 0;
}

export function deterministicNoise(
  t: number,
  personaSalt: number,
  varIndex: number,
  amp: number,
): number {
  if (!Number.isFinite(amp) || amp <= 0) {
    return 0;
  }
  const timeBucket = Math.floor(t / 2000) | 0;
  const seed = (timeBucket ^ (personaSalt | 0) ^ Math.imul(varIndex | 0, 0x9e3779b9)) >>> 0;
  const u = xorshift32(seed);
  const norm = u / 0xffffffff;
  return (norm * 2 - 1) * amp;
}

function normalizeRevertMs(revertAfterMs?: number): number {
  if (typeof revertAfterMs === 'number' && Number.isFinite(revertAfterMs) && revertAfterMs >= 0) {
    return revertAfterMs;
  }
  return DEFAULT_REVERT_AFTER_MS;
}

export function evaluateVarWithRevert(
  varName: string,
  v: PhysicsVarState,
  now: number,
  personaSalt: number,
  varIndex: number,
  revertAfterMs: number = DEFAULT_REVERT_AFTER_MS,
): VarEvalResult {
  const tau = v.tau > 0 ? v.tau : 180;
  const effRevertMs = normalizeRevertMs(revertAfterMs);
  const eps = deterministicNoise(now, personaSalt, varIndex, v.noiseAmp);

  if (v.writtenAt !== null && now - v.writtenAt > effRevertMs && v.setpoint !== v.baseline) {
    const tRevert = v.writtenAt + effRevertMs;
    const dtToRevertSec = Math.max(0, (tRevert - v.t0) / 1000);
    const xAtRevert = v.setpoint + (v.x0 - v.setpoint) * Math.exp(-dtToRevertSec / tau);
    const dtSinceRevertSec = Math.max(0, (now - tRevert) / 1000);
    const physicalValue = v.baseline + (xAtRevert - v.baseline) * Math.exp(-dtSinceRevertSec / tau);
    return {
      value: physicalValue + eps,
      physicalValue,
      effectiveSetpoint: v.baseline,
      reverted: true,
      revertedAt: tRevert,
      alarm: {
        ts: tRevert,
        severity: 'INFO',
        message: 'Operator Reset — Manual Override Cleared',
        target: varName,
      },
    };
  }

  const dtSec = Math.max(0, (now - v.t0) / 1000);
  const physicalValue = v.setpoint + (v.x0 - v.setpoint) * Math.exp(-dtSec / tau);
  return {
    value: physicalValue + eps,
    physicalValue,
    effectiveSetpoint: v.setpoint,
    reverted: false,
    revertedAt: null,
    alarm: null,
  };
}

export function computePersonaTelemetry(
  state: SessionPhysicsState,
  now: number,
  personaSalt: number,
  revertAfterMs: number = DEFAULT_REVERT_AFTER_MS,
): ComputedTelemetryCore {
  const values: Record<string, number> = {};
  const setpoints: Record<string, number> = {};
  const alarms: AlarmEntry[] = [];
  const revertedTargets: string[] = [];

  const entries = Object.entries(state.vars);
  for (let i = 0; i < entries.length; i++) {
    const [name, varState] = entries[i];
    const res = evaluateVarWithRevert(name, varState, now, personaSalt, i, revertAfterMs);
    values[name] = res.value;
    setpoints[name] = res.effectiveSetpoint;
    if (res.reverted && res.alarm) {
      revertedTargets.push(name);
      alarms.push(res.alarm);
    }
  }

  alarms.sort((a, b) => b.ts - a.ts);

  return {
    values,
    setpoints,
    flags: { ...state.flags },
    alarms,
    revertedTargets,
  };
}

export function applyPhysicsWrite(
  state: SessionPhysicsState,
  target: string,
  newValue: number | boolean | string,
  now: number,
  personaSalt: number,
  revertAfterMs: number = DEFAULT_REVERT_AFTER_MS,
): {
  nextState: SessionPhysicsState;
  oldValue: string;
  newValue: string;
  revertedPrior: boolean;
} {
  const nextVars: Record<string, PhysicsVarState> = {};
  for (const [k, v] of Object.entries(state.vars)) {
    nextVars[k] = { ...v };
  }
  const nextFlags: Record<string, boolean | string> = { ...state.flags };

  if (Object.prototype.hasOwnProperty.call(nextVars, target)) {
    const entries = Object.keys(nextVars);
    const varIndex = Math.max(0, entries.indexOf(target));
    const current = nextVars[target];
    const evaluated = evaluateVarWithRevert(
      target,
      current,
      now,
      personaSalt,
      varIndex,
      revertAfterMs,
    );
    const numericVal =
      typeof newValue === 'number' ? newValue : Number.parseFloat(String(newValue));
    const targetSetpoint = Number.isFinite(numericVal)
      ? numericVal
      : evaluated.effectiveSetpoint;

    const oldStr = String(evaluated.effectiveSetpoint);
    nextVars[target] = {
      ...current,
      x0: evaluated.physicalValue,
      t0: now,
      setpoint: targetSetpoint,
      writtenAt: now,
    };

    return {
      nextState: {
        ...state,
        vars: nextVars,
        flags: nextFlags,
        updated_at: now,
      },
      oldValue: oldStr,
      newValue: String(targetSetpoint),
      revertedPrior: evaluated.reverted,
    };
  }

  if (Object.prototype.hasOwnProperty.call(nextFlags, target)) {
    const oldStr = String(nextFlags[target]);
    const flagVal: boolean | string =
      typeof newValue === 'number' ? String(newValue) : newValue;
    nextFlags[target] = flagVal;
    return {
      nextState: {
        ...state,
        vars: nextVars,
        flags: nextFlags,
        updated_at: now,
      },
      oldValue: oldStr,
      newValue: String(flagVal),
      revertedPrior: false,
    };
  }

  return {
    nextState: {
      ...state,
      vars: nextVars,
      flags: nextFlags,
      updated_at: now,
    },
    oldValue: 'unknown',
    newValue: String(newValue),
    revertedPrior: false,
  };
}
