import test from 'node:test';
import assert from 'node:assert/strict';
import {
  applyPhysicsWrite,
  computePersonaTelemetry,
  DEFAULT_REVERT_AFTER_MS,
  deterministicNoise,
  evaluateVarWithRevert,
} from '../src/personas/physics';
import type { PhysicsVarState, SessionPhysicsState } from '../src/personas/types';

function makeVar(overrides: Partial<PhysicsVarState> = {}): PhysicsVarState {
  return {
    x0: -18.0,
    t0: 1_700_000_000_000,
    setpoint: -18.0,
    baseline: -18.0,
    tau: 180,
    noiseAmp: 0.25,
    writtenAt: null,
    ...overrides,
  };
}

function makeState(now: number): SessionPhysicsState {
  return {
    persona: 'northgate-cold',
    vars: {
      room1_c: makeVar({ t0: now, noiseAmp: 0.25 }),
      room2_c: makeVar({ x0: -19.5, setpoint: -19.5, baseline: -19.5, t0: now, noiseAmp: 0.2 }),
      room3_c: makeVar({ x0: -20.0, setpoint: -20.0, baseline: -20.0, t0: now, noiseAmp: 0.2 }),
      compressor_rpm: makeVar({ x0: 1450, setpoint: 1450, baseline: 1450, t0: now, tau: 60, noiseAmp: 12 }),
      header_pressure_psi: makeVar({ x0: 62.5, setpoint: 62.5, baseline: 62.5, t0: now, tau: 120, noiseAmp: 0.8 }),
      cl2_residual: makeVar({ x0: 1.85, setpoint: 1.85, baseline: 1.85, t0: now, tau: 600, noiseAmp: 0.04 }),
    },
    flags: { defrost_active: false },
    updated_at: now,
  };
}

test('Closed-form lag formula matches analytical x_target + (x0 - x_target) * exp(-dt / tau) + eps(t)', () => {
  const t0 = 1_700_000_000_000;
  const tau = 180;
  const x0 = -18.0;
  const setpoint = -4.0;
  const salt = 0x1234abcd;
  const varIndex = 2;
  const amp = 0.3;

  const v = makeVar({ x0, t0, setpoint, baseline: -18.0, tau, noiseAmp: amp, writtenAt: t0 });

  // dt = 0 -> physicalValue equals x0
  const atZero = evaluateVarWithRevert('room1_c', v, t0, salt, varIndex);
  assert.ok(Math.abs(atZero.physicalValue - x0) < 1e-12);

  // dt = 90s
  const now90 = t0 + 90_000;
  const res90 = evaluateVarWithRevert('room1_c', v, now90, salt, varIndex);
  const expectedPhysical90 = setpoint + (x0 - setpoint) * Math.exp(-90 / tau);
  const expectedNoise90 = deterministicNoise(now90, salt, varIndex, amp);
  assert.ok(Math.abs(res90.physicalValue - expectedPhysical90) < 1e-9);
  assert.ok(Math.abs(res90.value - (expectedPhysical90 + expectedNoise90)) < 1e-9);

  // Negative clock skew clamps dt to 0
  const skewed = evaluateVarWithRevert('room1_c', v, t0 - 5000, salt, varIndex);
  assert.ok(Math.abs(skewed.physicalValue - x0) < 1e-12);

  // Large dt converges toward setpoint
  const longDt = evaluateVarWithRevert('room1_c', v, t0 + 3600_000, salt, varIndex);
  assert.ok(Math.abs(longDt.physicalValue - setpoint) < 1e-6);
});

test('Deterministic xorshift noise: identical within 2s bucket, changes across 2s buckets, bounded by [-amp, +amp]', () => {
  const salt = 0xdeadbeef;
  const amp = 0.5;

  // Same 2-second bucket [10000, 11999]
  const nA = deterministicNoise(10_000, salt, 0, amp);
  const nB = deterministicNoise(11_500, salt, 0, amp);
  const nC = deterministicNoise(11_999, salt, 0, amp);
  assert.equal(nA, nB);
  assert.equal(nB, nC);

  // Next 2-second bucket [12000, 13999]
  const nNext = deterministicNoise(12_000, salt, 0, amp);
  assert.notEqual(nA, nNext);

  // Different personaSalt or varIndex
  assert.notEqual(nA, deterministicNoise(10_000, salt ^ 1, 0, amp));
  assert.notEqual(nA, deterministicNoise(10_000, salt, 1, amp));

  // Bounds check across 500 buckets
  for (let i = 0; i < 500; i++) {
    const val = deterministicNoise(1_700_000_000_000 + i * 2000, salt, i % 7, amp);
    assert.ok(val >= -amp && val <= amp, `Noise ${val} out of bounds [-${amp}, ${amp}]`);
  }

  assert.equal(deterministicNoise(10_000, salt, 0, 0), 0);
  assert.equal(deterministicNoise(10_000, salt, 0, -1), 0);
});

test('Physics engine executes 100 multi-var telemetry evaluations in < 10 ms (< 1 ms CPU per call)', () => {
  const t0 = 1_700_000_000_000;
  const state = makeState(t0);
  const salt = 0x42424242;

  // Warmup
  computePersonaTelemetry(state, t0 + 1000, salt);

  const start = performance.now();
  for (let i = 0; i < 100; i++) {
    computePersonaTelemetry(state, t0 + i * 2000, salt);
  }
  const elapsedMs = performance.now() - start;

  assert.ok(elapsedMs < 10, `Expected 100 telemetry evaluations in < 10ms, took ${elapsedMs.toFixed(3)}ms`);
});

test('Lazy operator revert relaxes toward baseline after revertAfterMs with alarm entry and zero state mutation / D1 writes', () => {
  const t0 = 1_700_000_000_000;
  const salt = 0xabcdef01;
  const revertAfterMs = DEFAULT_REVERT_AFTER_MS; // 4h
  const initialState = makeState(t0);
  const snapshotBefore = JSON.stringify(initialState);

  // Setpoint write at tWrite
  const tWrite = t0 + 10_000;
  const writeResult = applyPhysicsWrite(initialState, 'room1_c', -2.0, tWrite, salt, revertAfterMs);
  // Original state must remain unmutated
  assert.equal(JSON.stringify(initialState), snapshotBefore);

  const overriddenState = writeResult.nextState;
  assert.equal(overriddenState.vars.room1_c.setpoint, -2.0);
  assert.equal(overriddenState.vars.room1_c.writtenAt, tWrite);

  // Before revert threshold (including exact boundary now - writtenAt === revertAfterMs)
  const beforeRevert = computePersonaTelemetry(
    overriddenState,
    tWrite + revertAfterMs,
    salt,
    revertAfterMs,
  );
  assert.equal(beforeRevert.setpoints.room1_c, -2.0);
  assert.equal(beforeRevert.revertedTargets.length, 0);
  assert.equal(beforeRevert.alarms.length, 0);

  // After revert threshold (e.g., + 180 seconds past 4h)
  const extraMs = 180_000;
  const nowAfter = tWrite + revertAfterMs + extraMs;
  const overriddenSnapshot = JSON.stringify(overriddenState);

  const afterRevert = computePersonaTelemetry(overriddenState, nowAfter, salt, revertAfterMs);
  // Pure read must NOT mutate state
  assert.equal(JSON.stringify(overriddenState), overriddenSnapshot);

  assert.equal(afterRevert.setpoints.room1_c, -18.0);
  assert.deepEqual(afterRevert.revertedTargets, ['room1_c']);
  assert.equal(afterRevert.alarms.length, 1);

  const tRevert = tWrite + revertAfterMs;
  assert.deepEqual(afterRevert.alarms[0], {
    ts: tRevert,
    severity: 'INFO',
    message: 'Operator Reset — Manual Override Cleared',
    target: 'room1_c',
  });

  // Verify analytical two-stage relaxation at nowAfter
  const v = overriddenState.vars.room1_c;
  const xAtRevert = v.setpoint + (v.x0 - v.setpoint) * Math.exp(-(tRevert - v.t0) / 1000 / v.tau);
  const expectedPhysical =
    v.baseline + (xAtRevert - v.baseline) * Math.exp(-extraMs / 1000 / v.tau);
  const expectedNoise = deterministicNoise(nowAfter, salt, 0, v.noiseAmp);
  assert.ok(
    Math.abs(afterRevert.values.room1_c - (expectedPhysical + expectedNoise)) < 1e-9,
    `Expected relaxed value ${expectedPhysical + expectedNoise}, got ${afterRevert.values.room1_c}`,
  );

  // Subsequent write after lazy revert starts from post-revert relaxed value
  const secondWrite = applyPhysicsWrite(
    overriddenState,
    'room1_c',
    -10.0,
    nowAfter,
    salt,
    revertAfterMs,
  );
  assert.equal(secondWrite.revertedPrior, true);
  assert.equal(secondWrite.oldValue, '-18');
  assert.ok(Math.abs(secondWrite.nextState.vars.room1_c.x0 - expectedPhysical) < 1e-9);
  assert.equal(secondWrite.nextState.vars.room1_c.t0, nowAfter);
  assert.equal(secondWrite.nextState.vars.room1_c.setpoint, -10.0);
});
