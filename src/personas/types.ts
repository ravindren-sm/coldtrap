export type PersonaId = 'northgate-cold' | 'water-wtp' | 'bms-hvac' | 'solar-der';

export type PersonaSector = 'cold_storage' | 'wws_hmi' | 'bms_hvac' | 'solar_der';

export interface DeploymentEntropy {
  salt: number;
  facilitySuffix: string;
  firmwarePatch: string;
  serialNumber: string;
  svgHue: number;
}

export interface PhysicsVarState {
  x0: number;
  t0: number;
  setpoint: number;
  baseline: number;
  tau: number;
  noiseAmp: number;
  writtenAt: number | null;
}

export interface SessionPhysicsState {
  persona: PersonaId;
  vars: Record<string, PhysicsVarState>;
  flags: Record<string, boolean | string>;
  updated_at: number;
  authed?: boolean;
  bmsFailedLogins?: number;
  bmsLastFailAt?: number;
}

export interface AlarmEntry {
  ts: number;
  severity: 'INFO' | 'WARN' | 'ALARM';
  message: string;
  target?: string;
}

export interface TelemetrySnapshot {
  values: Record<string, number>;
  setpoints: Record<string, number>;
  flags: Record<string, boolean | string>;
  alarms: AlarmEntry[];
  revertedTargets: string[];
  updatedAt: number;
  payload: Record<string, unknown>;
}

export interface PersonaRequestContext {
  request: Request;
  url: URL;
  pathname: string;
  method: string;
  sessionId: string;
  canary: string;
  entropy: DeploymentEntropy;
  physicsState: SessionPhysicsState;
  now: number;
  revertAfterMs?: number;
  bodyParams?: Record<string, string>;
  setCookieHeader?: string | null;
}

export interface PersonaWriteAttempt {
  target: string;
  oldValue: string;
  newValue: string;
  nextState: SessionPhysicsState;
  alarmSuppressed?: boolean;
  accepted: boolean;
  mitreTechniques?: string[];
}

export interface PersonaRouteResult {
  matched: boolean;
  response?: Response;
  isZeroD1Write?: boolean;
  isTelemetryPoll?: boolean;
  eventKind?: 'page' | 'bait' | 'telemetry' | 'login' | 'write' | 'canary' | 'probe';
  mitreHint?: string[];
  updatedState?: SessionPhysicsState;
  writeAttempt?: PersonaWriteAttempt;
  loginAttempt?: {
    username: string;
    passwordHash: string;
    passwordLen: number;
    plantCodeTriggered: boolean;
    success: boolean;
    lockedOut?: boolean;
  };
  divertCandidate?: boolean;
  alarmSuppressed?: boolean;
  note?: string;
  forceTier2?: boolean;
  forensicsExtra?: Record<string, unknown>;
}

export interface PersonaConfig {
  id: PersonaId;
  sector: PersonaSector;
  facilityName: string;
  serverBanner: string;
  firmwareDate: string;
  cookieName: string;
  tauSeconds: number;
  defaultGoal: string;
  controlTargets: string[];
  tarpitR2Prefix: string;
  faviconSvg(entropy: DeploymentEntropy): string;
  headers(sid: string | null, entropy: DeploymentEntropy): Record<string, string>;
  defaultPhysicsState(now?: number): SessionPhysicsState;
  computeTelemetry(
    state: SessionPhysicsState,
    now: number,
    entropy: DeploymentEntropy,
    revertAfterMs?: number,
  ): TelemetrySnapshot;
  applyWrite(
    state: SessionPhysicsState,
    target: string,
    rawValue: string,
    now: number,
    entropy: DeploymentEntropy,
    revertAfterMs?: number,
  ): PersonaWriteAttempt;
  renderLogin(ctx: PersonaRequestContext): string;
  renderDashboard(ctx: PersonaRequestContext): string;
  renderManual(ctx: PersonaRequestContext): string;
  render404(path: string, ctx: PersonaRequestContext): string;
  render405(path: string, method: string, allowed: string[], ctx: PersonaRequestContext): string;
  handleRoute(ctx: PersonaRequestContext): Promise<PersonaRouteResult>;
}
