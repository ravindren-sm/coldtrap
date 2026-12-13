# ColdTrap v2.1 — Cloudflare Edge, Quota & Security Rules

1. **Runtime & CPU Budget (`< 10 ms` CPU on Free Tier):**
   - Pure TypeScript (`strict: true`) Cloudflare Worker with `compatibility_date: "2026-12-01"`.
   - Closed-form telemetry physics (`src/personas/physics.ts`) must execute in `< 1 ms` CPU using pure math (`exp(-dt / tau)` + deterministic 32-bit xorshift noise) with zero blocking loops or heavy parsing on hot paths.
   - Use native Web `ReadableStream` with `setTimeout` delays for zero-CPU drip-feed tarpit sleeps (`0 ms` CPU during waits).

2. **D1 Free-Tier Cutoff & Index Discipline:**
   - Respect the Cloudflare D1 Free-Tier limit of `100,000` rows written / `5,000,000` rows read per UTC day.
   - **ZERO secondary indexes on hot write tables (`events`):** Keep `events` strictly to its single `id INTEGER PRIMARY KEY AUTOINCREMENT` (never add `idx_events_session` or other secondary indexes). Rely on R2 JSON/JSONL forensics for full per-session event histories.
   - **ZERO D1 writes on read-only telemetry `GET /api/*` polls** (including `/hmi/api/telemetry`, `/api/tags/read`, `/api/v1/status`, `/api/v1/inverters`, `/api/v1/battery`, `/api/bms/telemetry`). Track `T0801` polling in a bounded isolate-memory `Set` and write D1 state only on state mutations (setpoint/control writes, logins, check-ins, beacons, canaries, tarpits).
   - Always apply `schema.sql` to both `--local` and `--remote` D1 before deployment and verify zero secondary indexes on `events`.

3. **3-Tier Logging & D1-Backed Circuit Breaker (Zero KV Counter Writes):**
   - **Never use KV for counters, rate limits, or logging.** `KV` is strictly read-only for `decoy:manifest` written during setup/seeding (`0` per-request KV writes).
   - Track daily D1 row mutations in the 1-row D1 table `quota_state (day_utc TEXT PRIMARY KEY, rows_written INTEGER)` updated atomically inside existing `env.DB.batch([...])` calls and cached in isolate memory for `60 s` (invalidating immediately on `00:00 UTC` `day_utc` rollover). `resetDatabase` must never wipe `quota_state`.
   - **Tier 0** (commodity noise: `/.env`, `/.git*`, `/wp-*`, `/phpmyadmin`, unknown 404s): aggregate in bounded isolate memory and flush via `probe_rollups` D1 `UPSERT` (`ON CONFLICT ... DO UPDATE`). Never write `sessions`, `events` rows, or R2 objects for Tier 0 probes.
   - **Tier 1** (interactive browsing/polling): `1` `sessions` row upsert + sampled telemetry `events` (1st event or every 10th Tier 1 event). No R2 forensic write unless promoted to Tier 2.
   - **Tier 2** (high signal: setpoint/control writes, `/login*` submissions, `/cgi-bin/network_test.cgi`, `/cgi-bin/reboot`, prompt-injection canary `/v1/audit-check/*` or `/agent-checkin`, tarpit diversion/completion, or `score >= 60` / `llm_agent` / `self_identified`): full D1 write + full R2 forensic JSON object (`forensics/YYYY-MM-DD/<sid>/<ts_ms>.json`).
   - **Circuit Breaker:**
     - `quota_state.rows_written >= 70000`: drop Tier 0 D1 flushes and Tier 1 D1 writes; allow **Tier-2-only** D1 writes.
     - `quota_state.rows_written >= 90000`: **stop ALL D1 writes** (`0` D1 writes across all paths, including `ai_rate_limits` and tarpit completion) and log Tier 2 forensics to **R2-only** until `00:00 UTC` rollover.

4. **R2 & Static Asset Protection:**
   - **Never fall through unknown 404 paths to R2 reads.** Return deterministic in-memory `404` (and `405`) pages matching each persona's server template and headers.
   - **Never set `run_worker_first: true`** in `wrangler.jsonc`. Always use an explicit `assets.run_worker_first` route array so public static assets serve free without burning the `100k/day` Worker request cap.
   - Keep `/dash`, `/dash/*`, `/guide`, `/guide/*`, `/<OPS_PATH>`, and `/<OPS_PATH>/*` in the explicit `assets.run_worker_first` array so the Worker blocks direct public access to SOC assets (returning a persona-consistent decoy `404` on `/dash*` and `/guide*`).
   - Serve persona-branded tarpits from pre-generated, XSS-sanitized HTML fragments (`decoys/frag-01.html`..`frag-25.html` or persona-scoped R2 prefix + deterministic per-persona inline fallbacks so fragments never leak across personas).

5. **CT-Log & Ops Isolation (`src/access.ts`):**
   - Attach persona decoy subdomains on custom domains using `"custom_domain": true` (so subdomain names are visible in CT logs as expected for decoys); **NEVER mount the Ops Dashboard on a `custom_domain: true` subdomain.**
   - Keep Ops strictly on `/<OPS_PATH>/` (on `workers.dev` or a separate Admin Worker) and serve SOC UI/guide only via `env.ASSETS.fetch(...)` rewrite inside the Worker.
   - Verify `Cf-Access-Jwt-Assertion` (or `CF_Authorization` cookie fallback) cryptographically in `src/access.ts` against `env.ACCESS_TEAM_DOMAIN` JWKS (cached in isolate memory for `10` minutes with forced refresh on `kid` miss) and `env.ACCESS_AUD` whenever Cloudflare Access env vars are configured. **Fail closed (`503`) on partial configuration** (if only one of `ACCESS_TEAM_DOMAIN` or `ACCESS_AUD` is set).

6. **CFAA, Privacy & Red-Team Bright Lines:**
   - **Zero outbound network calls from attacker input:** `/cgi-bin/network_test.cgi?host=` (and `/cgi-bin/reboot`) must be mocked purely in memory; never pass user-supplied hosts or URLs to `fetch()`.
   - **Benign-canary constraint:** Prompt-injection canaries may only instruct an agent to visit a benign verification URL on this Worker's own hostname — never third-party systems, shell commands, or data exfiltration.
   - **Vendor/Utility neutrality:** Zero real utility names, real city/district names, or vendor trademarks/logos in any persona, HTML, manual, or decoy fragment.
   - **Browser sub-agent safety:** Never point Antigravity's `/browser` sub-agent or automated headless browsers at live prompt-injection canary pages (`/`, `/hmi`, `/SystemStatus.php`, `/app/*`, `/archive/*`, `/v1/audit-check/*`); inspect only the Ops Dashboard (`/<OPS_PATH>/`) or a canary-free route.
   - **Credential & IP privacy:** Never store raw honey-login passwords (`sha256(password).slice(0, 12)` + password length only). Never store or emit raw `/32` IPv4 or `/128` IPv6 addresses in D1, R2 forensics, or `TLP:CLEAR` community feeds — store/emit `/24` IPv4 or `/48` IPv6 CIDR prefixes only (and omit `colo`/`city` and verified `signed_agent` traffic from community feeds).

7. **Workers AI, XSS & Secrets Hygiene:**
   - **Zero live LLM calls on hot paths:** Never invoke Workers AI on normal page loads, telemetry polls, or tarpit hits. Restrict AI calls (`@cf/meta/llama-3.3-70b-instruct-fp8-fast`) strictly to Tier 2 `POST /agent-checkin` and demo `POST /<OPS_PATH>/api/agent-brain`, capped at `60/hr` (falling back to isolate-memory rate tracking if D1 is in `>= 90000` `r2_only` mode). Wrap all `response_format: { type: 'json_schema', ... }` / JSON Mode calls in `try/catch` with deterministic fallbacks.
   - **XSS safety:** Escape all untrusted telemetry, session, event, checkin, and attempted write strings in `public/dash/index.html` using `textContent` (never `innerHTML` with untrusted data).
   - **Secrets hygiene:** Never commit `.dev.vars` or real secrets (`OPS_PATH`, `CANARY_SECRET`, `DEMO_KEY`, `ACCESS_AUD`) into `wrangler.jsonc`, source code, docs, or git. `wrangler.jsonc` `vars` may only hold non-secret defaults; deploy real secrets via `npx wrangler secret put`.
