# ColdTrap — Cloudflare Edge & Security Rules

1. **Runtime & CPU Budget (<10ms CPU on Free Tier):**
   - Pure TypeScript Cloudflare Worker (`compatibility_date`: `2026-12-01`).
   - Use native Web `ReadableStream` with `setTimeout` delays for zero-CPU drip-feed tarpit sleeps (`0ms` CPU during waits).
   - Never run blocking CPU loops or heavy parsing on hot paths.

2. **Zero Live LLM on Hot Path:**
   - Never invoke Workers AI on normal page loads (`GET /`, `/hmi`, `/robots.txt`, `/llms.txt`) or tarpit hits (`/archive/*`, `/internal-index/*`, `/.env`, `/wp-login.php`).
   - Serve tarpits using 25 pre-generated, XSS-sanitized HTML fragments stored in R2 (`decoys/frag-01.html`..`frag-25.html`).
   - Call Workers AI (`@cf/meta/llama-3.3-70b-instruct-fp8-fast`) **only** on `POST /agent-checkin` and `POST /<OPS_PATH>/api/agent-brain`, capped at `60/hr` in D1 (`ai_rate_limits`), using `response_format: { type: 'json_schema', ... }` inside `try/catch` with deterministic fallbacks.

3. **Storage Discipline:**
   - **D1 (`DB`):** Persist all per-session mutable state (`sessions`, `events`, `checkins`, `attempted_writes`, `session_state`, `ai_rate_limits`) via `env.DB.batch([...])` inside `ctx.waitUntil(...)`, using composite index `idx_events_session` on `events(session_id, ts)`. Always execute `schema.sql` against both `--local` and `--remote` before deploy.
   - **R2 (`R2`):** Store immutable per-request forensic JSON (`forensics/YYYY-MM-DD/<sid>/<ts_ms>.json`) inside `ctx.waitUntil(...)`, plus the 25 pre-generated decoy fragments (`decoys/frag-01.html`..`frag-25.html`).
   - **KV (`KV`):** Strictly read-only shared decoy metadata (`decoy:manifest`) written once during setup/seeding. **Zero per-request KV writes.**

4. **Asset Routing & Dashboard Protection:**
   - Enforce explicit `assets.run_worker_first` in `wrangler.jsonc` covering `/dash`, `/dash/*`, `/ops-7f3k2q`, `/ops-7f3k2q/*`, and all Worker routes so scanners requesting `/dash` or `/dash/*` hit the Worker and receive decoy `404` rather than static `public/dash/index.html`.
   - Serve the SOC dashboard only at `/<OPS_PATH>/` via `env.ASSETS.fetch(...)` rewrite to `/dash/`.

5. **XSS, Credential, & Red-Team Safety:**
   - Escape **all** untrusted session, event, checkin, and attempted write strings in `public/dash/index.html` using `textContent` (never `innerHTML` with untrusted data).
   - Never store raw honey-login passwords; store only `sha256(password).slice(0, 12)` and password length.
   - Never point automated browser tools (`/browser` or headless browsers) at live prompt-injection canary pages (`/`, `/hmi`, `/archive/*`, `/v1/audit-check/*`); test only `/<OPS_PATH>/` or canary-free endpoints.

6. **Secrets & `.dev.vars` Hygiene:**
   - Never commit `.dev.vars` or copy real secret values (`OPS_PATH`, `CANARY_SECRET`, `DEMO_KEY`) into `wrangler.jsonc`, source code, docs, or git.
   - `wrangler.jsonc` `vars` must only hold placeholder defaults; push real secrets via `npx wrangler secret put`.
