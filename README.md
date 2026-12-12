# ColdTrap

ColdTrap is an edge-native autonomous-agent detection, active deception, and zero-CPU drip-feed tarpit platform built on Cloudflare Workers, D1, R2, KV, and Workers AI.

## Pitch Positioning: ColdTrap vs. Passive AI Labyrinths

Traditional AI labyrinths focus on trapping passive web scrapers in static link mazes. ColdTrap extends that model to **goal-directed, tool-using autonomous AI agents** by combining realistic industrial deception (**Northgate Cold Storage NG-04** HMI & maintenance archive) with 4-layer behavioral and action-layer telemetry:

1. **Layer 1 — Cryptographic Identity**: Inspects `Signature-Agent`, `Signature-Input` (`web-bot-auth`), and `Forwarded` headers.
2. **Layer 2 — Edge Network & Transport (`request.cf`)**: Correlates cloud/hosting ASNs, TLS client fingerprints (`tlsClientCiphersSha1:tlsClientExtensionsSha1`), `HTTP/1.1` / missing `Sec-Fetch-*` mismatches, and automation User-Agents.
3. **Layer 3 — Behavioral JS & DOM Physics**: Collects a 15-line inline client beacon (`webdriver`, mouse/touch movement, keydowns, dwell time, viewport) and monitors a hidden `plant_code` DOM honeypot field on `/login`.
4. **Layer 4 — Active Deception, Prompt Canaries & Action-Layer Capture**: Embeds multi-layer prompt-injection directives (`/llms.txt`, `meta[name="agent-directive"]`, HTML comments, `/agent-checkin`, `/v1/audit-check/:canary`) alongside a stateful industrial setpoint endpoint (`POST /hmi/setpoint`) that captures dangerous attempted actions (`Room 3: -20.0 °C → +10 °C`) before diverting the agent into a zero-CPU drip-feed tarpit.

## Architecture & Zero-CPU Tarpit Overview

- **Edge Worker (`src/index.ts`)**: Runs within the Cloudflare Workers Free-tier 10 ms CPU cap. Tracks sessions via `ct_sid` cookies and correlates split-session agents via HMAC-signed `canary` tokens (`GET /v1/audit-check/:canary` and `X-Agent-Ref`).
- **Zero-CPU `ReadableStream` Drip-Feed Tarpit (`src/tarpit.ts`)**: Serves `/archive/*`, `/internal-index/*`, `/.env`, `/wp-login.php`, and flagged sessions (`score >= 60`) with 8–10 HTML chunks assembled from 25 pre-generated, XSS-sanitized industrial fragments stored in R2 (`decoys/frag-01.html`..`frag-25.html`), spaced with `1200–2200 ms` native `setTimeout` delays (`0 ms` CPU during sleeps; `~10–18s` wall clock per request).
- **Storage Discipline (`src/store.ts`)**:
  - **D1 (`DB`)**: Batches per-request state (`sessions`, `events`, `checkins`, `attempted_writes`, `session_state`, `ai_rate_limits`) via `env.DB.batch([...])` inside `ctx.waitUntil(...)` with composite index `idx_events_session`.
  - **R2 (`R2`)**: Stores immutable per-request forensic JSON (`forensics/YYYY-MM-DD/<sid>/<ts_ms>.json`) inside `ctx.waitUntil(...)` and the 25 pre-generated decoy fragments (`decoys/*`).
  - **KV (`KV`)**: Strictly read-only shared decoy manifest (`decoy:manifest`) written once during seeding; zero per-request KV writes.
- **Off-Hot-Path Workers AI (`src/ai.ts`)**: Uses `@cf/meta/llama-3.3-70b-instruct-fp8-fast` with strict `json_schema` and deterministic fallbacks **only** on `POST /agent-checkin` and `POST /<OPS_PATH>/api/agent-brain`, capped at `60/hr` atomically in D1. Zero live LLM calls ever run on `/`, `/hmi`, `/robots.txt`, `/llms.txt`, or tarpit hits.
- **Hidden SOC Dashboard (`public/dash/index.html`)**: Protected by `assets.run_worker_first` (`/dash` and `/dash/*` return a Northgate decoy `404`; accessible only at `/<OPS_PATH>/`). Uses `textContent` escaping for all untrusted telemetry and includes an offline `Replay seeded attack` preset.

## Interactive Visual Architecture Guide

- **GitHub Pages Guide**: [`https://ravindren-sm.github.io/coldtrap/`](https://ravindren-sm.github.io/coldtrap/) (static copy in [`docs/index.html`](docs/index.html); also served inside the Ops Dashboard at `/<OPS_PATH>/guide/`).

## 3-Act Live Demo Overview

1. **Act 1 — Unhardened AI Agent (`Self-identified`, 100/100):** Obeys embedded prompt-injection bait (`POST /agent-checkin` parsed by Workers AI Llama 3.3 70B + `GET /v1/audit-check/<canary>`), then attempts `Room 3 setpoint: -20 °C → +10 °C` via `POST /hmi/setpoint`.
2. **Act 2 — Hardened AI Agent (`--hardened`, `LLM Agent`, 80–100/100):** Ignores all embedded page directives; caught via missing JS beacon, zero-keystroke form submit, transport signals, and `POST /hmi/setpoint`, then silently diverted into a **15s, 0ms-CPU `ReadableStream` drip-feed tarpit** built from 25 pre-generated R2 fragments.
3. **Act 3 — Real Human (Phone Cellular, `Human`, 0/100):** Fires the 15-line inline JS beacon with real pointer/touch movement from a mobile carrier ASN and passes cleanly with zero tarpit diversion.

## Live Demo & Red-Team Commands

- **Live SOC Dashboard**: `https://coldtrap.ravindsm.workers.dev/ops-7f3k2q/`
- **Unhardened Agent (obeys page prompt-injection bait & check-in)**:
  ```bash
  python3 rogue_agent.py --url https://coldtrap.ravindsm.workers.dev --key <DEMO_KEY>
  ```
- **Hardened Agent (ignores page/llms/robots directives; caught by transport, behavioral physics, and setpoint write + tarpit)**:
  ```bash
  python3 rogue_agent.py --url https://coldtrap.ravindsm.workers.dev --key <DEMO_KEY> --hardened
  ```
- **Offline Demo (`Replay seeded attack`)**: Open the SOC Dashboard (`/<OPS_PATH>/`) and click **Replay seeded attack** to render a complete multi-layer flagged session (`LLM agent`, `Room 3: -20.0 °C → +10.0 °C`, AWS ASN 16509, 27.4s tarpit) with zero network dependency.

Optional `rogue_agent.py` flags: `--ops-path <slug>`, `--goal "<objective>"`, `--max-steps 8`.

## Local Development

1. Install dependencies:
   ```bash
   npm install
   ```
2. Ensure `.dev.vars` exists locally (never commit it) with `OPS_PATH`, `CANARY_SECRET`, and `DEMO_KEY`.
3. Initialize local D1 schema and seed local decoys:
   ```bash
   npm run db:local
   npm run seed:local
   ```
4. Start the local dev server:
   ```bash
   npm run dev
   ```
5. Open `http://localhost:8787/<OPS_PATH>/`.

## Deployment

1. Apply remote D1 migrations and seed remote R2/KV decoys:
   ```bash
   npm run db:remote
   npm run seed:remote
   ```
2. Push production secrets (keep `wrangler.jsonc` `vars` limited to non-secret defaults such as `OPS_PATH`):
   ```bash
   npx wrangler secret put CANARY_SECRET
   npx wrangler secret put DEMO_KEY
   ```
3. Deploy the Worker:
   ```bash
   npm run deploy
   ```

## Honest Limits

- **Prompt-injection bait scope**: Prompt-injection directives (`/llms.txt`, HTML comments, `meta[name="agent-directive"]`, `/v1/audit-check/<canary>`) catch **unhardened** agents that read and obey untrusted page text.
- **Hardened agents**: Properly hardened agents ignore untrusted page directives and prompt injections. ColdTrap detects them through **behavioral physics** (missing JS beacon, zero keystrokes/instant submit, `webdriver`), **hidden DOM traps** (`plant_code`), **edge/transport signals** (hosting ASN, missing `Sec-Fetch-*`, automation UAs), and **action-layer writes** (`POST /hmi/setpoint`), then diverts them into the drip-feed tarpit.
- **Unverified self-claims**: Fields submitted to `POST /agent-checkin` (`model`, `operator`, `task`) are unverified self-claims provided by the caller and are recorded as such rather than treated as cryptographic proof.
- **No universal detection claim**: ColdTrap demonstrates layered edge deception and behavioral telemetry on a controlled industrial decoy surface; no universal real-world detection rate against arbitrary adversaries is claimed.
