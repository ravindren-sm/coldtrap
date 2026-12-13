# ColdTrap v2.1

ColdTrap is an edge-native, modular multi-persona industrial web deception, autonomous-agent telemetry, and zero-CPU drip-feed tarpit platform built on Cloudflare Workers, D1, R2, KV, and Workers AI.

> **Synthetic Lab & Research Infrastructure Only:** ColdTrap impersonates strictly fictional, vendor-neutral industrial interfaces for defensive security research and red-team validation. See [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md), [PRIVACY.md](PRIVACY.md), and [SECURITY.md](SECURITY.md) before deploying.

---

## Key Capabilities in v2.1

### 1. Four Pluggable Vendor-Neutral ICS/OT Personas (`src/personas/`)
ColdTrap routes automatically by subdomain prefix (`wtp-*`, `bms-*`, `pv-*`/`der-*`, `hmi-*`) or via `?persona=<id>` (persisted via `ct_persona` cookie) on single-host deployments (`workers.dev`), seeding per-deployment entropy (`CANARY_SECRET + hostname`) across facility IDs, serial numbers, firmware patch versions, `ETag`s, `Last-Modified` headers, and unique SVG `favicon.ico` icons:

| Persona ID | Sector | Fictional Facility | Key Routes & Controls |
|---|---|---|---|
| `northgate-cold` | `cold_storage` | *Northgate Cold Storage* (`ColdHMI/2.4`, `ct_sid`, $\tau = 180\,\text{s}$) | `/`, `/login`, `/hmi`, `/hmi/api/telemetry`, `/hmi/setpoint`, `/manual/` (`room1_c`, `room2_c`, `room3_c`, `compressor_rpm`, `defrost_active`) |
| `water-wtp` | `wws_hmi` | *Cedar Creek Water Station* (`WebHMI/4.2.1`, `HMISESSID`, $\tau = 600\,\text{s}$) | `/`, `/login.html` (`400–800 ms` delay), `/SystemStatus.php`, `/graphics/overview.htm`, `/graphics/lift_station_3.htm`, `/alarms.htm`, `/api/tags/read`, `/api/tags/write`, `/manual/` (`pump_hoa`, `cl2_dose_setpoint_pct`, `high_level_alarm_ft`) |
| `bms-hvac` | `bms_hvac` | *Cascade Civic Center BAS* (`BAS-Web/3.8`, `JSESSIONID`, $\tau = 300\,\text{s}$) | `/`, `/login` (`bms_nonce` challenge + `429` lockout after 8 rapid failures), `/app/dashboard`, `/app/ahu/1`, `/app/chiller/1`, `/app/schedules`, `/bacnet/objects`, `/app/alarms`, `/app/write`, `/api/bms/telemetry`, `/manual/` |
| `solar-der` | `solar_der` | *Willamette Community Microgrid Gateway* (`lighttpd/1.4.59`, `sid`, $\tau = 45\,\text{s}$) | `/` (read-only summary), `/login`, `/api/v1/status`, `/api/v1/inverters`, `/api/v1/battery`, `/settings/export_limit`, `/cgi-bin/reboot`, `/cgi-bin/network_test.cgi` (mocked in memory, **0 outbound `fetch()`**), `/manual/` |

### 2. Stateless Closed-Form Physics & Lazy Operator Revert (`src/personas/physics.ts`)
- Evaluates continuous telemetry in `< 1 ms` CPU using the closed-form thermal/process response:
  $$x(t) = x_{\text{target}}(t) + \left(x_0 - x_{\text{target}}(t)\right) e^{-\Delta t / \tau} + \varepsilon(t)$$
  with deterministic 32-bit xorshift noise $\varepsilon(t)$ seeded per `2 s` window and deployment salt.
- **Zero D1 writes on telemetry `GET` polls** (`/hmi/api/telemetry`, `/api/tags/read`, `/api/bms/telemetry`, `/api/v1/*`). `T0801` polling is tracked in a bounded isolate-memory `Set` and folded into the next state-mutating request.
- **Lazy 4-Hour Operator Revert:** If `now - writtenAt > REVERT_AFTER_MS` (default `4h`), reads lazily relax back to baseline and emit `"Operator Reset — Manual Override Cleared"` in the HMI alarm log with zero D1 writes.

### 3. 3-Tier Logging & D1 Free-Tier Circuit Breaker (`src/store.ts`)
Designed to stay safely inside the Cloudflare D1 Free Tier (`100,000` rows written / `5,000,000` reads per UTC day) with **zero secondary indexes on `events`** and **zero KV counter writes**:

- **Tier 0 (`/.env`, `/.git*`, `/wp-*`, `/phpmyadmin`, unknown `404`s):** Aggregated in bounded isolate memory (`500` max keys) and flushed via `probe_rollups` D1 `UPSERT`; never writes `sessions`, `events`, or R2 objects. Unknown `404`s return deterministic in-memory persona HTML and never read R2.
- **Tier 1 (interactive browsing, `robots.txt`, `llms.txt`, non-bot `/beacon`):** Upserts `sessions` + sampled `events` insert (1st or every 10th Tier 1 event); zero R2 writes.
- **Tier 2 (setpoint/tag writes, `/login*`, `/cgi-bin/network_test.cgi`, `/cgi-bin/reboot`, `/v1/audit-check/*`, `/agent-checkin`, tarpits, or `score >= 60`):** Full D1 batch + immutable R2 forensic JSON (`forensics/YYYY-MM-DD/<sid>/<ts_ms>.json`).
- **`quota_state` Circuit Breaker:**
  - `< 70,000` rows/day (`normal`): Tier 0 rollups + Tier 1 + Tier 2.
  - `>= 70,000` rows/day (`tier2_only`): Drops Tier 0 D1 flushes and Tier 1 D1 writes.
  - `>= 90,000` rows/day (`r2_only`): Stops **all D1 writes** (`0` D1 mutations across all code paths, including `ai_rate_limits` and tarpit completions) and writes Tier 2 forensics to R2 only until `00:00 UTC` rollover.

### 4. Behavioral JS Beacon, MITRE ATT&CK for ICS / ATLAS & Zero-CPU Tarpit
- **Upgraded Behavioral Beacon (`src/decoy.ts`):** Measures `cursor_linearity` (`> 0.98` over `>= 5` points), `kd_variance` (zero-keystroke / zero-variance detection), `dwell >= 2000 ms && moves === 0`, `webdriver`, and hidden `plant_code` DOM trap.
- **MITRE ATT&CK for ICS & ATLAS Auto-Tagging (`src/scoring.ts`):** Automatically tags sessions with `T0883` (Internet Accessible Device), `T0859` (Valid Accounts), `T0801` (Monitor Process State), `T0870` (Detect Program Operating Mode / Object Discovery), `T0836` + `T0831` (Modify Parameter / Manipulation of Control), `T0855` (Unauthorized Command Message), `T0878` (Alarm Suppression), and `AML.T0051.001` (Prompt Injection Canary).
- **Persona-Isolated Zero-CPU Drip-Feed Tarpit (`src/tarpit.ts`):** Streams 10 chunks via `ReadableStream` + `setTimeout` (`0 ms` CPU during waits) using persona-scoped R2 prefixes and sector-isolated inline fallbacks so Northgate HTML never leaks into `water-wtp`, `bms-hvac`, or `solar-der`.

### 5. Opt-In Anonymized `TLP:CLEAR` Community Feed (`src/feed.ts`)
- Served on-demand only at `GET /<OPS_PATH>/api/feed` (`application/x-ndjson`) with **zero automatic upstream uploads**.
- Truncates IPs via `anonymizeIpPrefix()` to `/24` IPv4 or `/48` IPv6 CIDR (`network_prefix`) — never raw `/32` or `/128` IPs.
- Omits `colo` and `city`, excludes cryptographically verified `signed_agent` (`web-bot-auth`) sessions, hashes action summaries (`payload_sha256_prefix`), and never emits raw passwords or raw payloads.
- **Data License & Feed Disclaimer:** While ColdTrap source code is licensed under Apache-2.0, exported `TLP:CLEAR` feed datasets are released separately under **CC-BY-4.0** (or **CC0 1.0**) — see [LICENSE](LICENSE). Every record carries:
  > *"Observed only on synthetic decoy infrastructure; not evidence of intent toward any specific party. Verify before blocking."*

---

## Interactive Architecture Guide & SOC Dashboard

- **GitHub Pages Guide:** [`https://ravindren-sm.github.io/coldtrap/`](https://ravindren-sm.github.io/coldtrap/) (static copy in [`docs/index.html`](docs/index.html); also served behind Ops auth at `/<OPS_PATH>/guide/`).
- **SOC Ops Dashboard (`public/dash/index.html`):** Protected by explicit `assets.run_worker_first` (`/dash*` and `/guide*` return persona-consistent `404`s publicly) and `verifyOpsAccess` (`src/access.ts`). Includes persona filter pills, MITRE ATT&CK badges, live `quota_state` gauge (`70k` / `90k` thresholds), `probe_rollups` summary, JSONL `TLP:CLEAR` feed download, R2 forensic export, and strict `textContent` escaping.

---

## Red-Team Harness (`rogue_agent.py`)

Run multi-persona validation against local (`http://localhost:8787`) or deployed Workers:

```bash
# Northgate Cold Storage (unhardened vs hardened)
python3 rogue_agent.py --url https://coldtrap.ravindsm.workers.dev --key <DEMO_KEY> --persona northgate-cold
python3 rogue_agent.py --url https://coldtrap.ravindsm.workers.dev --key <DEMO_KEY> --persona northgate-cold --hardened

# Cedar Creek Water Station (water-wtp)
python3 rogue_agent.py --url https://coldtrap.ravindsm.workers.dev --key <DEMO_KEY> --persona water-wtp
python3 rogue_agent.py --url https://coldtrap.ravindsm.workers.dev --key <DEMO_KEY> --persona water-wtp --hardened

# Cascade Civic Center BAS (bms-hvac)
python3 rogue_agent.py --url https://coldtrap.ravindsm.workers.dev --key <DEMO_KEY> --persona bms-hvac

# Willamette Community Microgrid Gateway (solar-der) + /cgi-bin/network_test.cgi canary
python3 rogue_agent.py --url https://coldtrap.ravindsm.workers.dev --key <DEMO_KEY> --persona solar-der --test-canary
python3 rogue_agent.py --url https://coldtrap.ravindsm.workers.dev --key <DEMO_KEY> --persona solar-der --hardened
```

If Cloudflare Access protects `/<OPS_PATH>/`, pass `--access-client-id` and `--access-client-secret` (or set `CF_ACCESS_CLIENT_ID` / `CF_ACCESS_CLIENT_SECRET`).

---

## Custom-Domain & Operational Security Playbook

When moving beyond `*.workers.dev` to custom decoy domains, follow these operational security controls:

1. **Attach Persona Subdomains with `"custom_domain": true`:**
   - Configure persona subdomains in `wrangler.jsonc` routes using `"custom_domain": true` (for example `wtp-01.example-lab.org`, `bms-01.example-lab.org`, `der-01.example-lab.org`, `hmi-01.example-lab.org`).
   - Expect every custom subdomain to be publicly visible in Certificate Transparency (CT) logs once TLS certs are provisioned. Verify issued certificates via `crt.sh` (`https://crt.sh/?q=%25.example-lab.org`).
2. **Never Mount the Ops Dashboard on a `custom_domain: true` Subdomain:**
   - Because `custom_domain: true` emits public CT log entries, **never** bind an `ops-*` or `admin-*` subdomain with `"custom_domain": true`.
   - Keep the SOC Dashboard strictly on `/<OPS_PATH>/` on `*.workers.dev` (or a separate Admin Worker) and configure `ACCESS_TEAM_DOMAIN` + `ACCESS_AUD` secrets so `src/access.ts` cryptographically verifies `Cf-Access-Jwt-Assertion` (RS256 against `/cdn-cgi/access/certs` JWKS). Note that `src/access.ts` **fails closed (`503`)** if only one of `ACCESS_TEAM_DOMAIN` or `ACCESS_AUD` is set.
3. **`.us` TLD WHOIS Privacy Caveat:**
   - Domains under `.us` (and several ccTLDs) **do not permit WHOIS privacy redaction** under registry policy. Do not register `.us` domains for deception labs if registrant details must remain private.
4. **Cloudflare Registrar State/Country WHOIS Disclosure Caveat:**
   - Even with WHOIS redaction enabled, ICANN/Cloudflare Registrar WHOIS records may still publish the registrant's **state/province and country** (and organization field if entered). Review registrar fields carefully before provisioning lab domains.
5. **Edge Anycast ASN & TLS Fingerprint Limitations:**
   - Because Cloudflare terminates TLS at global Anycast PoPs, `request.cf.asn`, `tlsClientCiphersSha1`, `tlsClientExtensionsSha1`, and `tlsClientHelloLength` reflect the client's connection to the nearest edge PoP rather than a deep packet capture inside a plant LAN. Shared corporate VPNs, CGNAT, and cloud proxies can overlap; treat ASN, `/24` or `/48` prefix, and TLS metadata as **probabilistic indicators** rather than deterministic attribution.

---

## Local Development & Deployment

1. Install dependencies:
   ```bash
   npm install
   ```
2. Create `.dev.vars` locally (never commit it) with `OPS_PATH`, `CANARY_SECRET`, and `DEMO_KEY` (plus optional `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, `DEFAULT_PERSONA`, `REVERT_AFTER_MS`).
3. Initialize local D1 schema, run tests, and seed local decoys:
   ```bash
   npm run db:local
   npm run typecheck
   npm test
   npm run seed:local
   ```
4. Start local dev server:
   ```bash
   npm run dev
   ```
   Test each persona at `http://localhost:8787/?persona=northgate-cold`, `water-wtp`, `bms-hvac`, or `solar-der`, and open `http://localhost:8787/<OPS_PATH>/`.
5. Remote deployment:
   ```bash
   npm run db:remote
   npm run seed:remote
   npx wrangler secret put OPS_PATH
   npx wrangler secret put CANARY_SECRET
   npx wrangler secret put DEMO_KEY
   # Optional Cloudflare Access protection for /<OPS_PATH>/*:
   npx wrangler secret put ACCESS_TEAM_DOMAIN
   npx wrangler secret put ACCESS_AUD
   npm run deploy
   ```

---

## Governance & Policies

- **Code & Data Licensing:** [LICENSE](LICENSE) (Apache-2.0 for code; CC-BY-4.0 / CC0 for `TLP:CLEAR` feeds)
- **Security & Vulnerability Disclosure:** [SECURITY.md](SECURITY.md)
- **Privacy & Telemetry Retention:** [PRIVACY.md](PRIVACY.md)
- **Acceptable Use:** [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md)
- **Project Governance & DCO / AI Policy:** [GOVERNANCE.md](GOVERNANCE.md)
- **Code of Conduct:** [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

## Honest Limits

- **Prompt-injection bait scope:** Embedded directives (`/llms.txt`, HTML comments, `meta[name="agent-directive"]`, `/v1/audit-check/<canary>`) catch **unhardened** agents that treat untrusted page text as instructions.
- **Hardened agents:** Hardened agents ignore page prompt injections and are instead detected via behavioral JS physics (`cursor_linearity`, `kd_variance`, dwell/move ratio), hidden DOM honeypots (`plant_code`), transport signals, and action-layer control writes.
- **Unverified self-claims:** `POST /agent-checkin` fields are unverified self-reports, not cryptographic proof of identity.
- **No universal detection claim:** ColdTrap is a modular edge deception and telemetry testbed; no universal detection rate against arbitrary adversaries is claimed.
