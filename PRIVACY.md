# Privacy Notice & Telemetry Data Handling

This document describes what telemetry ColdTrap collects when deployed on Cloudflare Workers, the legal basis for processing, data minimization controls, retention boundaries, and how to request removal or dispute an entry.

## 1. Inventory of Logged Data

ColdTrap operates synthetic industrial web decoys (`northgate-cold`, `water-wtp`, `bms-hvac`, `solar-der`). Depending on the logging tier, the following data may be recorded:

| Store | Scope | Fields Recorded |
|---|---|---|
| **D1 `sessions`** | Tier 1 & Tier 2 interactive sessions | Session ID (`ct_sid`/`HMISESSID`/`JSESSIONID`/`sid`), HMAC canary token, timestamps (`first_seen`, `last_seen`), `network_prefix` (**only `/24` IPv4 or `/48` IPv6 CIDR**, never `/32` or `/128`), `asn`, `as_org`, `country`, `city`, `colo`, `http_protocol`, `tls_fp`, `tls_hello_len`, `tls_ext_sha1`, `client_tcp_rtt`, `user_agent`, `signed_agent` (`Signature-Agent`), classification `tier`, `score`, `persona`, `mitre_techniques`, `trapped_pages`, `seconds_wasted`. |
| **D1 `events`** | Tier 1 (sampled 1st / every 10th) & Tier 2 | `session_id`, timestamp, HTTP method, path, status, event kind, and sanitized behavioral/signal metadata (`webdriver`, pointer move count, `cursor_linearity`, keydown count, `kd_variance`, `dwell`, `plant_code` boolean). |
| **D1 `checkins`** | Tier 2 (`POST /agent-checkin`) | Self-reported `model`, `operator`, `task`, normalized intent, and risk score. |
| **D1 `attempted_writes`** | Tier 2 (control/setpoint writes) | `session_id`, timestamp, target tag/point name, simulated old value, and requested new value. |
| **D1 `probe_rollups`** | Tier 0 commodity probes & 404s | Hourly UTC bucket (`hour_utc`), `persona`, normalized `path_class` (`env`, `git`, `wp`, `phpmyadmin`, `unknown_404`), `asn`, and aggregate `hits` counter. No session IDs, user agents, or IP addresses are stored in `probe_rollups`. |
| **R2 `forensics/`** | Tier 2 high-signal sessions only | Immutable JSON event record containing `network_prefix` (`/24` or `/48`), edge transport metadata, headers, and action summaries. |

### Data Minimization Guarantees

- **No raw IP addresses:** Raw `/32` IPv4 and `/128` IPv6 client IP addresses are truncated in memory by `anonymizeIpPrefix()` before reaching D1, R2 forensics, or `TLP:CLEAR` feeds.
- **No raw passwords:** Honey-login form submissions hash passwords immediately using `sha256(password).slice(0, 12)` and record only the 12-character hex prefix and password length.
- **Verified Web Bot Auth exclusion:** Cryptographically verified `signed_agent` (`web-bot-auth`) sessions are excluded from `TLP:CLEAR` community feed exports.
- **Zero raw payloads in feeds:** `GET /<OPS_PATH>/api/feed` emits only `TLP:CLEAR` anonymized aggregates (`network_prefix`, `asn`, `as_org`, `country` omitting `colo`/`city`, `tls_profile`, `ua_family`, `attck_ics`, and `payload_sha256_prefix`).

## 2. Legal Basis (Legitimate Interest)

Where applicable under the GDPR or equivalent privacy frameworks, ColdTrap operators process network and behavioral telemetry on the basis of **legitimate interest in network and information security, abuse prevention, and autonomous-agent threat detection** (consistent with CJEU *Breyer*, Case C-582/14, recognizing network security and abuse-mitigation logging as a valid legitimate interest when proportional and minimized).

- ColdTrap is **not** a general-purpose consumer website; it is a synthetic decoy surface intended exclusively to detect unauthorized scraping, automated exploitation, and unsafe autonomous-agent control attempts.
- Data minimization (`/24` and `/48` prefix truncation, password hashing, Tier 0 aggregation, and Tier 1 sampling) restricts processing strictly to what is necessary for defensive telemetry.

## 3. Retention Boundaries

- **Raw Session & Forensic Records (D1 `sessions`, `events`, `checkins`, `attempted_writes`, `session_state`, and R2 `forensics/`):** Bounded retention of **30 to 90 days** (recommended operator purge cycle via scheduled cleanup or `POST /<OPS_PATH>/api/reset`).
- **Anonymized Aggregates (`probe_rollups`, `quota_state`, and exported `TLP:CLEAR` `/24` or `/48` JSONL feeds):** May be retained **indefinitely** for longitudinal threat research and trend analysis, as they contain no raw IP addresses, credentials, or personal identifiers.

## 4. Removal & Dispute SLA

If you believe your network prefix, ASN, or automated tooling was recorded in error on a ColdTrap deployment (for example, an authorized research crawler or misattributed shared NAT prefix):

- **How to submit a dispute:** Contact the deployment operator (or open a private security/privacy inquiry referencing the `network_prefix`, approximate UTC timestamp, and `asn`).
- **Acknowledgment SLA:** Within **72 hours** of receipt.
- **Resolution / Removal SLA:** Valid deletion or correction requests for raw session records are processed within **14 calendar days**, and disputed entries are suppressed from future community feed exports.
