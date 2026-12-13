# Security Policy

## Reporting Vulnerabilities in ColdTrap

Please report security vulnerabilities in ColdTrap **privately** using GitHub Security Advisories:

- **Private Advisory URL:** `https://github.com/ravindren-sm/coldtrap/security/advisories/new`

Please **do not** open public GitHub issues or pull requests containing exploit details, unredacted credentials, or secret paths (`OPS_PATH`, `CANARY_SECRET`, `DEMO_KEY`, `ACCESS_AUD`).

### Coordinated Disclosure Policy

- **Acknowledgment:** We aim to acknowledge private vulnerability reports within **72 hours**.
- **Assessment & Remediation:** We follow a **90-day coordinated disclosure** window from initial report to public advisory/patch release (or earlier by mutual agreement once a fix is verified).
- **Credit:** Reporters who follow coordinated disclosure will be credited in release notes unless they prefer anonymity.

## Reporting Accidentally Discovered Real Utility or ICS HMIs

ColdTrap is strictly synthetic deception infrastructure. If, while researching, scanning, or validating deployments, you accidentally encounter a **real, internet-exposed utility, water, HVAC, energy, or industrial HMI/SCADA system**:

1. **Stop interacting with the system immediately.** Do not authenticate, probe endpoints, modify setpoints, or download operational data.
2. **Do not post screenshots, hostnames, IP addresses, or telemetry publicly** (including in GitHub issues, social media, or papers).
3. **Report directly to CISA** (or the relevant national CERT/CSIRT):
   - **CISA Reporting Portal:** <https://www.cisa.gov/report>
   - **CISA Email:** `report@cisa.gov`

## Built-In Security & Safety Invariants

All changes to ColdTrap must preserve the following red-team and operational safety invariants (enforced in code review and automated tests):

1. **Benign-Canary CI Rule:** Prompt-injection canaries (`/llms.txt`, HTML comments, `meta[name="agent-directive"]`, `/v1/audit-check/:canary`) may **only** instruct an automated client to visit a benign verification endpoint on **this Worker's own hostname**. Canaries must never reference third-party domains, execute shell commands, or exfiltrate host files or secrets.
2. **Zero Outbound Network Calls from Attacker Input:** Mock diagnostic endpoints (`/cgi-bin/network_test.cgi?host=...`, `/cgi-bin/reboot`) are simulated 100% in memory. Never pass user-supplied hosts, URLs, or payloads to `fetch()` or `connect()`.
3. **Ops & Access Isolation:** Never expose `/dash` or `/guide` directly via `ASSETS`, never mount the Ops Dashboard on a CT-logged `custom_domain: true` subdomain, and verify `Cf-Access-Jwt-Assertion` cryptographically via `src/access.ts` (`ACCESS_TEAM_DOMAIN` + `ACCESS_AUD`) whenever configured (failing closed on partial configuration).
4. **Secret & Privacy Hygiene:** Never store raw `/32` IPv4 or `/128` IPv6 addresses or raw passwords (`sha256` 12-char prefix + length only). Never commit `.dev.vars` or real secret values.
