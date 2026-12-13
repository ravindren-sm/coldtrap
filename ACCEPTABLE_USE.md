# Acceptable Use Policy

ColdTrap is an open-source industrial web deception and autonomous-agent telemetry platform designed for defensive security research, threat intelligence, and red-team evaluation. By deploying, modifying, or testing ColdTrap, you agree to the following boundaries:

## 1. Own-Infrastructure & Authorized Lab Use Only

- Deploy ColdTrap **only** on domains, subdomains, Cloudflare accounts, and lab environments that you own or have explicit written authorization to operate.
- Run red-team validation scripts (including `rogue_agent.py`) **only** against your own ColdTrap instances or explicitly authorized test targets.

## 2. Zero Outbound Actions or Hack-Back

- ColdTrap must remain strictly **passive/defensive** with respect to external networks.
- Never modify ColdTrap to perform outbound scanning, counter-exploitation, hack-back, credential stuffing, or `fetch()` / socket connections against attacker-supplied hosts, IPs, or URLs.
- All diagnostic or command-execution decoys (such as `/cgi-bin/network_test.cgi` and `/cgi-bin/reboot`) must remain 100% mocked in memory.
- Prompt-injection canaries must remain strictly benign and same-origin.

## 3. Zero Real Utility Names, Cities, or Vendor Trademarks

- Never configure or submit personas, HTML templates, manuals, or decoy fragments that impersonate **real** utilities, municipalities, districts, critical-infrastructure facilities, or proprietary ICS/SCADA vendor trademarks, logos, or branding.
- All built-in personas (*Northgate Cold Storage*, *Cedar Creek Water Station*, *Cascade Civic Center BAS*, *Willamette Community Microgrid Gateway*) are strictly fictional and vendor-neutral.

## 4. Never Deploy Inline on Real OT/ICS Production Networks

- **Never** deploy ColdTrap inline with, bridged to, or sharing credentials/network segments with real operational technology (OT), SCADA, PLC, RTU, BMS, or DER hardware.
- ColdTrap telemetry physics (`src/personas/physics.ts`) is purely mathematical simulation; it must never be connected to physical actuators or production industrial control loops.
