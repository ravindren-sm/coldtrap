# Project Governance

ColdTrap is maintained as an open-source defensive security project under the Apache License 2.0 (with `TLP:CLEAR` telemetry feed exports licensed separately under CC-BY-4.0 / CC0).

## 1. Roles & Responsibilities

- **Contributors:** Anyone submitting issues, documentation, persona definitions, bug fixes, or feature pull requests.
- **Reviewers:** Trusted contributors with domain expertise in Cloudflare Workers, ICS/OT deception, or privacy/security governance who review PRs for correctness and adherence to `.agent/rules/cloudflare-edge.md` and `ACCEPTABLE_USE.md`.
- **Maintainers:** Core stewards with merge access responsible for release management, security advisories (`SECURITY.md`), schema migrations, and architectural invariants.

## 2. Developer Certificate of Origin (DCO)

All commits and pull requests **must** include a Developer Certificate of Origin (DCO) sign-off line (`git commit -s`):

```text
Signed-off-by: Your Name <you@example.com>
```

By adding `Signed-off-by:`, you certify under the [DCO v1.1](https://developercertificate.org/) that you created the contribution or have the legal right to submit it under the Apache License 2.0.

## 3. AI-Assisted Pull Request Policy

AI coding assistants and agents may be used to help draft code, tests, and documentation, subject to the following mandatory requirements:

1. **Disclosure:** Contributors must disclose significant AI assistance in the pull request description.
2. **Human Ownership & Review:** The submitting contributor remains fully responsible for understanding, testing, and standing behind every line submitted (including DCO sign-off). Every PR requires approval from at least one human maintainer before merge.
3. **CI & Security Verification:** AI-assisted PRs must pass `npm run typecheck`, `npm test`, benign-canary checks (no third-party URLs or outbound `fetch()` from attacker input), and vendor/utility-neutrality review (no real utility names or trademarks).
4. **No Unreviewed Security-Sensitive Changes:** Changes to `src/access.ts`, `src/store.ts` (circuit breaker / privacy truncation), `src/feed.ts`, or `SECURITY.md` require heightened manual review.

## 4. Path to Multi-Employer Maintainership

ColdTrap is structured so no single employer or institution holds permanent control over project direction:

- **Eligibility:** Any active contributor who has authored sustained, high-quality contributions over at least **3 months** (or multiple substantial milestones), demonstrated sound judgment on security/CFAA/privacy guardrails, and actively reviewed PRs may be nominated for Maintainer status.
- **Consensus Selection:** New maintainers are approved by lazy consensus (minimum 2 existing maintainers approving, 0 unresolved objections over a 7-day review window).
- **Multi-Organization Representation:** As the maintainer group grows past 3 maintainers, no single employer may hold more than 50% of active maintainer seats on the steering committee, ensuring vendor-neutral governance and long-term sustainability.
- **Conflict Resolution:** Architectural disputes are resolved via public RFC issues and maintainer consensus; security disclosures follow `SECURITY.md`.
