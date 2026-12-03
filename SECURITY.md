# Security Policy

SUSTUM is an early-stage research and engineering prototype, not a hardened security service.

## Supported versions

Security fixes are currently considered for the maintained development branch:
- `stage2-4-browser-native-clean`

The legacy `main` branch is a repository landing/transition branch and is not the active implementation target.

## Reporting a vulnerability

**Please do not publish exploitable details, proof-of-concept archives, credentials, private keys, customer code or other sensitive material in a public issue.**

1. Open the repository's **Security** tab and use **Report a vulnerability** if GitHub private vulnerability reporting is enabled.
2. If that option is unavailable, contact the maintainer through the GitHub profile: https://github.com/ajaysalunkhe2026-netizen
3. Share a concise impact description and safe reproduction details. Coordinate before publishing a fix or exploit.

Do not send secrets or real customer archives. A synthetic reproducer is preferred.

## Scope and expectations

- The browser ZIP scanner uses JSZip in a Web Worker. Its limits are application-level checks, not a hardened sandbox or hard OS-level CPU/memory isolation.
- The Python/Flask prototype is intended for local use and has no authentication, authorization or tenant isolation.
- A passing test suite is not a security certification.
- We will acknowledge receipt and assess reports as maintainer capacity permits; no fixed response SLA is promised.

## Safe harbor for good-faith research

Please make a good-faith effort to avoid privacy violations, data destruction, service disruption and exposure of other users' data. Stop testing if you encounter sensitive data and report the issue privately.
