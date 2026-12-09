# Security Policy

## Supported Versions

Only the latest release on the `main` branch receives security updates.

| Version | Supported |
| ------- | --------- |
| `main` (latest) | Yes |
| Older releases | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately using GitHub Security Advisories:
https://github.com/Seintian/anchuan-sccii-linux/security/advisories/new

Include as much detail as possible (affected component, reproduction steps, and potential impact). You can expect an initial response within 7 days.

## Supply-Chain & Dependency Security

This repository enforces automated dependency and supply-chain protections:

- **Dependabot version & security updates** for Python (`uv`) and GitHub Actions (with cooldown windows for routine updates and immediate PRs for security updates).
- **Immutable SHA pinning** for all third-party GitHub Actions.
- **GitHub Dependency Review** on pull requests (blocking moderate+ severity vulnerabilities and surfacing OpenSSF Scorecard checks).
- **CodeQL** static analysis (Python and GitHub Actions) and **Secret Scanning** with push protection.
