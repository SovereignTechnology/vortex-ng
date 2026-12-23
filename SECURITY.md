# Security Policy

## Reporting a vulnerability

**Do not open a public issue.** Report privately:

- Email **<git@sovtech.pro>** with `vortex-ng` in the subject, or
- GitHub: [Report a vulnerability](https://github.com/SovereignTechnology/vortex-ng/security/advisories/new) (Security tab).

Please include the affected commit or version, a description of the impact, and
steps to reproduce or a proof of concept. We aim to acknowledge within 7 days
and to coordinate disclosure after a fix ships. Reporters are credited unless
they ask not to be.

## Scope

In scope: anything in this repository's code, build and release workflow —
CoinJoin/joinstr/autct protocol, Nostr, Tor/onion, Lightning and wallet/chain code in `crates/`.
Out of scope: third-party services and infrastructure, and issues that need an
already-compromised machine or physical access.

## No bug bounty

There is no paid bug bounty. Fixes are credited in the release notes / commit
history.

## What CI checks

Every push and pull request runs `.github/workflows/security.yml` (`cargo fmt`,
`clippy -D warnings`, workspace tests, gitleaks, `cargo deny check`, cargo-audit
informational, semgrep `p/security-audit`, zizmor) and `.github/workflows/codeql.yml`.
Dependencies are proposed weekly by Dependabot (`.github/dependabot.yml`).
