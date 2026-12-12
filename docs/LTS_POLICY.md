# TrapGuard Firewall Release Channels & LTS Policy

TrapGuard Firewall supports three upgrade channels configurable via `upgrade_channel` in `/etc/trapguard/config.json`:

- **`stable` (default):** Production-hardened releases validated across 45+ automated Perl/PHP test suites and live fleet telemetry.
- **`lts` (Long-Term Support):** Each major `v6.x` LTS branch receives 24 months of security backports, Master Rule updates, and compatibility fixes with zero breaking configuration changes.
- **`beta`:** Early access to upcoming behavioral detectors and edge integrations.

## Deprecation & Compatibility Guarantee
- Configuration keys in `/etc/trapguard/config.json` maintain strict backwards compatibility across minor versions.
- Every release ships reproducible SHA-256 checksums (`trapguard-latest.tar.gz.sha256`) and passes `trapguard-ctl validate --strict --json`.
