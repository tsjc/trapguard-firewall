# Contributing to TrapGuard Firewall

Contributions — especially high-precision exploit signatures, panel adapters, and false-positive hardening — are warmly welcome!

## Rule Contribution Standards (Zero False Positives)

Before opening a pull request that adds or edits rules in `config/rules.conf`:

1. **Bot/Attacker-Only Standard:** Every active rule must target a path, query payload, or scanner User-Agent that legitimate human visitors, SEO crawlers, monitors, and payment webhooks never trigger.
2. **Run the Static Auditor & Canary Corpus:**
   ```bash
   TRAPGUARD_CONFIG_DIR="$PWD/config" perl bin/trapguard-ctl audit-rules
   ```
   Output must report **`Errors: 0`** and **`Warnings: 0`**.
3. **Run the Full Test Suite:**
   ```bash
   prove -l t/
   ```
   All 26+ suites must pass cleanly with zero warnings.
4. **Zero External Dependencies:** Core Perl modules must stay strictly core Perl 5 (zero CPAN installs) and `website/` must stay pure PHP 8.1+ (zero Composer dependencies).
