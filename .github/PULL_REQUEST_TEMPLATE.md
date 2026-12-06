## Summary
- Briefly describe the change, fix, or new rule/adapter.

## Verification Checklist
- [ ] `make syntax` passes (`bash -n` and `perl -c`)
- [ ] `make audit` passes (`trapguardd --check` and `trapguard-ctl audit-rules` with 0 errors, 0 warnings)
- [ ] `prove -l t/` passes all test suites
- [ ] Zero external CPAN/Composer dependencies introduced
- [ ] If adding a detection rule: verified against benign URLs and included `# @test-match` / `# @test-safe` or TAP test coverage
