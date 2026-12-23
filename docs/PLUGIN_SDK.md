# TrapGuard v8.1.0 Custom Detector Plugin SDK

TrapGuard supports custom zero-dependency Perl detector plugins and read-only MCP/CLI extensions.

## Writing a Custom Detector Module

Place custom modules in `/etc/trapguard/plugins/` implementing `analyze($event, $ctx)`:

```perl
package TrapGuard::Plugin::CustomApiGuard;
use strict;
use warnings;

sub metadata {
    return {
        name    => 'custom_api_guard',
        version => '1.0.0',
        mitre   => 'T1190',
    };
}

sub analyze {
    my ($event, $ctx) = @_;
    return undef unless ($event->{path} // '') =~ m{^/api/internal/admin-backdoor};
    return {
        action => 'block',
        score  => 90,
        rule   => 'plugin:custom_api_guard',
        reason => 'Unauthorized internal admin endpoint probe',
    };
}

1;
```

## Safety Invariants for All Plugins
1. **Never bypass `TrapGuard::Firewall` own-IP, private-IP, Cloudflare, ACME, or reseller opt-out checks.**
2. **Bounded memory:** Keep per-plugin state under fixed entry caps with periodic GC.
3. **Zero blocking I/O on the log hot path:** Never run DNS or synchronous HTTP calls inside `analyze()`.
4. **Sanitize all untrusted strings** via `TrapGuard::Compliance::sanitize_terminal()` before logging.
