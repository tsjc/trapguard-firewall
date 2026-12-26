package TrapGuard::Compliance;

use strict;
use warnings;
use Digest::SHA qw(sha256_hex);
use JSON::PP qw(encode_json decode_json);
use POSIX qw(strftime);

# ---------------------------------------------------------------------------
# TrapGuard v8.1.0 Compliance, Safety Governance, PII Scrubbing,
# Tamper-Evident Hash-Chained Audit Ledger & Unified Apex Score (0-1000)
# Zero external CPAN dependencies.
# ---------------------------------------------------------------------------

# Strip ANSI/VT100 terminal escapes & control chars from untrusted attacker logs (#2245)
sub sanitize_terminal {
    my ($text) = @_;
    return '' unless defined $text;
    my $s = "$text";
    $s =~ s/\x1b\[[0-9;?]*[ -\/]*[@-~]//g;
    $s =~ s/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)//g;
    $s =~ s/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/ /g;
    return $s;
}

# Neutralize CSV formula injection (=, +, -, @, leading tab/CR) (#2246)
sub sanitize_csv_cell {
    my ($val) = @_;
    return '' unless defined $val;
    my $s = sanitize_terminal("$val");
    if ($s =~ /^[=+\-@]/ || $s =~ /^[\t\r]/) {
        $s = "'" . $s;
    }
    if ($s =~ /[,"\r\n]/) {
        $s =~ s/"/""/g;
        return qq{"$s"};
    }
    return $s;
}

# Luhn checksum for credit-card PAN detection (#2226)
sub _luhn_valid {
    my ($digits) = @_;
    $digits =~ s/\D//g;
    return 0 if length($digits) < 13 || length($digits) > 19;
    my $sum = 0;
    my $alt = 0;
    for my $i (reverse 0 .. length($digits) - 1) {
        my $n = int(substr($digits, $i, 1));
        if ($alt) {
            $n *= 2;
            $n -= 9 if $n > 9;
        }
        $sum += $n;
        $alt = !$alt;
    }
    return ($sum % 10) == 0 ? 1 : 0;
}

# Scrub secrets & PII (Bearer tokens, JWTs, Authorization/Cookie headers, emails, PANs) (#2226)
sub scrub_pii {
    my ($text, %opts) = @_;
    return '' unless defined $text;
    my $s = "$text";
    my $scrub_emails = exists $opts{scrub_emails} ? $opts{scrub_emails} : 1;

    # JWTs (three base64url segments starting with eyJ)
    $s =~ s/\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b/[REDACTED_JWT]/g;
    # Authorization / Bearer / Basic headers
    $s =~ s/(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)[^\s,;'"\r\n]+/${1}[REDACTED_TOKEN]/gi;
    $s =~ s/\b(Bearer\s+)[A-Za-z0-9._~+\/-]{12,}=*/${1}[REDACTED_TOKEN]/gi;
    # Cookie / Set-Cookie values
    $s =~ s/((?:Set-)?Cookie\s*:\s*)[^\r\n]+/${1}[REDACTED_COOKIE]/gi;
    # Common API secret query params & key=value assignments
    $s =~ s/((?:^|[?&\s;,])(?:api_?key|token|access_token|secret|password|passwd|pwd|auth|session_id|PHPSESSID)=)[^&\s#;,]+/${1}[REDACTED]/gi;
    # Email addresses
    if ($scrub_emails) {
        $s =~ s/\b[A-Za-z0-9._%+\-]{1,64}\@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b/[REDACTED_EMAIL]/g;
    }
    # Credit-card PANs (13-19 digits, optionally grouped by space/hyphen, validated with Luhn)
    $s =~ s/(?<!\d)(\d(?:[\s\-]?\d){12,18})(?!\d)/_luhn_valid($1) ? '[REDACTED_PAN]' : $1/ge;

    return $s;
}

# Prevent accidental lockout of the currently connected SSH admin peer (#2216)
sub check_ssh_session_lockout {
    my ($ip, $ssh_conn) = @_;
    return (0, '') unless defined $ip && length $ip;
    $ssh_conn = $ENV{SSH_CONNECTION} // $ENV{SSH_CLIENT} // '' unless defined $ssh_conn;
    return (0, '') unless length $ssh_conn;
    my ($peer) = split /\s+/, $ssh_conn;
    return (0, '') unless defined $peer && length $peer;
    my $norm_ip   = _canon_v4_mapped($ip);
    my $norm_peer = _canon_v4_mapped($peer);
    if (lc($norm_ip) eq lc($norm_peer)) {
        return (1, "Refusing to block active SSH session peer $norm_peer");
    }
    return (0, '');
}

# Canonicalize IPv4-mapped IPv6 addresses (::ffff:185.99.254.4 -> 185.99.254.4) (#2289)
sub _canon_v4_mapped {
    my ($ip) = @_;
    return '' unless defined $ip;
    $ip =~ s/^\s+|\s+$//g;
    if ($ip =~ /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i) {
        return $1;
    }
    return $ip;
}

# Blast-radius & Canary User Safety Gate (#2207, #2275)
sub evaluate_blast_radius {
    my (%args) = @_;
    my $rule_id          = $args{rule_id} // 'unknown';
    my $recent_bans      = int($args{recent_bans_per_min} // 0);
    my $baseline_bans    = ($args{baseline_bans_per_min} // 0) + 0;
    my $max_per_min      = int($args{max_bans_per_min} // 60);
    my $spike_multiplier = ($args{spike_multiplier} // 3.0) + 0;
    my $min_spike_floor  = int($args{min_spike_floor} // 15);

    if ($recent_bans >= $max_per_min) {
        return {
            tripped => 1,
            action  => 'auto_pause_rule',
            rule_id => $rule_id,
            reason  => "Rule '$rule_id' exceeded blast-radius cap ($recent_bans/min >= $max_per_min/min)",
        };
    }
    if ($baseline_bans > 0 && $recent_bans >= $min_spike_floor
        && $recent_bans > ($baseline_bans * $spike_multiplier))
    {
        return {
            tripped => 1,
            action  => 'halt_rollout',
            rule_id => $rule_id,
            reason  => sprintf("Canary safety gate: '%s' jumped %.1fx above baseline (%d vs %.1f/min)",
                $rule_id, $recent_bans / $baseline_bans, $recent_bans, $baseline_bans),
        };
    }
    return { tripped => 0, action => 'continue', rule_id => $rule_id, reason => 'within_safety_bounds' };
}

# Tamper-evident SHA-256 hash-chained audit ledger (#2231)
sub append_chained_audit {
    my ($path, $entry) = @_;
    return { ok => 0, error => 'Missing path or hash entry' }
        unless defined $path && length $path && ref($entry) eq 'HASH';

    my $prev_hash = '0' x 64;
    if (-f $path) {
        if (open my $rfh, '<', $path) {
            my $last;
            while (my $line = <$rfh>) {
                chomp $line;
                $last = $line if length $line;
            }
            close $rfh;
            if (defined $last) {
                my $rec = eval { decode_json($last) };
                $prev_hash = $rec->{chain_hash} if ref($rec) eq 'HASH' && defined $rec->{chain_hash};
            }
        }
    }

    my %payload = %$entry;
    $payload{ts}        ||= strftime('%Y-%m-%dT%H:%M:%SZ', gmtime());
    $payload{prev_hash}   = $prev_hash;
    delete $payload{chain_hash};

    my $canonical = JSON::PP->new->utf8->canonical->encode(\%payload);
    my $hash      = sha256_hex($prev_hash . '|' . $canonical);
    $payload{chain_hash} = $hash;

    open my $wfh, '>>', $path or return { ok => 0, error => "Cannot open $path: $!" };
    print $wfh JSON::PP->new->utf8->canonical->encode(\%payload) . "\n";
    close $wfh;
    return { ok => 1, chain_hash => $hash, prev_hash => $prev_hash };
}

sub verify_hash_chain {
    my ($path) = @_;
    return { ok => 0, verified => 0, error => "Audit log not found: $path" }
        unless defined $path && -f $path;

    open my $fh, '<', $path or return { ok => 0, verified => 0, error => "Cannot open $path: $!" };
    my $expected_prev = '0' x 64;
    my $count = 0;
    my @errors;
    while (my $line = <$fh>) {
        chomp $line;
        next unless length $line;
        $count++;
        my $rec = eval { decode_json($line) };
        if (ref($rec) ne 'HASH') {
            push @errors, "Line $count: invalid JSON";
            next;
        }
        my $claimed_prev = $rec->{prev_hash} // '';
        my $claimed_hash = $rec->{chain_hash} // '';
        if ($claimed_prev ne $expected_prev) {
            push @errors, "Line $count: prev_hash mismatch (tampering or truncation detected)";
        }
        my %copy = %$rec;
        delete $copy{chain_hash};
        my $canonical = JSON::PP->new->utf8->canonical->encode(\%copy);
        my $recomputed = sha256_hex($claimed_prev . '|' . $canonical);
        if ($recomputed ne $claimed_hash) {
            push @errors, "Line $count: chain_hash mismatch (record modified)";
        }
        $expected_prev = $claimed_hash;
    }
    close $fh;

    return {
        ok       => (@errors == 0 ? 1 : 0),
        verified => $count,
        head     => $expected_prev,
        errors   => \@errors,
    };
}

# Declarative GitOps config plan diff (#2234)
sub plan_config_diff {
    my ($old_cfg, $new_cfg) = @_;
    $old_cfg = {} unless ref($old_cfg) eq 'HASH';
    $new_cfg = {} unless ref($new_cfg) eq 'HASH';

    my %keys = map { $_ => 1 } (keys %$old_cfg, keys %$new_cfg);
    my (@added, @removed, @changed, @risk_notes);
    my $j = JSON::PP->new->utf8->canonical;

    for my $k (sort keys %keys) {
        if (!exists $old_cfg->{$k}) {
            push @added, { key => $k, to => $new_cfg->{$k} };
        } elsif (!exists $new_cfg->{$k}) {
            push @removed, { key => $k, from => $old_cfg->{$k} };
        } else {
            my $a = $j->encode([ $old_cfg->{$k} ]);
            my $b = $j->encode([ $new_cfg->{$k} ]);
            if ($a ne $b) {
                push @changed, { key => $k, from => $old_cfg->{$k}, to => $new_cfg->{$k} };
                if ($k eq 'dry_run' && $old_cfg->{$k} && !$new_cfg->{$k}) {
                    push @risk_notes, 'Enabling live active firewall blocking (dry_run: true -> false)';
                }
                if ($k eq 'semantic_waf_paranoia_level' && ($new_cfg->{$k} // 1) >= 3) {
                    push @risk_notes, "High SemanticWAF paranoia_level ($new_cfg->{$k}) — review shadow DPL hits first";
                }
                if ($k eq 'disabled_resellers' || $k eq 'disabled_domains') {
                    push @risk_notes, "Scope change on $k — verify customer opt-outs (e.g. opticflux)";
                }
            }
        }
    }
    return {
        has_changes => (@added || @removed || @changed) ? 1 : 0,
        added       => \@added,
        removed     => \@removed,
        changed     => \@changed,
        risk_notes  => \@risk_notes,
    };
}

# Compliance Evidence Generator: PCI-DSS v4.0.1, SOC 2, ISO 27001, HIPAA, GDPR (#2221-#2225)
sub generate_report {
    my ($framework, $cfg, $stats) = @_;
    $framework = lc($framework // 'pci');
    $cfg   = {} unless ref($cfg)   eq 'HASH';
    $stats = {} unless ref($stats) eq 'HASH';

    my $waf_on   = ($cfg->{semantic_waf_enabled} // 1) ? 1 : 0;
    my $dry_run  = ($cfg->{dry_run} // 0) ? 1 : 0;
    my $cf_rip   = ($cfg->{cloudflare_real_ip} // 1) ? 1 : 0;
    my $perm_ok  = ($stats->{config_perms_ok} // 1) ? 1 : 0;
    my $rules_n  = int($stats->{rules_count} // 0);
    my $own_ips  = int($stats->{own_ips_protected} // 0);
    my $zero_port = ($stats->{zero_listening_ports} // 1) ? 1 : 0;
    my $blamer_on = ($cfg->{blamer_enabled} // 1) ? 1 : 0;
    my $osm_on    = ($cfg->{osm_enabled} // 1) ? 1 : 0;

    my %catalog = (
        pci => {
            title    => 'PCI-DSS v4.0.1 Automated Web & Network Defense Evidence',
            controls => [
                { id => 'Req 1.2 / 1.3', name => 'Network Security Controls & Firewall Enforcement',
                  status => (!$dry_run ? 'PASS' : 'WARN'),
                  evidence => "Active firewall driver ($stats->{driver} // 'auto'), dry_run=$dry_run, own_ips_protected=$own_ips" },
                { id => 'Req 6.4.1 / 6.4.2', name => 'Automated Technical Solution Detecting & Preventing Web Attacks',
                  status => ($waf_on && $rules_n >= 500 ? 'PASS' : 'WARN'),
                  evidence => "SemanticWAF enabled=$waf_on (PL=" . ($cfg->{semantic_waf_paranoia_level} // 1) . "), active_rules=$rules_n" },
                { id => 'Req 10.2 / 10.3', name => 'Tamper-Evident Security Event Logging & Integrity',
                  status => ($perm_ok ? 'PASS' : 'FAIL'),
                  evidence => "Structured JSONL blocks log + SHA-256 hash-chain audit support, config_perms_0600=$perm_ok" },
                { id => 'Req 11.4 / 11.5', name => 'Intrusion Detection, File Integrity & Post-Exploitation Blamer',
                  status => ($blamer_on ? 'PASS' : 'WARN'),
                  evidence => "Forensic Blamer enabled=$blamer_on, OSM enabled=$osm_on, zero_listening_ports=$zero_port" },
            ],
        },
        soc2 => {
            title    => 'SOC 2 Type II (CC6 / CC7) Security Monitoring & Defense Attestation',
            controls => [
                { id => 'CC6.1 / CC6.6', name => 'Logical Access & Boundary Protection',
                  status => (!$dry_run && $zero_port ? 'PASS' : 'WARN'),
                  evidence => "Zero listening daemon ports=$zero_port, active blocking=" . (!$dry_run ? 'yes' : 'no') . ", Cloudflare Real-IP=$cf_rip" },
                { id => 'CC7.1 / CC7.2', name => 'Continuous Anomaly & Exploit Detection',
                  status => ($waf_on ? 'PASS' : 'WARN'),
                  evidence => "RuleEngine ($rules_n rules) + SemanticWAF + JA4/Cross-Tenant Signals Intelligence" },
                { id => 'CC7.3 / CC7.4', name => 'Incident Response & Forensic Attribution',
                  status => ($blamer_on ? 'PASS' : 'WARN'),
                  evidence => "Blamer log-to-file correlation + Autonomous Incident Playbooks + Quarantine vault" },
            ],
        },
        iso27001 => {
            title    => 'ISO/IEC 27001:2022 Annex A.8 Network & Application Control Mapping',
            controls => [
                { id => 'A.8.20 / A.8.21', name => 'Networks Security & Security of Network Services',
                  status => (!$dry_run ? 'PASS' : 'WARN'),
                  evidence => "Host firewall enforcement + CSF->nftables overflow shield + own-IP immunity ($own_ips IPs)" },
                { id => 'A.8.23', name => 'Web Filtering & Application Attack Prevention',
                  status => ($waf_on ? 'PASS' : 'WARN'),
                  evidence => "SemanticWAF + $rules_n active exploit/CVE signatures + zero-FP crawler/ACME protections" },
                { id => 'A.8.15 / A.8.16', name => 'Logging & Monitoring Activities',
                  status => ($perm_ok ? 'PASS' : 'FAIL'),
                  evidence => "Real-time log watching, ShmRing IPC, and hash-chained audit logs" },
            ],
        },
        hipaa => {
            title    => 'HIPAA Security Rule Technical Safeguards (§164.312) Evidence',
            controls => [
                { id => '§164.312(a)(1)', name => 'Access Control & Brute-Force Protection',
                  status => (!$dry_run ? 'PASS' : 'WARN'),
                  evidence => "Automated credential-stuffing, SSH/panel brute-force, and API-sequence blocking" },
                { id => '§164.312(b)', name => 'Audit Controls & PII Redaction',
                  status => ($perm_ok ? 'PASS' : 'FAIL'),
                  evidence => "Config 0600=$perm_ok, PII/PAN/JWT log scrubbing helper available, hash-chained audit log" },
                { id => '§164.312(c)(1)', name => 'Integrity Protection (Webshell & Tamper Defense)',
                  status => ($blamer_on ? 'PASS' : 'WARN'),
                  evidence => "Blamer webshell detector, quarantine vault, and eBPF BPF LSM write-protection" },
            ],
        },
        gdpr => {
            title    => 'GDPR Article 32 Technical & Data-Minimization Compliance Posture',
            controls => [
                { id => 'Art. 32(1)(b)', name => 'Confidentiality, Integrity & Resilience of Processing Systems',
                  status => ($waf_on && !$dry_run ? 'PASS' : 'WARN'),
                  evidence => "Multi-layer L3/L4/L7 defense + DDoS SOS mode + zero listening daemon surface" },
                { id => 'Art. 5(1)(c)', name => 'Data Minimization & Anonymous Aggregate Telemetry',
                  status => 'PASS',
                  evidence => "No PII required for threat blocking; Master global telemetry uses anonymous aggregates only; PII scrubber available" },
                { id => 'Art. 33', name => 'Rapid Breach Detection & Forensic Attribution',
                  status => ($blamer_on ? 'PASS' : 'WARN'),
                  evidence => "Canary token exfiltration detection, Forensic Blamer, and Self-Compromise Canary" },
            ],
        },
    );

    my $spec = $catalog{$framework} || $catalog{pci};
    my ($pass, $warn, $fail) = (0, 0, 0);
    for my $c (@{ $spec->{controls} }) {
        $pass++ if $c->{status} eq 'PASS';
        $warn++ if $c->{status} eq 'WARN';
        $fail++ if $c->{status} eq 'FAIL';
    }
    my $total = scalar @{ $spec->{controls} } || 1;
    my $score = int(($pass * 100 + $warn * 50) / $total);

    return {
        framework    => $framework,
        title        => $spec->{title},
        generated_at => strftime('%Y-%m-%dT%H:%M:%SZ', gmtime()),
        score_pct    => $score,
        summary      => { pass => $pass, warn => $warn, fail => $fail, total => $total },
        controls     => $spec->{controls},
    };
}

# Unified TrapGuard Apex Score (0 - 1000) across all 10 defense domains (#2500)
sub compute_apex_score {
    my (%d) = @_;
    my %pillars = (
        l3_l4_kernel      => 0,   # max 100
        l7_semantic_waf   => 0,   # max 100
        bot_signals       => 0,   # max 100
        deception_uam     => 0,   # max 100
        blamer_osm        => 0,   # max 100
        fleet_cti         => 0,   # max 100
        cve_coverage      => 0,   # max 100
        zero_fp_safety    => 0,   # max 100
        perf_resilience   => 0,   # max 100
        ops_governance    => 0,   # max 100
    );

    # 1. L3/L4 Kernel & Firewall (100)
    $pillars{l3_l4_kernel} += 35 if $d{firewall_active};
    $pillars{l3_l4_kernel} += 20 if $d{nftables_available} || $d{csf_overflow_ready};
    $pillars{l3_l4_kernel} += 25 if $d{xdp_available};
    $pillars{l3_l4_kernel} += 20 if $d{bpf_lsm_available};

    # 2. L7 SemanticWAF (100)
    $pillars{l7_semantic_waf} += 50 if $d{semantic_waf_enabled};
    $pillars{l7_semantic_waf} += 25 if ($d{semantic_waf_dpl} // 0) >= 2;
    $pillars{l7_semantic_waf} += 25 if ($d{semantic_waf_mode} // '') ne 'audit';

    # 3. Bot & Signals Intelligence (100)
    $pillars{bot_signals} += 30 if $d{ja4_signals_enabled};
    $pillars{bot_signals} += 30 if $d{cross_tenant_enabled};
    $pillars{bot_signals} += 20 if $d{catchall_enabled};
    $pillars{bot_signals} += 20 if $d{api_sequence_enabled};

    # 4. Deception, Canary & UAM (100)
    $pillars{deception_uam} += 35 if $d{canary_enabled};
    $pillars{deception_uam} += 30 if $d{labyrinth_ready};
    $pillars{deception_uam} += 20 if $d{tarpit_ready};
    $pillars{deception_uam} += 15 if $d{uam_ready};

    # 5. Post-Exploitation Blamer & OSM (100)
    $pillars{blamer_osm} += 45 if $d{blamer_enabled};
    $pillars{blamer_osm} += 35 if $d{osm_enabled};
    $pillars{blamer_osm} += 20 if $d{quarantine_ready};

    # 6. Predictive Fleet CTI (100)
    $pillars{fleet_cti} += 40 if $d{master_connected};
    $pillars{fleet_cti} += 30 if $d{threat_forecast_enabled};
    $pillars{fleet_cti} += 30 if $d{self_compromise_canary_enabled};

    # 7. Threat & CVE Coverage (100)
    my $rules = int($d{rules_count} // 0);
    $pillars{cve_coverage} += ($rules >= 800 ? 70 : $rules >= 500 ? 50 : $rules >= 100 ? 30 : 10);
    $pillars{cve_coverage} += 30 if $d{audit_rules_clean};

    # 8. Zero-FP Safety & Hardening (100)
    $pillars{zero_fp_safety} += 30 if ($d{own_ips_protected} // 0) >= 1;
    $pillars{zero_fp_safety} += 25 if $d{allowlist_configured};
    $pillars{zero_fp_safety} += 25 if $d{cloudflare_real_ip};
    $pillars{zero_fp_safety} += 20 if $d{zero_listening_ports};

    # 9. Performance & Resilience (100)
    $pillars{perf_resilience} += 40 if $d{shm_ring_enabled};
    $pillars{perf_resilience} += 30 if $d{zero_alloc_parser};
    $pillars{perf_resilience} += 30 if $d{sos_ready};

    # 10. Ops, Compliance & Playbooks (100)
    $pillars{ops_governance} += 35 if $d{config_perms_ok};
    $pillars{ops_governance} += 35 if $d{playbooks_ready};
    $pillars{ops_governance} += 30 if $d{compliance_ready};

    my $total = 0;
    $total += $_ for values %pillars;
    my $grade = $total >= 900 ? 'S (Apex)'
              : $total >= 800 ? 'A+'
              : $total >= 700 ? 'A'
              : $total >= 600 ? 'B'
              : $total >= 450 ? 'C'
              : 'D';

    my @recommendations;
    push @recommendations, 'Enable eBPF XDP (`integrations/ebpf/trapguard_xdp_ctl.sh`) for pre-sk_buff line-rate drops'
        unless $d{xdp_available};
    push @recommendations, 'Enable SemanticWAF enforcement (`semantic_waf_mode: balance`) after reviewing shadow DPL hits'
        if ($d{semantic_waf_mode} // '') eq 'audit';
    push @recommendations, 'Enable Canary Token exfiltration alerts (`canary_enabled: true`) for instant breach tripwires'
        unless $d{canary_enabled};
    push @recommendations, 'Connect Master Threat Forecast & Self-Compromise Canary for predictive fleet defense'
        unless $d{master_connected};

    return {
        score           => $total,
        max_score       => 1000,
        grade           => $grade,
        pillars         => \%pillars,
        recommendations => \@recommendations,
    };
}

# =========================================================================
# Wave 3 (v8.2.0) — Rule FP-Risk Grader, Canary Rollout Gate, CycloneDX 1.5
# SBOM Generator, Supply-Chain Manifest Verifier & Secret Hygiene Auditor
# (#2206..#2230)
# =========================================================================

# Pre-deploy Rule False-Positive Risk Grader (#2206, #2208)
sub evaluate_rule_fp_risk {
    my ($rule) = @_;
    $rule //= '';
    $rule =~ s/^\s+|\s+$//g;
    return { risk => 'critical', safe => 0, reasons => ['empty_rule'] } if $rule eq '';
    my @reasons;
    my $score = 0;
    if ($rule eq '*' || $rule eq '/*' || $rule eq '/' || $rule =~ /\A\.\*\z/) {
        push @reasons, 'matches_all_traffic'; $score += 100;
    }
    if (length($rule) < 4 && $rule !~ /\Aua:/i) {
        push @reasons, 'too_short_high_collision'; $score += 75;
    }
    if ($rule =~ /\A\/(?:index|home|about|contact|login|api|static|assets|wp-content|images)\/?\z/i) {
        push @reasons, 'collides_with_common_legitimate_path'; $score += 90;
    }
    if ($rule =~ /\*\*/ || ($rule =~ tr/*//) >= 4) {
        push @reasons, 'excessive_wildcards'; $score += 40;
    }
    if ($rule =~ /\Aregex:.*(?:\(\.\*\)\+|\(\.\+\)\+)/) {
        push @reasons, 'catastrophic_backtracking_redos'; $score += 95;
    }
    $score = 100 if $score > 100;
    my $risk = $score >= 70 ? 'critical' : $score >= 40 ? 'high' : $score >= 15 ? 'medium' : 'low';
    return {
        rule    => $rule,
        risk    => $risk,
        score   => $score,
        safe    => ($score < 40 ? 1 : 0),
        reasons => \@reasons,
    };
}

# Staged Canary Rollout Promotion Gate (1 node -> 10% -> 100%) (#2209)
sub evaluate_canary_rollout {
    my (%opts) = @_;
    my $stage      = lc($opts{stage} || 'canary_1');
    my $fp_rate    = ($opts{fp_rate_pct}     // 0) + 0;
    my $error_rate = ($opts{error_rate_pct}  // 0) + 0;
    my $soak_min   = int($opts{soak_minutes} // 0);
    my $max_fp     = ($opts{max_fp_pct}      // 0.25) + 0;
    my $max_err    = ($opts{max_error_pct}   // 1.0)  + 0;
    my $min_soak   = int($opts{min_soak_min} // 15);

    if ($fp_rate > $max_fp || $error_rate > $max_err) {
        return { decision => 'rollback', next_stage => 'halted', reason => "Threshold exceeded (fp=${fp_rate}%, err=${error_rate}%)" };
    }
    if ($soak_min < $min_soak) {
        return { decision => 'hold', next_stage => $stage, reason => "Soak ${soak_min}m < ${min_soak}m" };
    }
    my %next = ( canary_1 => 'canary_10pct', canary_10pct => 'fleet_100pct', fleet_100pct => 'complete' );
    return { decision => 'promote', next_stage => ($next{$stage} || 'complete'), reason => 'All canary health gates green' };
}

# CycloneDX 1.5 JSON SBOM Generator (zero external deps) (#2221)
sub generate_sbom_cyclonedx {
    my (%opts) = @_;
    my $ver = $opts{version} || '8.2.0';
    my $ts  = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime());
    my @components = (
        { type => 'application', name => 'trapguard-daemon',  version => $ver, purl => "pkg:generic/trapguard-daemon\@$ver" },
        { type => 'library',     name => 'TrapGuard::SemanticWAF', version => $ver, purl => "pkg:perl/TrapGuard-SemanticWAF\@$ver" },
        { type => 'library',     name => 'TrapGuard::Signals',     version => $ver, purl => "pkg:perl/TrapGuard-Signals\@$ver" },
        { type => 'library',     name => 'TrapGuard::Labyrinth',   version => $ver, purl => "pkg:perl/TrapGuard-Labyrinth\@$ver" },
        { type => 'library',     name => 'TrapGuard::Blamer',      version => $ver, purl => "pkg:perl/TrapGuard-Blamer\@$ver" },
        { type => 'library',     name => 'TrapGuard::Compliance',  version => $ver, purl => "pkg:perl/TrapGuard-Compliance\@$ver" },
        { type => 'library',     name => 'TrapGuard::Playbooks',   version => $ver, purl => "pkg:perl/TrapGuard-Playbooks\@$ver" },
        { type => 'firmware',    name => 'trapguard-ebpf-xdp-lsm', version => $ver, purl => "pkg:generic/trapguard-ebpf\@$ver" },
    );
    return {
        bomFormat   => 'CycloneDX',
        specVersion => '1.5',
        version     => 1,
        metadata    => {
            timestamp => $ts,
            component => { type => 'application', name => 'trapguard-firewall', version => $ver },
        },
        components  => \@components,
    };
}

# Supply-Chain Artifact SHA-256 Manifest Verifier (#2219, #2220)
sub verify_supply_chain_manifest {
    my ($manifest, $base_dir) = @_;
    return { ok => 0, verified => 0, mismatches => ['invalid_manifest'] } unless ref($manifest) eq 'HASH';
    $base_dir ||= '.';
    my ($verified, @mismatches) = (0);
    for my $rel (sort keys %$manifest) {
        my $want = lc($manifest->{$rel} // '');
        my $path = "$base_dir/$rel";
        if (!-r $path) {
            push @mismatches, "$rel:missing";
            next;
        }
        open my $fh, '<:raw', $path or do { push @mismatches, "$rel:unreadable"; next; };
        local $/;
        my $data = <$fh>;
        close $fh;
        my $got = lc(sha256_hex($data // ''));
        if ($got eq $want) { $verified++; }
        else { push @mismatches, "$rel:checksum_mismatch"; }
    }
    return { ok => (@mismatches ? 0 : 1), verified => $verified, mismatches => \@mismatches };
}

# Secret & Credential Hygiene Auditor (#2224, #2225)
sub check_secret_hygiene {
    my ($cfg) = @_;
    $cfg = {} unless ref($cfg) eq 'HASH';
    my @issues;
    for my $k (qw(master_api_key webhook_secret canary_secret pow_secret panic_token_secret)) {
        next unless defined $cfg->{$k} && $cfg->{$k} ne '';
        my $v = "$cfg->{$k}";
        if (length($v) < 16) {
            push @issues, { key => $k, severity => 'high', issue => 'secret_too_short' };
        } elsif ($v =~ /\A(?:changeme|default|secret|password|test|123456|trapguard)\z/i) {
            push @issues, { key => $k, severity => 'critical', issue => 'weak_default_secret' };
        }
    }
    return { ok => (@issues ? 0 : 1), issue_count => scalar(@issues), issues => \@issues };
}

1;
