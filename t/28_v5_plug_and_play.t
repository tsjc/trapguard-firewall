#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use JSON::PP ();
use Test::More;

use TrapGuard::Config ();
use TrapGuard::Daemon ();
use TrapGuard::Firewall ();
use TrapGuard::UI ();

my $tmp  = tempdir(CLEANUP => 1);
my $etc  = File::Spec->catdir($tmp, 'etc');
my $data = File::Spec->catdir($tmp, 'data');
my $log  = File::Spec->catdir($tmp, 'log');
make_path($etc, $data, $log);

my $paths = {
    config_dir        => $etc,
    data_dir          => $data,
    log_dir           => $log,
    pid_file          => File::Spec->catfile($tmp, 'tg.pid'),
    config_file       => File::Spec->catfile($etc, 'config.json'),
    rules_file        => File::Spec->catfile($etc, 'rules.conf'),
    allowlist_file    => File::Spec->catfile($etc, 'allowlist.conf'),
    exclusions_file   => File::Spec->catfile($etc, 'exclusions.conf'),
    history_file      => File::Spec->catfile($data, 'blocks.jsonl'),
    status_file       => File::Spec->catfile($data, 'status.json'),
    secret_file       => File::Spec->catfile($data, 'ui_secret'),
    cloudflare_file   => File::Spec->catfile($data, 'cloudflare_ips.conf'),
    master_queue_file => File::Spec->catfile($data, 'master_queue.jsonl'),
    master_rules_file => File::Spec->catfile($data, 'master_rules.conf'),
    master_meta_file  => File::Spec->catfile($data, 'master_sync.json'),
    log_file          => File::Spec->catfile($log, 'trapguard.log'),
};

TrapGuard::Config::write_file_atomic($paths->{rules_file}, ".env\n", 0640);
TrapGuard::Config::write_file_atomic($paths->{allowlist_file}, "", 0640);
TrapGuard::Config::write_file_atomic($paths->{exclusions_file}, "", 0640);

my $cfg = TrapGuard::Config::defaults();
$cfg->{driver}            = 'noop';
$cfg->{watch_dirs}        = [];
$cfg->{watch_files}       = [];
$cfg->{master_rules_sync} = JSON::PP::false;
TrapGuard::Config::save_config($cfg, $paths->{config_file});

# 1. Timed Maintenance Pause (paused_until) with automatic resume
$cfg->{paused_until} = time() + 600;
TrapGuard::Config::save_config($cfg, $paths->{config_file});
my $d = TrapGuard::Daemon->new(paths => $paths, server_ip_files => []);
my $rp = $d->process_line('185.220.101.55 - - [02/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 120 "-" "Mozilla/5.0"', 'a.com');
is($rp->{status}, 'paused', 'paused_until skips blocking while timer is active');
ok($rp->{remaining_sec} > 0, 'paused response reports remaining_sec');

# Once paused_until expires, blocking resumes automatically!
my $ra = $d->process_line('185.220.101.55 - - [02/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 120 "-" "Mozilla/5.0"', 'a.com', time() + 605);
like($ra->{status}, qr/\A(?:blocked|dry_run)\z/, 'blocking auto-resumes automatically once paused_until expires');

# 2. Reverse-Proxy Single-IP Collapse Guard
$cfg->{paused_until} = 0;
TrapGuard::Config::save_config($cfg, $paths->{config_file});
my $d2 = TrapGuard::Daemon->new(paths => $paths, server_ip_files => []);
my $t0 = 1764800000;
for my $i (1 .. 100) {
    $d2->process_line("198.51.100.77 - - [02/Dec/2026:12:00:00 +0000] \"GET /page-$i HTTP/1.1\" 200 500 \"-\" \"Mozilla/5.0\"", 'a.com', $t0);
}
my $rcg = $d2->process_line('198.51.100.77 - - [02/Dec/2026:12:00:01 +0000] "GET /.env HTTP/1.1" 404 120 "-" "Mozilla/5.0"', 'a.com', $t0 + 1);
is($rcg->{status}, 'protected', 'Reverse-proxy single-IP collapse guard refuses to ban IP representing >80% of traffic');
is($rcg->{reason}, 'proxy_collapse_guard', 'reason reported as proxy_collapse_guard');

# 3. CLI Plug-and-Play commands: preset, pause, exclude-site, undo, test-self, doctor --fix, report --html
{
    local $ENV{TRAPGUARD_CONFIG_DIR} = $etc;
    local $ENV{TRAPGUARD_DATA_DIR}   = $data;
    local $ENV{TRAPGUARD_LOG_DIR}    = $log;
    my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');

    my $po = `$^X "$ctl" preset strict`;
    like($po, qr/Applied preset 'strict'/, 'CLI preset strict applied cleanly');
    my $c_strict = TrapGuard::Config::load_config($paths->{config_file});
    is($c_strict->{login_brute_threshold}, 8, 'strict preset lowered login_brute_threshold to 8');

    my $uo = `$^X "$ctl" undo`;
    like($uo, qr/Restored/, 'CLI undo restored previous config.json backup');
    my $c_undone = TrapGuard::Config::load_config($paths->{config_file});
    is($c_undone->{login_brute_threshold}, 12, 'undo restored login_brute_threshold back to 12');

    my $pau = `$^X "$ctl" pause 15m`;
    like($pau, qr/Paused TrapGuard blocking for 15 minute/, 'CLI pause 15m works');
    my $res = `$^X "$ctl" pause off`;
    like($res, qr/Resumed TrapGuard protection immediately/, 'CLI pause off resumes immediately');

    my $ex = `$^X "$ctl" exclude-site staging.example.com`;
    like($ex, qr/Excluded all paths on domain 'staging\.example\.com'/, 'CLI exclude-site writes domain:* exclusion');

    my $ts = `$^X "$ctl" test-self`;
    like($ts, qr/\[PASS\] Exploit probe/, 'CLI test-self passes exploit probe');
    like($ts, qr/\[PASS\] ChatGPT \/ OpenAI bot protected/, 'CLI test-self confirms ChatGPT whitelist');
    like($ts, qr/\[PASS\] Claude \/ Anthropic bot protected/, 'CLI test-self confirms Claude whitelist');

    my $df = `$^X "$ctl" doctor --fix`;
    like($df, qr/Applied safe auto-repairs/, 'CLI doctor --fix runs safely');

    my $rh = `$^X "$ctl" report --html`;
    like($rh, qr/<!DOCTYPE html>.*Executive Security Report/s, 'CLI report --html generates valid standalone HTML report');
}

# 4. UI Plug-and-Play actions: pause_15m, resume_now, apply_preset, exclude_event_path
my $csrf = TrapGuard::UI::csrf_token($paths, 's5');
TrapGuard::UI::handle_request(paths => $paths, method => 'POST', session_key => 's5', body => "csrf_token=$csrf&tab=activity&action=pause_15m");
my $c_p = TrapGuard::Config::load_config($paths->{config_file});
ok($c_p->{paused_until} > time(), 'UI pause_15m set paused_until in config.json');

TrapGuard::UI::handle_request(paths => $paths, method => 'POST', session_key => 's5', body => "csrf_token=$csrf&tab=activity&action=resume_now");
my $c_r = TrapGuard::Config::load_config($paths->{config_file});
is(int($c_r->{paused_until}), 0, 'UI resume_now cleared paused_until');

TrapGuard::UI::handle_request(paths => $paths, method => 'POST', session_key => 's5', body => "csrf_token=$csrf&tab=rules&action=apply_preset&preset=anti-ai");
my $c_ai = TrapGuard::Config::load_config($paths->{config_file});
is_deeply($c_ai->{enabled_categories}, ['ai_scrapers'], 'UI apply_preset anti-ai enabled ai_scrapers');

done_testing();
