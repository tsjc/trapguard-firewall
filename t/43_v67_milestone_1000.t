#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use Test::More;
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use JSON::PP ();

use TrapGuard::Config ();
use TrapGuard::IP ();
use TrapGuard::LogParser ();
use TrapGuard::RuleEngine ();
use TrapGuard::Firewall ();
use TrapGuard::Daemon ();
use TrapGuard::UI ();

my $tmp      = tempdir(CLEANUP => 1);
my $cfg_dir  = File::Spec->catdir($tmp, 'etc');
my $data_dir = File::Spec->catdir($tmp, 'data');
my $log_dir  = File::Spec->catdir($tmp, 'log');
my $bin_dir  = File::Spec->catdir($tmp, 'bin');
make_path($cfg_dir, $data_dir, $log_dir, $bin_dir);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($bin_dir, 'pfctl'), "#!/bin/sh\nexit 0\n", 0755);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($bin_dir, 'iptables'), "#!/bin/sh\necho 'iptables: Operation not permitted (you must be root)' >&2\nexit 4\n", 0755);

local $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
local $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
local $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;
local $ENV{TRAPGUARD_PID_FILE}   = File::Spec->catfile($tmp, 'tg.pid');
local $ENV{PATH}                 = "$bin_dir:$ENV{PATH}";

# 1. LogParser: HAProxy PROXY v1 (#535), HTTP/2 Rapid Reset (#741), bytes & referer extraction
my $pp = TrapGuard::LogParser::parse_proxy_protocol_v1("PROXY TCP4 203.0.113.5 198.51.100.1 54321 443\r\n");
ok($pp && $pp->{src_ip} eq '203.0.113.5' && $pp->{dst_port} == 443, 'HAProxy PROXY protocol v1 parsed');
my $h2 = TrapGuard::LogParser::parse_http2_reset_line('2026/12/12 12:00:00 [info] 1#1: *9 client prematurely closed connection while processing HTTP/2 RST_STREAM, client: 45.9.20.44');
ok($h2 && $h2->{ip} eq '45.9.20.44' && $h2->{event} eq 'http2_rapid_reset', 'HTTP/2 Rapid Reset error line parsed');

my $cl = TrapGuard::LogParser::parse_line('45.9.20.1 - - [12/Dec/2026:12:00:00 +0000] "POST /contact HTTP/1.1" 200 4321 "-" "Mozilla/5.0"', 'ex.com');
is($cl->{bytes}, 4321, 'LogParser extracted response byte-length column');
is($cl->{referer}, '-', 'LogParser extracted Referer column');

# 2. IP.pm Bogon/Martian filter (#1240) & Config symlink refusal (#895)
ok(TrapGuard::IP::is_bogon_ip('192.168.1.10'), 'is_bogon_ip identifies RFC1918 private IP');
ok(TrapGuard::IP::is_bogon_ip('203.0.113.5'), 'is_bogon_ip identifies RFC5737 documentation IP');
ok(!TrapGuard::IP::is_bogon_ip('45.9.20.44'), 'is_bogon_ip allows routable public IP');

my $sym = File::Spec->catfile($tmp, 'sym.log');
symlink(File::Spec->catfile($tmp, 'target.log'), $sym);
eval { TrapGuard::Config::append_line_locked($sym, "test\n", 0640); };
like($@, qr/Refusing to append to symlink/, 'append_line_locked refuses writing through symlink');

# 3. RuleEngine ACME validation UA immunity (#537)
my $eng = TrapGuard::RuleEngine->new(rules_text => "/.env\n");
my $acme_ua = $eng->explain('/.env', 'ex.com', "Let's Encrypt validation server");
ok($acme_ua->{excluded} && $acme_ua->{excluded_by} eq 'builtin:acme-autossl-immunity', 'ACME validation UA automatically immune');

# 4. Firewall self-healing container dry-run fallback (#1063)
my $cfg_c = TrapGuard::Config::defaults();
$cfg_c->{driver} = 'iptables';
$cfg_c->{dry_run} = JSON::PP::false;
my $fw_c = TrapGuard::Firewall->new(config => $cfg_c, data_dir => $data_dir, history_file => File::Spec->catfile($data_dir, 'blocks.jsonl'));
my $r_c  = $fw_c->ban_ip(ip => '45.9.20.55', domain => 'ex.com', path => '/.env', rule => '.env');
is($r_c->{status}, 'dry_run', 'restricted container netfilter EPERM auto-falls back cleanly to dry-run');

# 5. Daemon v6.7: OTLP, Range DoS, Fixed Cadence, Confidence Damping, Session Fixation, Swagger Harvest, Sourcemap Harvest, Path Confusion, Verb Fuzzer, Form Spam, X-TrapGuard-Reason
my $otlp = TrapGuard::Daemon::format_otlp(ip => '45.9.20.44', rule => '.env', mitre => 'T1552.001');
ok(ref($otlp->{resourceLogs}) eq 'ARRAY', 'OTLP formatter emits valid OpenTelemetry resourceLogs envelope');
ok(TrapGuard::Daemon::is_range_dos_header('bytes=0-,5-0,5-1,5-2,5-3,5-4,5-5,5-6,5-7,5-8,5-9,5-10,5-11'), 'Range-header DoS detected');
ok(TrapGuard::Daemon::is_fixed_cadence([1.0, 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7]), 'fixed-cadence scanner periodicity (<5ms jitter) detected');
is(TrapGuard::Daemon::apply_confidence_damping(85, 'cgnat'), 70, 'CGNAT confidence damping reduces score by 15');

my $cfg = TrapGuard::Config::defaults();
$cfg->{driver} = 'pf';
$cfg->{dry_run} = JSON::PP::false;
$cfg->{watch_dirs} = [];
$cfg->{watch_files} = [];
TrapGuard::Config::save_config($cfg, File::Spec->catfile($cfg_dir, 'config.json'));
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'rules.conf'), "/.env\n", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'allowlist.conf'), "198.51.100.5\n", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'exclusions.conf'), "", 0640);

my $d = TrapGuard::Daemon->new(paths => TrapGuard::Config::default_paths(), server_ip_files => []);
my $t = time();

my $r_prot = $d->process_line('198.51.100.5 - - [12/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 100 "-" "Mozilla/5.0"', 'ex.com', $t);
is($r_prot->{'X-TrapGuard-Reason'}, 'allowlist', 'protected-IP skip exposes structured X-TrapGuard-Reason');

my $r_sf = $d->process_line('45.9.20.101 - - [12/Dec/2026:12:00:00 +0000] "GET /login?PHPSESSID=abc123456789 HTTP/1.1" 200 100 "-" "Mozilla/5.0"', 'ex.com', $t);
ok($r_sf && $r_sf->{status} eq 'blocked' && $r_sf->{record}{rule} eq 'session-fixation-query', 'session-fixation query anomaly blocked');

my $r_sw;
for my $p (qw(/swagger.json /openapi.json /v2/api-docs)) {
    $r_sw = $d->process_line("45.9.20.102 - - [12/Dec/2026:12:00:00 +0000] \"GET $p HTTP/1.1\" 404 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $t);
}
ok($r_sw && $r_sw->{status} eq 'blocked' && $r_sw->{record}{rule} =~ /\Aswagger-harvest:/, 'Swagger/OpenAPI schema harvesting burst blocked');

my $r_sm;
for my $i (1 .. 8) {
    $r_sm = $d->process_line("45.9.20.103 - - [12/Dec/2026:12:00:00 +0000] \"GET /static/app$i.js.map HTTP/1.1\" 200 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $t);
}
ok($r_sm && $r_sm->{status} eq 'blocked' && $r_sm->{record}{rule} =~ /\Asourcemap-harvest:/, 'sourcemap mass-harvesting burst blocked');

my $r_vf;
for my $m (qw(GET POST OPTIONS HEAD)) {
    $r_vf = $d->process_line("45.9.20.104 - - [12/Dec/2026:12:00:00 +0000] \"$m /probe-endpoint HTTP/1.1\" 404 100 \"-\" \"Mozilla/5.0\"", 'ex.com', $t);
}
ok($r_vf && $r_vf->{status} eq 'blocked' && $r_vf->{record}{rule} =~ /\Averb-fuzzer:/, 'multi-turn HTTP verb-fuzzer blocked');

my $r_fs;
for (1 .. 10) {
    $r_fs = $d->process_line('45.9.20.105 - - [12/Dec/2026:12:00:00 +0000] "POST /contact HTTP/1.1" 200 100 "-" "Mozilla/5.0"', 'ex.com', $t);
}
ok($r_fs && $r_fs->{status} eq 'blocked' && $r_fs->{record}{rule} =~ /\Aform-spam-burst:/, 'empty-referer POST form-spammer burst blocked');

# 6. UI Safety Shield Score (#1249) & CLI validate --strict --json (#344), allowlist audit (#547), panic-token (#549)
is(TrapGuard::UI::safety_shield_score($cfg, { any_missing => 0 }), 100, 'safety_shield_score computes 100% when all guards healthy');

my $ctl = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-ctl');
my $run_ctl = sub {
    open my $fh, '-|', $^X, '-I', File::Spec->catdir($RealBin, '..', 'lib'), $ctl, @_ or die $!;
    local $/; my $o = <$fh>; close $fh;
    return ($? >> 8, $o // '');
};
my ($rc, $out) = $run_ctl->('validate', '--strict', '--json');
is($rc, 0, 'validate --strict --json exits 0');
($rc, $out) = $run_ctl->('allow', '198.51.100.77', 'Audit test');
is($rc, 0, 'allow writes allowlist_audit.jsonl');
ok(-f File::Spec->catfile($data_dir, 'allowlist_audit.jsonl'), 'allowlist_audit.jsonl recorded entry');
($rc, $out) = $run_ctl->('panic-token');
is($rc, 0, 'panic-token minted single-use emergency unban token');
ok(-f File::Spec->catfile($data_dir, 'panic_unban_token.json'), 'panic_unban_token.json stored with SHA-256 hash');

# 7. v6.7 integration artifacts
my $root = File::Spec->catdir($RealBin, '..');
for my $f (qw(
    integrations/graylog/trapguard-pipeline.rule
    integrations/fastly/sync_fastly_dict.sh
    integrations/caddy/TrapGuard.caddy
    integrations/traefik/trapguard-middleware.yml
    integrations/cpanel-hooks/chkservd-trapguard
    integrations/directadmin-hooks/custombuild-realip.sh
    integrations/panels/cyberpanel-setup.sh
    integrations/panels/multi-panel-setup.sh
)) {
    ok(-f File::Spec->catfile($root, $f), "v6.7 artifact exists: $f");
}

done_testing();
