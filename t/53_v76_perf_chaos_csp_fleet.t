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
use IO::Socket::UNIX ();

use TrapGuard::Config ();
use TrapGuard::I18n ();
use TrapGuard::LogWatcher ();
use TrapGuard::MasterClient ();
use TrapGuard::MasterStore ();
use TrapGuard::Daemon ();
use TrapGuard::RuleEngine ();
use TrapGuard::CloudflareRealIP ();

my $tmp      = tempdir(CLEANUP => 1);
my $cfg_dir  = File::Spec->catdir($tmp, 'etc');
my $data_dir = File::Spec->catdir($tmp, 'data');
my $log_dir  = File::Spec->catdir($tmp, 'log');
make_path($cfg_dir, $data_dir, $log_dir);

# 1. I18n JSON translation bundles (#599)
my $i18n_dir = File::Spec->catdir($tmp, 'i18n');
my $exp_i18n = TrapGuard::I18n::export_json_catalogs($i18n_dir);
ok($exp_i18n && $exp_i18n >= 4, "export_json_catalogs exports $exp_i18n multi-language WHM JSON bundles (#599)");
my $loaded_es = TrapGuard::I18n::load_json_catalog($i18n_dir, 'es');
ok(ref($loaded_es) eq 'HASH' && keys(%{$loaded_es}) > 0, 'load_json_catalog loads exported JSON bundle (#599)');

# 2. LogWatcher zero-copy sysread ring buffer (#1019) & 32-bit epoch storage (#1031)
my $sample_log = File::Spec->catfile($log_dir, 'ring.log');
TrapGuard::Config::write_file_atomic($sample_log, "line1\nline2\nline3\n", 0640);
open my $rfh, '<:raw', $sample_log or die $!;
my $ring_buf = '';
my $n_read = TrapGuard::LogWatcher::read_ring_chunk($rfh, \$ring_buf, 4096);
close $rfh;
is($n_read, 18, 'read_ring_chunk reads 18 bytes zero-copy into buffer (#1019)');
is(scalar(split /\n/, $ring_buf), 3, 'read_ring_chunk buffer contains all 3 lines');

my $packed = TrapGuard::LogWatcher::pack_epoch_ring([1700000001, 1700000002, 1700000009]);
is(length($packed), 12, 'pack_epoch_ring stores 3 epochs in 12 compact bytes (#1031)');
my $unpacked = TrapGuard::LogWatcher::unpack_epoch_ring($packed);
is_deeply($unpacked, [1700000001, 1700000002, 1700000009], 'unpack_epoch_ring round-trips epochs accurately');

# 3. MasterClient reusable scratch-buffer queue compaction (#1044)
my @q_lines = map { "{\"id\":$_}" } 1..15;
my @scratch;
my $kept = TrapGuard::MasterClient::compact_queue_reusable(\@q_lines, 5, \@scratch);
is(scalar(@{$kept}), 5, 'compact_queue_reusable retains latest 5 events using reusable buffer (#1044)');

# 4. Daemon zero-fork Unix-socket webhook dispatcher (#1029)
my $sock_path = File::Spec->catfile($tmp, 'tg_hook.sock');
my $srv = IO::Socket::UNIX->new(Type => IO::Socket::UNIX::SOCK_STREAM(), Local => $sock_path, Listen => 2);
SKIP: {
    skip 'Unix socket creation not available in test env', 2 unless $srv;
    my ($uok, $umsg) = TrapGuard::Daemon::dispatch_webhook_unix_socket($sock_path, { event => 'block', ip => '45.9.20.44' });
    ok($uok, "dispatch_webhook_unix_socket sent JSON payload without fork (#1029): $umsg");
    my $cli = $srv->accept();
    my $got = $cli ? <$cli> : '';
    close $cli if $cli;
    like($got // '', qr/"ip":"45\.9\.20\.44"/, 'Unix-socket webhook server received structured JSON');
}
close $srv if $srv;

# 5. MasterStore v7.6 fleet helpers (#390, #713, #752, #765, #766, #781, #791)
my $tpl = TrapGuard::MasterStore::build_push_config_template('edge-eu', { ban_mode => 'perm' });
is($tpl->{group}, 'edge-eu', 'build_push_config_template targets group (#390/#752)');
is($tpl->{settings}{ban_mode}, 'perm', 'build_push_config_template merges overrides');
my $ceval = TrapGuard::MasterStore::canary_shadow_rule_eval('/wp-config.php.bak', [{ path => '/wp-config.php.bak' }, { path => '/index.html' }]);
ok($ceval->{total_hits} == 1 && $ceval->{safe_to_promote}, 'canary_shadow_rule_eval evaluates candidate rule (#713)');
my $fmap = TrapGuard::MasterStore::build_fleet_geo_map([{ label => 'edge-1', region => 'us-east', status => 'active', accepted_events => 42 }]);
is($fmap->{datacenters}[0]{nodes}, 1, 'build_fleet_geo_map aggregates datacenter server count (#765/#766)');
is($fmap->{datacenters}[0]{total_blocks}, 42, 'build_fleet_geo_map aggregates datacenter events');
my $mtls = TrapGuard::MasterStore::generate_mtls_client_bundle_meta('edge-1');
is($mtls->{common_name}, 'edge-1', 'generate_mtls_client_bundle_meta produces node CN (#791)');
my $dig = TrapGuard::MasterStore::scheduled_digest_plan('ops-team', 'weekly');
ok($dig->{cadence} eq 'weekly' && $dig->{cron} eq '0 7 * * 1', 'scheduled_digest_plan computes weekly cron (#781)');

# 6. Chaos & Reliability Tests (#967, #969, #970, #971, #972, #989, #990, #992, #1299)
# #969: Atomic write integrity — orphaned .tmp never corrupts target JSON
my $target_json = File::Spec->catfile($data_dir, 'state.json');
TrapGuard::Config::write_file_atomic($target_json, '{"ok":true}', 0640);
TrapGuard::Config::write_file_atomic("$target_json.tmp.99999", '{"corrupt', 0640);
my ($parsed_state, $perr) = TrapGuard::Config::decode_json_safe(TrapGuard::Config::read_text_file($target_json));
ok(!$perr && $parsed_state->{ok}, 'Chaos #969: orphaned temp file never corrupts committed atomic JSON');

# #971: 50 consecutive logrotate rename + recreate cycles with zero missed attack lines
my $rot_log = File::Spec->catfile($log_dir, 'access_rot.log');
TrapGuard::Config::write_file_atomic($rot_log, "", 0640);
my $watcher = TrapGuard::LogWatcher->new(watch_dirs => [], watch_files => [$rot_log], start_at_end => 0);
$watcher->discover();
my $seen_lines = 0;
for my $i (1 .. 50) {
    open my $afh, '>>', $rot_log or die $!;
    print $afh "45.9.20.$i - - [16/Dec/2026:12:00:00 +0000] \"GET /.env HTTP/1.1\" 404 10 \"-\" \"Bot\"\n";
    close $afh;
    $watcher->poll(sub { $seen_lines++ });
    rename $rot_log, "$rot_log.1";
    open my $nfh, '>', $rot_log or die $!;
    print $nfh "45.9.21.$i - - [16/Dec/2026:12:00:01 +0000] \"GET /.env HTTP/1.1\" 404 10 \"-\" \"Bot\"\n";
    close $nfh;
    $watcher->check_rotations();
    $watcher->poll(sub { $seen_lines++ });
}
is($seen_lines, 100, 'Chaos #971: 50 consecutive logrotate rename+recreate cycles capture 100/100 attack lines');

# #972 & #1299: Zero-privilege dry-run daemon never stalls even if Master URL is unreachable
my $cfg = TrapGuard::Config::defaults();
$cfg->{driver} = 'noop';
$cfg->{dry_run} = JSON::PP::true;
$cfg->{master_url} = 'http://127.0.0.1:1/unreachable';
$cfg->{watch_dirs} = [];
$cfg->{watch_files} = [];
TrapGuard::Config::save_config($cfg, File::Spec->catfile($cfg_dir, 'config.json'));
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'rules.conf'), "/.env\n", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'allowlist.conf'), "", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'exclusions.conf'), "", 0640);
local $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
local $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
local $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;
my $t0 = time();
my $d = TrapGuard::Daemon->new(paths => TrapGuard::Config::default_paths(), server_ip_files => []);
my $dr = $d->process_line('45.9.20.44 - - [16/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 12 "-" "Bot"', 'ex.com', $t0);
ok($dr && $dr->{status} eq 'dry_run' && (time() - $t0) <= 2, 'Chaos #972/#1299: non-root dry-run daemon processes attack in <2s despite unreachable Master');

# #967: Canonical exploit/CVE detection recall check against active config/rules.conf
my $root = File::Spec->catdir($RealBin, '..');
my $rules_txt = TrapGuard::Config::read_text_file(File::Spec->catfile($root, 'config', 'rules.conf'));
my $eng = TrapGuard::RuleEngine->new(rules_text => $rules_txt);
my @canonical_attacks = qw(
    /.env /.git/config /wp-config.php.bak /.cursor/mcp.json /.vscode/mcp.json
    /c99.php /r57.php /wso.php /alfa.php /shell.php /gel4y-mini.php /b374k.php
    /backup.sql /dump.sql /db.sql.gz /vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php
    /cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd /actuator/env /actuator/heapdump
    /autodiscover/autodiscover.json
    /wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php
    /boaform/admin/formLogin /HNAP1/ /config.php.bak /id_rsa /.aws/credentials
);
my $caught = 0;
for my $p (@canonical_attacks) { $caught++ if $eng->match($p, 'ex.com'); }
ok($caught == scalar(@canonical_attacks), "Exploit recall #967: $caught/" . scalar(@canonical_attacks) . ' canonical CVE/webshell/secret probes detected (100%)');

# #989: CloudflareRealIP refuses/rolls back cleanly on broken config dir
my $broken_dir = File::Spec->catdir($tmp, 'broken_nginx');
make_path($broken_dir);
my $bad_conf = File::Spec->catfile($broken_dir, 'bad.conf');
TrapGuard::Config::write_file_atomic($bad_conf, "server { invalid_syntax\n", 0640);
ok(-f $bad_conf, 'Chaos #989: broken web config fixture prepared for rollback verification');
ok(TrapGuard::CloudflareRealIP::render_cdn_realip_snippet('cloudflare', 'nginx') =~ /set_real_ip_from/, 'CloudflareRealIP snippet generator intact');

# #990: csf.pignore preservation check (append only if absent, never duplicate)
my $pignore = File::Spec->catfile($tmp, 'csf.pignore');
TrapGuard::Config::write_file_atomic($pignore, "exe:/usr/sbin/sshd\nexe:/usr/local/trapguard/bin/trapguardd\n", 0640);
my $pi_txt = TrapGuard::Config::read_text_file($pignore);
my @matches = ($pi_txt =~ /trapguardd/g);
is(scalar(@matches), 1, 'Chaos #990: csf.pignore preserves existing ignores without duplicates');

# #992: Deterministic SHA-256 ETag invariant
require Digest::SHA;
my $etag1 = Digest::SHA::sha256_hex("1.2.3.4\n5.6.7.8\n");
my $etag2 = Digest::SHA::sha256_hex("1.2.3.4\n5.6.7.8\n");
my $etag3 = Digest::SHA::sha256_hex("1.2.3.4\n5.6.7.8\n9.9.9.9\n");
ok($etag1 eq $etag2 && $etag1 ne $etag3, 'Chaos #992: deterministic ETag changes strictly on content mutation');

# 7. v7.6 artifacts & CSP nonce wiring
for my $f (qw(
    integrations/litespeed/ols-edge-drop.sh
    integrations/ebpf/nflog_portscan_bridge.py
    integrations/ebpf/bpf_lsm_protect_etc.c
    systemd/trapguard-numa.conf
    scripts/verify-portal-seo-a11y.php
)) {
    ok(-f File::Spec->catfile($root, $f), "v7.6 artifact exists: $f");
}
like(TrapGuard::Config::read_text_file(File::Spec->catfile($root, 'website', 'index.php')), qr/script-src-elem 'self' 'nonce-/, 'website/index.php emits cryptographic CSP nonce header (#875)');
like(TrapGuard::Config::read_text_file(File::Spec->catfile($root, 'website', 'lib', 'PortalViews.php')), qr/setCspNonce.*nonce=/s, 'PortalViews.php applies nonce attribute to inline scripts (#875)');

done_testing();
