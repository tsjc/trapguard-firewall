#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use JSON::PP ();
use lib 'lib';

use TrapGuard::Privacy;
use TrapGuard::RuleEngine;
use TrapGuard::Config;
use TrapGuard::LogParser;
use TrapGuard::MasterStore;
use TrapGuard::PortalUI;

# 1. Enhanced privacy redaction: API keys, JWTs, cPanel sessions, %7e/%40, internal hostnames
is(TrapGuard::Privacy::sanitize_public_path('/api?key=AKIAIOSFODNN7EXAMPLE'),
    '/api?key=[redacted-secret]', 'redacts AWS access key in query');
is(TrapGuard::Privacy::sanitize_public_path('/hook?tok=ghp_1234567890abcdefghij123456'),
    '/hook?tok=[redacted-secret]', 'redacts GitHub PAT in query');
is(TrapGuard::Privacy::sanitize_public_path('/cpsess1234567890/frontend/jupiter/index.html'),
    '/[redacted-session]/frontend/jupiter/index.html', 'redacts cPanel session token');
is(TrapGuard::Privacy::sanitize_public_path('/%7Earabranc/.env'),
    '/~[redacted-user]/.env', 'redacts percent-encoded tilde username');
is(TrapGuard::Privacy::sanitize_public_path('/reset/alice%40ashgroveventures.net'),
    '/reset/[redacted-email]', 'redacts percent-encoded email');
is(TrapGuard::Privacy::sanitize_public_path('/db.corp.internal.sql'),
    '/[redacted-site].sql', 'redacts internal corporate hostname');
is(TrapGuard::Privacy::sanitize_public_path('/?url=http://metadata.google.internal/computeMetadata/v1/'),
    '/?url=http://[redacted-site]/computeMetadata/v1/', 'scheme URL redacts host');

# 2. All 711 rules in config/rules.conf pass strict validation & zero-FP audit
my $rules_txt = TrapGuard::Config::read_text_file('config/rules.conf');
my ($vok, $verrs, $vcnt) = TrapGuard::RuleEngine::validate_rules_text($rules_txt, 1);
ok($vok && $vcnt >= 700 && !@{$verrs}, "config/rules.conf validates cleanly ($vcnt rules)");
my $aud = TrapGuard::RuleEngine::audit_rules($rules_txt);
is(scalar(@{$aud->{errors}}),   0, 'audit_rules reports 0 errors');
is(scalar(@{$aud->{warnings}}), 0, 'audit_rules reports 0 warnings');

# 3. Verify new 2026 rules actually match target probes
my $eng = TrapGuard::RuleEngine->new(rules_file => 'config/rules.conf', case_insensitive => 1);
ok($eng->match('/.claude/credentials.json', 'x.com', 'curl/8'), 'blocks /.claude/credentials.json');
ok($eng->match('/.cursor/mcp.json',         'x.com', 'curl/8'), 'blocks /.cursor/mcp.json');
ok($eng->match('/rclone.conf',              'x.com', 'curl/8'), 'blocks /rclone.conf');
ok($eng->match('/remote/fgt_lang',          'x.com', 'curl/8'), 'blocks Fortinet /remote/fgt_lang');
ok($eng->match('/ssl-vpn/hipreport.esp',    'x.com', 'curl/8'), 'blocks PAN-OS /ssl-vpn/hipreport.esp');
ok($eng->match('/geoserver/wfs',            'x.com', 'curl/8'), 'blocks GeoServer /geoserver/wfs');
ok($eng->match('/search?q=${7*7}',          'x.com', 'curl/8'), 'blocks SSTI query probe');
ok($eng->match('/search?q=;whoami',         'x.com', 'curl/8'), 'blocks CMDi query probe');
ok($eng->match('/',                         'x.com', 'strix/1.0'), 'blocks strix scanner UA');
ok($eng->match('/',                         'x.com', 'afrog/3.0'), 'blocks afrog scanner UA');
ok(!$eng->match('/about-us',                'x.com', 'Mozilla/5.0'), 'does not block normal visitor');

# 4. LogParser supports Traefik ClientAddr & Envoy downstream_remote_address
my $tr = TrapGuard::LogParser::parse_line('{"ClientAddr":"203.0.113.55:54321","RequestMethod":"GET","RequestPath":"/.env","DownstreamStatus":404}');
ok(defined $tr && $tr->{ip} eq '203.0.113.55' && $tr->{target} eq '/.env', 'parses Traefik ClientAddr with port');
my $ev = TrapGuard::LogParser::parse_line('{"downstream_remote_address":"[2001:db8::99]:44321","method":"GET","uri":"/rclone.conf","status":404}');
ok(defined $ev && $ev->{ip} eq '2001:db8::99' && $ev->{target} eq '/rclone.conf', 'parses Envoy bracketed IPv6 downstream_remote_address');

# 5. MasterStore::lookup_ip + PortalUI::render_ip_page survive history-only IP (null summary bug fix)
my $tmp = tempdir(CLEANUP => 1);
my $ms  = TrapGuard::MasterStore->new(data_dir => $tmp);
my $ip_dir = File::Spec->catdir($tmp, 'ip_history', '19');
make_path($ip_dir);
my $ipf = File::Spec->catfile($ip_dir, '198.51.100.42.jsonl');
TrapGuard::Config::write_file_atomic($ipf, JSON::PP->new->utf8->encode({
    ts => 1764840000, iso_time => '2026-12-04T09:20:00Z', day => '2026-12-04',
    ip => '198.51.100.42', platform => 'Standalone Linux (NGINX)', action => 'permanent',
    driver => 'nftables', method => 'GET', path => '/ashgroveventures.net.sql', status => 404,
    rule => '*.sql', user_agent => 'Mozilla/5.0',
}) . "\n", 0640);

my $lu = $ms->lookup_ip('198.51.100.42');
ok($lu->{valid} && $lu->{found} && ref($lu->{summary}) eq 'HASH', 'lookup_ip synthesizes safe summary for history-only IP');
is($lu->{summary}{last_path}, '/[redacted-site].sql', 'synthesized summary redacts site name');

my $html = TrapGuard::PortalUI::render_ip_page(store => $ms, ip => '198.51.100.42', site_name => 'TrapGuard Test');
like($html, qr/198\.51\.100\.42/, 'PortalUI::render_ip_page renders history-only IP without crashing');
unlike($html, qr/ashgroveventures/i, 'PortalUI::render_ip_page hides site name in synthesized dossier');

# 6. CLI privacy-test command works cleanly
my $cli_out = `$^X -Ilib bin/trapguard-ctl privacy-test '/ashgroveventures.net.sql' --json 2>&1`;
is($?, 0, 'trapguard-ctl privacy-test exits 0');
my $cli_j = eval { JSON::PP->new->utf8->decode($cli_out) };
is(ref($cli_j) eq 'HASH' ? $cli_j->{sanitized} : '', '/[redacted-site].sql', 'trapguard-ctl privacy-test returns redacted path');

done_testing();
