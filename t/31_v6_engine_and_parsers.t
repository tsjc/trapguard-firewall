#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use Test::More;
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);

use TrapGuard::Config ();
use TrapGuard::IP ();
use TrapGuard::RuleEngine ();
use TrapGuard::LogParser ();
use TrapGuard::LogWatcher ();
use TrapGuard::Honeypot ();

# ---------------------------------------------------------------------------
# 1. RuleEngine v6: TTL overrides, method/status scopes, @expires, metadata,
#    @test-match/@test-safe, drop-in rules.d, shadow categories, Unicode homoglyphs
# ---------------------------------------------------------------------------
my $tmp = tempdir(CLEANUP => 1);
my $rules_d = File::Spec->catdir($tmp, 'rules.d');
my $excl_d  = File::Spec->catdir($tmp, 'exclusions.d');
make_path($rules_d, $excl_d);

TrapGuard::Config::write_file_atomic(
    File::Spec->catfile($rules_d, '10_custom_pack.conf'),
    join("\n",
        "# \@section hotfixes | Temporary Hotfixes | on | Time-limited hotfix rules",
        "# \@expires 2020-01-01",
        "/already-expired-rule.php",
        "# \@expires 2099-12-31",
        "/still-active-cve.php  # cve=CVE-2026-99999 severity=critical mitre=T1190",
        "ttl=3600:ua:evilbot-temp",
        "method:POST:/api/legacy-upload",
        "status:404:/probe-only-404.php",
        "# \@section shadow_test | Shadow Category | on | Test shadow mode",
        "/shadow-probe.txt",
        "# \@end-section",
    ) . "\n",
    0640,
);
TrapGuard::Config::write_file_atomic(
    File::Spec->catfile($excl_d, '10_safe.conf'),
    "/exempt-via-dropin\n",
    0640,
);

my $eng = TrapGuard::RuleEngine->new(
    rules_text        => "/.env\n/exempt-via-dropin\n",
    rules_dir         => $rules_d,
    exclusions_dir    => $excl_d,
    shadow_categories => ['shadow_test'],
    domain_categories => { 'staging.example.com' => { disable => ['hotfixes'] } },
    ignore_paths      => ['/quick-ignore'],
    ignore_user_agents => ['InternalHealthProbe'],
);

is($eng->expired_count(), 1, 'expired @expires 2020-01-01 rule skipped automatically');
ok(!defined $eng->match('/already-expired-rule.php', 'example.com', 'Mozilla/5.0'), 'expired rule does not trigger');

my $m_cve = $eng->match('/still-active-cve.php', 'example.com', 'Mozilla/5.0');
ok(defined $m_cve, 'future @expires rule stays active');
is($m_cve->{cve}, 'CVE-2026-99999', 'inline cve metadata parsed');
is($m_cve->{severity}, 'critical', 'inline severity metadata parsed');
is($m_cve->{mitre}, 'T1190', 'inline mitre metadata parsed');

ok(!defined $eng->match('/still-active-cve.php', 'staging.example.com', 'Mozilla/5.0'), 'per-domain domain_categories disable override honored');

my $m_ttl = $eng->match('/', 'example.com', 'evilbot-temp/2.0');
ok(defined $m_ttl, 'ttl=3600:ua: rule matches');
is($m_ttl->{ttl}, 3600, 'per-rule TTL override attached to match');

ok(!defined $eng->match('/api/legacy-upload', 'example.com', 'Mozilla/5.0', 'GET', 200), 'method:POST rule ignores GET');
ok(defined $eng->match('/api/legacy-upload', 'example.com', 'Mozilla/5.0', 'POST', 200), 'method:POST rule matches POST');

ok(!defined $eng->match('/probe-only-404.php', 'example.com', 'Mozilla/5.0', 'GET', 200), 'status:404 rule ignores HTTP 200');
ok(defined $eng->match('/probe-only-404.php', 'example.com', 'Mozilla/5.0', 'GET', 404), 'status:404 rule matches HTTP 404');

my $m_sh = $eng->match('/shadow-probe.txt', 'example.com', 'Mozilla/5.0');
ok(defined $m_sh && $m_sh->{shadow}, 'shadow_categories flags match as shadow=1');

ok(!defined $eng->match('/exempt-via-dropin', 'example.com', 'Mozilla/5.0'), 'exclusions.d/*.conf drop-in honored');
ok(!defined $eng->match('/.env', 'example.com', 'InternalHealthProbe/1.0'), 'ignore_user_agents quick config honored');

# Unicode fullwidth slash / dot normalization
my ($u_norm, $u_base) = TrapGuard::RuleEngine::normalize_url_path("/\xef\xbc\x8eenv");
is($u_norm, '/.env', 'fullwidth dot UTF-8 homoglyph normalized to /.env');
my ($u_norm2) = TrapGuard::RuleEngine::normalize_url_path("\xef\xbc\x8fa\xef\xbc\x8f..\xef\xbc\x8f\xef\xbc\x8eenv");
is($u_norm2, '/.env', 'fullwidth slash + dot-segment traversal normalized to /.env');

# @test-match and @test-safe verification in audit_rules()
my $audit_ok = TrapGuard::RuleEngine::audit_rules("/trap.php\n# \@test-match /trap.php\n# \@test-safe /index.html\n", 1);
is(scalar(@{$audit_ok->{warnings}}), 0, '@test-match and @test-safe pass cleanly when accurate');
my $audit_bad = TrapGuard::RuleEngine::audit_rules("/trap.php\n# \@test-match /unmatched-url\n# \@test-safe /trap.php\n", 1);
cmp_ok(scalar(@{$audit_bad->{warnings}}), '>=', 2, 'failing @test-match and @test-safe produce audit warnings');
my $audit_short_ttl = TrapGuard::RuleEngine::audit_rules("ttl=3600:ua:abc\n", 1);
cmp_ok(scalar(@{$audit_short_ttl->{warnings}}), '>=', 1, 'audit_rules catches short ua: even behind ttl= modifier');

# Per-rule latency profiler
my $prof = $eng->profile_rules(undef, 10);
ok(ref($prof) eq 'ARRAY' && @{$prof} >= 1, 'profile_rules returns sorted latency profile');
ok(defined $prof->[0]{avg_us} && $prof->[0]{avg_us} >= 0, 'profile_rules reports avg_us');

# New opt-in rule categories in shipped config/rules.conf
my $shipped_txt = TrapGuard::Config::read_text_file(File::Spec->catfile($RealBin, '..', 'config', 'rules.conf'));
my $shipped_audit = TrapGuard::RuleEngine::audit_rules($shipped_txt, 1);
ok($shipped_audit->{valid} && @{$shipped_audit->{warnings}} == 0, 'shipped rules.conf passes v6 audit with 0 errors and 0 warnings');
my $eng_wp = TrapGuard::RuleEngine->new(rules_text => $shipped_txt, enabled_categories => ['wordpress_strict', 'iot_router_exploits', 'api_abuse', 'ai_infra_exposures', 'research_scanners', 'seo_crawlers_commercial']);
ok(defined $eng_wp->match('/xmlrpc.php', 'example.com', 'Mozilla/5.0'), 'opt-in wordpress_strict blocks /xmlrpc.php');
ok(defined $eng_wp->match('/HNAP1/', 'example.com', 'Mozilla/5.0'), 'opt-in iot_router_exploits blocks /HNAP1/');
ok(defined $eng_wp->match('/_profiler/open', 'example.com', 'Mozilla/5.0'), 'opt-in api_abuse blocks /_profiler/');
ok(defined $eng_wp->match('/api/tags', 'example.com', 'Mozilla/5.0'), 'opt-in ai_infra_exposures blocks Ollama /api/tags');
ok(defined $eng_wp->match('/', 'example.com', 'CensysInspect/1.1'), 'opt-in research_scanners blocks CensysInspect');
ok(defined $eng_wp->match('/', 'example.com', 'AhrefsBot/7.0'), 'opt-in seo_crawlers_commercial blocks AhrefsBot');

# ---------------------------------------------------------------------------
# 2. LogParser v6: HAProxy, IIS W3C, Kong/OpenResty JSON, custom_log_regex,
#    64 KiB truncation & control-byte sanitization
# ---------------------------------------------------------------------------
my $hap = TrapGuard::LogParser::parse_line(
    'Dec  6 12:00:01 lb01 haproxy[1234]: 198.51.100.44:54321 [06/Dec/2026:12:00:01.123] https_in web_be/srv1 0/0/1/2/3 404 162 - - ---- 1/1/0/0/0 0/0 "GET /.env HTTP/1.1"',
    '/var/log/haproxy.log',
);
ok($hap && $hap->{ip} eq '198.51.100.44' && $hap->{target} eq '/.env' && $hap->{status} == 404, 'HAProxy HTTP log line parsed natively');

my $iis = TrapGuard::LogParser::parse_line(
    '2026-12-06 12:00:05 10.0.0.5 GET /search.aspx id=1+UNION+SELECT+1 443 - 198.51.100.77 Mozilla/5.0+Test - 404 0 0 12',
    '/var/log/iis/u_ex261206.log',
);
ok($iis && $iis->{ip} eq '198.51.100.77' && $iis->{target} eq '/search.aspx?id=1+UNION+SELECT+1' && $iis->{status} == 404, 'IIS W3C Extended log line parsed natively');

my $kong = TrapGuard::LogParser::parse_line(
    '{"client_addr":"198.51.100.88","request":{"method":"GET","uri":"/.git/config"},"response":{"status":403},"host":"api.example.com"}',
    '/var/log/kong/access.json',
);
ok($kong && $kong->{ip} eq '198.51.100.88' && $kong->{status} == 403 && $kong->{target} eq '/.git/config', 'Kong/OpenResty JSON log line parsed natively');

my $cre = qr/\ACUSTOM\s+ip=(?<ip>\S+)\s+m=(?<method>[A-Z]+)\s+p=(?<target>\S+)\s+s=(?<status>\d{3})\s+d=(?<domain>\S+)/;
my $cust = TrapGuard::LogParser::parse_line('CUSTOM ip=198.51.100.99 m=POST p=/wp-login.php s=403 d=shop.example.com', undef, $cre);
ok($cust && $cust->{ip} eq '198.51.100.99' && $cust->{domain} eq 'shop.example.com' && $cust->{method} eq 'POST', 'custom_log_regex named captures parsed');

my $huge = '198.51.100.12 - - [06/Dec/2026:12:00:00 +0000] "GET /ok HTTP/1.1" 200 10 "-" "' . ('A' x 90000) . '"';
my $p_huge = TrapGuard::LogParser::parse_line($huge, 'example.com');
ok($p_huge && $p_huge->{ip} eq '198.51.100.12', 'oversized >64 KiB log line truncated safely without crashing');

# ---------------------------------------------------------------------------
# 3. LogWatcher v6: Persistent byte-offset checkpoints, self-watch guard, stats
# ---------------------------------------------------------------------------
my $log_dir = File::Spec->catdir($tmp, 'logs');
make_path($log_dir);
my $acc = File::Spec->catfile($log_dir, 'example.com.log');
my $off = File::Spec->catfile($tmp, 'offsets.json');
TrapGuard::Config::write_file_atomic($acc, "line1\nline2\n", 0644);

my $w1 = TrapGuard::LogWatcher->new(watch_files => [$acc], offsets_file => $off);
$w1->discover(seek_eof => 0);
my @seen1;
$w1->poll(sub { push @seen1, $_[0]; });
is(scalar(@seen1), 2, 'watcher 1 read initial 2 lines');
my $saved_n = $w1->save_offsets();
is($saved_n, 1, 'saved offset checkpoint for 1 file');
$w1->close_all();

# Append a 3rd line while daemon is "restarting"
TrapGuard::Config::append_line_locked($acc, "line3\n", 0644);

my $w2 = TrapGuard::LogWatcher->new(watch_files => [$acc], offsets_file => $off);
is($w2->load_offsets(), 1, 'watcher 2 loaded saved offset checkpoint');
$w2->discover(seek_eof => 1); # seek_eof overridden by matching inode checkpoint!
my @seen2;
$w2->poll(sub { push @seen2, $_[0]; });
is_deeply(\@seen2, ["line3\n"], 'resumed exact byte offset across restart without re-reading or missing lines');
my $ws = $w2->stats();
is($ws->{watched_files}, 1, 'watcher stats reports watched_files=1');
cmp_ok($ws->{last_poll_ts}, '>', 0, 'watcher stats exposes health heartbeat timestamp');
ok(TrapGuard::LogWatcher::should_skip_filename('trapguard.log'), 'self-watch recursion guard skips trapguard.log');
ok(TrapGuard::LogWatcher::should_skip_filename('blocks.jsonl'), 'self-watch recursion guard skips blocks.jsonl');
$w2->close_all();

# ---------------------------------------------------------------------------
# 4. IP.pm v6: allowlist.d, expiring entries, per-domain allowlist, CDN/webhook guard
# ---------------------------------------------------------------------------
my $al_file = File::Spec->catfile($tmp, 'allowlist.conf');
my $al_dir  = File::Spec->catdir($tmp, 'allowlist.d');
make_path($al_dir);
TrapGuard::Config::write_file_atomic($al_file, join("\n",
    "198.51.100.10  # contractor expires:2020-01-01",
    "198.51.100.11  # contractor expires:2099-12-31",
    "domain:b2b.example.com:198.51.100.20/32  # Partner API",
) . "\n", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($al_dir, '01_team.conf'), "198.51.100.30/32\n", 0640);

my $ipg = TrapGuard::IP->new(
    allowlist_file       => $al_file,
    allowlist_dir        => $al_dir,
    server_ip_files      => [],
    protect_cdn_webhooks => 1,
);
my ($p_exp) = $ipg->is_protected('198.51.100.10');
ok(!$p_exp, 'expired allowlist entry (expires:2020-01-01) is no longer protected');
my ($p_fut) = $ipg->is_protected('198.51.100.11');
ok($p_fut, 'future expiring allowlist entry (expires:2099-12-31) is protected');
my ($p_drop) = $ipg->is_protected('198.51.100.30');
ok($p_drop, 'allowlist.d/*.conf drop-in IP is protected');
my ($p_d_no) = $ipg->is_protected('198.51.100.20', 'other.example.com');
ok(!$p_d_no, 'per-domain allowlist does not match unrelated domain');
my ($p_d_yes, $p_d_rsn) = $ipg->is_protected('198.51.100.20', 'b2b.example.com');
ok($p_d_yes && $p_d_rsn eq 'domain_allowlist:b2b.example.com', 'per-domain allowlist protects matching domain');
my ($p_stripe, $p_s_rsn) = $ipg->is_protected('3.18.12.63');
ok($p_stripe && $p_s_rsn eq 'cdn_webhook', 'built-in Stripe/Fastly/GitHub/GCP CDN & webhook IP protected');
is(TrapGuard::IP::ipv6_prefix64('2001:db8:abcd:0012::44'), '2001:db8:abcd:12::/64', 'ipv6_prefix64 extracts canonical /64');
is(TrapGuard::IP::parse_ttl_spec('4h'), 14400, 'parse_ttl_spec parses 4h -> 14400s');

done_testing();
