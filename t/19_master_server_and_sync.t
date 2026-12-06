#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use Time::HiRes qw(sleep time);
use IO::Socket::INET;
use HTTP::Tiny;
use JSON::PP ();
use Test::More;

use TrapGuard::Config ();
use TrapGuard::MasterStore ();
use TrapGuard::MasterClient ();

my $tmp         = tempdir(CLEANUP => 1);
my $master_data = File::Spec->catdir($tmp, 'master_data');
my $agent_data  = File::Spec->catdir($tmp, 'agent_data');
make_path($master_data, $agent_data);

# Pick free port
my $probe = IO::Socket::INET->new(Listen => 1, LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp');
my $port  = $probe->sockport;
close $probe;

my $master_bin = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-master');
system(qq{"$^X" "$master_bin" --host 127.0.0.1 --port $port --data-dir "$master_data" >/dev/null 2>&1 &});

my $http = HTTP::Tiny->new(timeout => 4);
my $base = "http://127.0.0.1:$port";

my $up = 0;
for (1 .. 50) {
    my $r = $http->get("$base/healthz");
    if ($r->{success}) { $up = 1; last; }
    sleep(0.1);
}
ok($up, 'trapguard-master started and answers /healthz');

my $admin_tok = TrapGuard::Config::read_text_file(File::Spec->catfile($master_data, 'admin_token'));
my $agent_key = TrapGuard::Config::read_text_file(File::Spec->catfile($master_data, 'agent_key'));
$admin_tok =~ s/\s+//g;
$agent_key =~ s/\s+//g;
ok(length($admin_tok) == 64 && length($agent_key) == 64 && $admin_tok ne $agent_key,
    'distinct 64-char admin_token and agent_key generated');

# 1. Privilege separation: Agent Key CANNOT open Admin Panel (/)!
my $r_sep = $http->get("$base/?token=$agent_key");
is($r_sep->{status}, 401, 'Agent Ingest Key is rejected from Admin Panel (401)');

my $r_noauth = $http->post("$base/api/v1/events", { content => '{}' });
is($r_noauth->{status}, 401, 'POST /api/v1/events rejects unauthenticated request');

# 2. Offline spool resilience: queue while pointing to dead port, then drain to live Master!
my $qfile = File::Spec->catfile($agent_data, 'master_queue.jsonl');
my $mc_offline = TrapGuard::MasterClient->new(
    config => {
        master_enabled     => 1,
        master_url         => 'http://127.0.0.1:1',
        master_api_key     => $agent_key,
        master_node_name   => 'cpanel-us-1',
        master_timeout_sec => 1,
    },
    queue_file => $qfile,
);

# Event on Day 1: 2026-11-30 22:15:00 UTC (epoch 1796076900 -> let's compute cleanly!)
my $day1_ts = 1764540900;    # 2025-11-30 22:15:00 UTC
my $day2_ts = 1764627300;    # 2025-12-01 22:15:00 UTC

ok($mc_offline->enqueue({
    ts         => $day1_ts,
    ip         => '185.220.101.44',
    action     => 'permanent',
    driver     => 'csf',
    domain     => 'shop.example.com',
    path       => '/.env.production',
    method     => 'GET',
    status     => 404,
    rule       => '.env.*',
    message    => 'Adding 185.220.101.44 to csf.deny',
    user_agent => 'artex-enrich/1.0',
}), 'enqueued Day 1 block from cpanel-us-1');

my ($ok_off, $sent_off) = $mc_offline->flush_sync();
ok(!$ok_off && $sent_off == 0, 'offline flush fails gracefully');
ok(-s $qfile > 0, 'queued event safely retained on disk while Master unreachable');

# Now point to live Master and flush + add second day & second server events!
my $mc1 = TrapGuard::MasterClient->new(
    config => {
        master_enabled     => 1,
        master_url         => $base,
        master_api_key     => $agent_key,
        master_node_name   => 'cpanel-us-1',
        master_timeout_sec => 4,
    },
    queue_file => $qfile,
);
my ($tok_ok, $tok_msg) = $mc1->test_connection();
ok($tok_ok, 'MasterClient::test_connection succeeds') or diag($tok_msg);

my ($ok_fl, $sent_fl, $fl_msg) = $mc1->flush_sync();
ok($ok_fl && $sent_fl == 1, 'offline queue drained cleanly once Master reachable') or diag($fl_msg);
is(-s $qfile, 0, 'queue file truncated after delivery');

# Second server (standalone nginx + imunify360) reports same IP on Day 2 + another IP with XSS payload!
my $qfile2 = File::Spec->catfile($agent_data, 'q2.jsonl');
my $mc2 = TrapGuard::MasterClient->new(
    config => {
        master_enabled     => 1,
        master_url         => $base,
        master_api_key     => $agent_key,
        master_node_name   => 'nginx-eu-2',
        master_timeout_sec => 4,
    },
    queue_file => $qfile2,
);
$mc2->enqueue({
    ts         => $day2_ts,
    ip         => '185.220.101.44',
    action     => 'permanent',
    driver     => 'imunify360',
    domain     => 'portal.example.org',
    path       => '/old/passwords.txt',
    method     => 'GET',
    status     => 404,
    rule       => 'passwords.txt',
    message    => 'added to Imunify360 drop list',
    user_agent => 'ffuf/2.1.0',
});
$mc2->enqueue({
    ts         => $day2_ts + 60,
    ip         => '203.0.113.77',
    action     => 'permanent',
    driver     => 'fail2ban',
    domain     => 'blog.example.net',
    path       => '/backup.zip?<script>alert(9)</script>',
    method     => 'GET',
    status     => 404,
    rule       => 'backup.zip',
    message    => 'banned in fail2ban',
    user_agent => 'Mozilla/5.0',
});
my ($ok_fl2, $sent_fl2) = $mc2->flush_sync();
ok($ok_fl2 && $sent_fl2 == 2, 'second server delivered 2 events');

# 3. Verify Master Blacklist API exports (.txt and .json)
my $r_txt = $http->get("$base/api/v1/blacklist.txt", { headers => { Authorization => "Bearer $agent_key" } });
is($r_txt->{status}, 200, 'blacklist.txt export returns 200');
like($r_txt->{content}, qr/185\.220\.101\.44/, 'blacklist.txt includes 185.220.101.44');
like($r_txt->{content}, qr/203\.0\.113\.77/,  'blacklist.txt includes 203.0.113.77');

# 4. Verify O(1) IP Lookup & Multi-Server, Multi-Day History API
my $r_lu = $http->get("$base/api/v1/lookup?ip=185.220.101.44", { headers => { Authorization => "Bearer $agent_key" } });
is($r_lu->{status}, 200, 'lookup API returns 200');
my $lu = JSON::PP->new->utf8->decode($r_lu->{content});
is($lu->{found}, 1, 'IP found in Master Store');
is($lu->{summary}{hit_count}, 2, 'aggregated 2 total hits across servers');
is_deeply([ sort @{$lu->{summary}{servers}} ], ['cpanel-us-1', 'nginx-eu-2'], 'recorded both reporting servers');
is_deeply([ sort @{$lu->{summary}{reasons}} ], ['.env.*', 'passwords.txt'],   'recorded both block reasons');
is(scalar(@{$lu->{history}}), 2, 'full chronological history has both events');

# 5. Verify Daily Logs API partitions by UTC date
my $r_d1 = $http->get("$base/api/v1/daily?date=2025-11-30", { headers => { Authorization => "Bearer $agent_key" } });
my $d1 = JSON::PP->new->utf8->decode($r_d1->{content});
is($d1->{count}, 1, '2025-11-30 daily log has exactly 1 event');
is($d1->{events}[0]{node}, 'cpanel-us-1', '2025-11-30 event came from cpanel-us-1');

my $r_d2 = $http->get("$base/api/v1/daily?date=2025-12-01", { headers => { Authorization => "Bearer $agent_key" } });
my $d2 = JSON::PP->new->utf8->decode($r_d2->{content});
is($d2->{count}, 2, '2025-12-01 daily log has exactly 2 events');

# 6. Verify Master Admin Panel HTML across all 4 tabs + XSS safety
for my $pair (
    ['blacklist', '185.220.101.44'],
    ['daily',     '2025-12-01'],
    ['lookup',    'IP Address Lookup'],
    ['fleet',     'cpanel-us-1'],
) {
    my ($tab, $expect) = @{$pair};
    my $r = $http->get("$base/?tab=$tab&token=$admin_tok");
    is($r->{status}, 200, "Master Admin Panel tab=$tab returns 200");
    like($r->{content}, qr/\Q$expect\E/, "Master tab=$tab renders expected content");
    unlike($r->{content}, qr/<script>alert\(9\)<\/script>/, "Master tab=$tab escapes Stored XSS payload");
}

# Lookup tab with specific IP shows full timeline & reasons
my $r_lu_ui = $http->get("$base/?tab=lookup&ip=185.220.101.44&token=$admin_tok");
like($r_lu_ui->{content}, qr/Complete Chronological Incident History/, 'Lookup tab displays timeline');
like($r_lu_ui->{content}, qr/cpanel-us-1.*nginx-eu-2|nginx-eu-2.*cpanel-us-1/s, 'Lookup tab shows all servers hit');
like($r_lu_ui->{content}, qr/\.env\.\*.*passwords\.txt|passwords\.txt.*\.env\.\*/s, 'Lookup tab shows all block reasons');

system("pkill -f 'trapguard-master --host 127.0.0.1 --port $port' >/dev/null 2>&1");
ok(1, 'stopped Master test server');

done_testing();
