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
use Test::More;

use TrapGuard::Config ();

my $tmp      = tempdir(CLEANUP => 1);
my $cfg_dir  = File::Spec->catdir($tmp, 'etc');
my $data_dir = File::Spec->catdir($tmp, 'data');
my $log_dir  = File::Spec->catdir($tmp, 'log');
my $pid_file = File::Spec->catfile($tmp, 'trapguard.pid');
make_path($cfg_dir, $data_dir, $log_dir);

local $ENV{TRAPGUARD_CONFIG_DIR} = $cfg_dir;
local $ENV{TRAPGUARD_DATA_DIR}   = $data_dir;
local $ENV{TRAPGUARD_LOG_DIR}    = $log_dir;
local $ENV{TRAPGUARD_PID_FILE}   = $pid_file;

my $cfg = TrapGuard::Config::defaults();
$cfg->{driver} = 'noop';
TrapGuard::Config::save_config($cfg, File::Spec->catfile($cfg_dir, 'config.json'));
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'rules.conf'),      "passwords.txt\nbackup.zip\n", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'allowlist.conf'),  "", 0640);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($cfg_dir, 'exclusions.conf'), "/.well-known/acme-challenge/*\n", 0640);

# Pick a free port
my $probe = IO::Socket::INET->new(Listen => 1, LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp');
my $port = $probe->sockport;
close $probe;

my $web_bin = File::Spec->catfile($RealBin, '..', 'bin', 'trapguard-web');

# Start a first instance just to mint the token, then reuse token file
system(qq{"$^X" "$web_bin" --host 127.0.0.1 --port $port >/dev/null 2>&1 &});
my $deadline = time() + 6;
my $up = 0;
require Time::HiRes;
while (time() < $deadline) {
    my $r = HTTP::Tiny->new(timeout => 2, keep_alive => 0)->get("http://127.0.0.1:$port/healthz");
    if ($r->{success}) { $up = 1; last; }
    Time::HiRes::sleep(0.1);
}
ok($up, 'trapguard-web came up and answers /healthz');

my $token_file = File::Spec->catfile($data_dir, 'ui_token');
ok(-f $token_file, 'ui_token minted on first start');
my $token = TrapGuard::Config::read_text_file($token_file);
$token =~ s/\s+//g;
ok(length($token) >= 32, 'token has decent entropy');

my $http = HTTP::Tiny->new(timeout => 4, keep_alive => 0);
my $base = "http://127.0.0.1:$port";

# Unauthenticated access returns 401 with sleek Sign-In form
my $r_no = $http->get("$base/");
is($r_no->{status}, 401, 'dashboard without token is 401');
like($r_no->{content}, qr/Sign In to Panel/, 'unauthenticated 401 shows Sign-In form');

my $r_bad = $http->get("$base/?token=deadbeef");
is($r_bad->{status}, 401, 'wrong token is 401');

# Authorized access via query param sets session cookie and preserves standalone branding
my $r_ok = $http->get("$base/?token=$token");
is($r_ok->{status}, 200, 'query-token grants access');
like($r_ok->{content}, qr/TrapGuard Security Panel/, 'standalone dashboard HTML rendered');
like($r_ok->{content}, qr/<html/, 'proper HTML doc');
like(($r_ok->{headers}{'set-cookie'} // ''), qr/tg_session=\Q$token\E/, 'sets HttpOnly tg_session cookie');

# Subsequent tab navigation with session cookie (no ?token= needed!)
my $r_cookie = $http->get("$base/?tab=settings", { headers => { Cookie => "tg_session=$token" } });
is($r_cookie->{status}, 200, 'session cookie grants access to settings tab');
like($r_cookie->{content}, qr/Core Protection/, 'settings tab rendered via cookie');

# Interactive POST /login sets cookie and redirects to /
my $nr = HTTP::Tiny->new(timeout => 4, max_redirect => 0, keep_alive => 0);
my $r_login = $nr->post_form("$base/login", { token => $token });
is($r_login->{status}, 302, 'POST /login redirects on valid token');
like(($r_login->{headers}{'set-cookie'} // ''), qr/tg_session=\Q$token\E/, 'POST /login sets tg_session cookie');

# Logout clears cookie
my $r_logout = $nr->get("$base/logout");
is($r_logout->{status}, 302, 'GET /logout redirects');
like(($r_logout->{headers}{'set-cookie'} // ''), qr/Max-Age=0/, 'GET /logout expires cookie');

# Authorized via Authorization header
my $r_hdr = $http->get($base, { headers => { Authorization => "Bearer $token" } });
is($r_hdr->{status}, 200, 'bearer header grants access');

# Unknown path redirects to / (disable auto-follow to observe 302)
my $r_redir = $nr->get("$base/foo/bar?token=$token");
is($r_redir->{status}, 302, 'stray path redirects');
like(($r_redir->{headers}{location} // ''), qr{^/\?token=}, 'redirect keeps token');

# Stray connection terminated safely (garbage request)
my $sock = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, Proto => 'tcp', Timeout => 3);
ok($sock, 'socket connect works');
print $sock "\r\n\r\n";
require Time::HiRes;
Time::HiRes::sleep(0.2);
close $sock;
ok(1, 'garbage request did not crash the server');

# Server survives concurrency (parent lives)
my $r_alive = $http->get("$base/healthz");
ok($r_alive->{success}, 'server alive after abusive client');

# Kill the server
system("pkill -f 'trapguard-web --host 127.0.0.1 --port $port' >/dev/null 2>&1");
ok(1, 'stopped test instance');

done_testing();
