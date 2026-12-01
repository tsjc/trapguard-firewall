#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use Test::More;

use_ok('TrapGuard::LogParser');

# 1. Standard Apache EA4 Combined Log
my $e1 = TrapGuard::LogParser::parse_line(
    '203.0.113.45 - - [01/Dec/2026:12:00:00 +0000] "GET /passwords.txt?a=1 HTTP/1.1" 404 162 "-" "curl/8.4.0"',
    '/etc/apache2/logs/domlogs/example.com-ssl_log',
);
ok(defined $e1, 'parses Apache EA4 combined log');
is($e1->{ip},         '203.0.113.45',      'IP extracted');
is($e1->{domain},     'example.com',       'domain inferred from -ssl_log');
is($e1->{method},     'GET',               'method extracted');
is($e1->{target},     '/passwords.txt?a=1','target extracted');
is($e1->{status},     404,                 'status extracted');
is($e1->{user_agent}, 'curl/8.4.0',        'user agent extracted');

# 2. Non-piped cPanel ea-nginx log (vhost:port prefix before IP)
my $e2 = TrapGuard::LogParser::parse_line(
    'shop.example.org:443 198.51.100.22 - - [01/Dec/2026:12:01:02 +0000] "HEAD /backup.zip HTTP/2.0" 404 0 "-" "Scanner/1.0"',
    '/var/log/nginx/domains/shop.example.org',
);
ok(defined $e2, 'parses ea-nginx vhost-prefixed log');
is($e2->{ip},     '198.51.100.22',    'IP extracted after vhost:port');
is($e2->{domain}, 'shop.example.org', 'domain extracted from vhost:port');
is($e2->{method}, 'HEAD',             'HEAD method parsed');
is($e2->{target}, '/backup.zip',      'target parsed');

# 3. IPv6 client on main access_log
my $e3 = TrapGuard::LogParser::parse_line(
    '2001:db8::99 - - [01/Dec/2026:12:02:00 +0000] "GET /.env HTTP/1.1" 403 199 "-" "python-requests/2.31"',
    '/etc/apache2/logs/access_log',
);
ok(defined $e3, 'parses IPv6 log entry');
is($e3->{ip},     '2001:db8::99',   'canonical IPv6');
is($e3->{domain}, 'server-default', 'main access_log maps to server-default');

# 4. IPv4-mapped IPv6 address
my $e4 = TrapGuard::LogParser::parse_line(
    '::ffff:203.0.113.77 - - [01/Dec/2026:12:02:00 +0000] "GET /backup.zip HTTP/1.1" 404 123 "-" "-"',
    '/etc/apache2/logs/domlogs/site.net',
);
is($e4->{ip},     '203.0.113.77', 'IPv4-mapped IPv6 unwrapped');
is($e4->{domain}, 'site.net',     'domain inferred from plain domlog');

# 5. Malformed / non-HTTP lines rejected gracefully
is(TrapGuard::LogParser::parse_line('not a valid log line', '/tmp/x'), undef, 'rejects garbage');
is(TrapGuard::LogParser::parse_line('203.0.113.1 - - [01/Dec/2026:12:00:00 +0000] "\x16\x03\x01" 400 0 "-" "-"', '/tmp/x'), undef, 'rejects TLS garbage on port 80');

done_testing();
