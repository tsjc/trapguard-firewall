#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Spec ();
use Test::More;

use_ok('TrapGuard::RuleEngine');

# 1. URL Normalization & Evasion Resistance
my ($p, $b);
($p, $b) = TrapGuard::RuleEngine::normalize_url_path('/passwords.txt?v=1&x=2');
is($p, '/passwords.txt', 'strips query string');
is($b, 'passwords.txt',  'extracts basename');

($p, $b) = TrapGuard::RuleEngine::normalize_url_path('///sub/./dir/../passwords.txt');
is($p, '/sub/passwords.txt', 'collapses slashes and resolves dot segments');
is($b, 'passwords.txt',      'basename after normalization');

($p, $b) = TrapGuard::RuleEngine::normalize_url_path('/%70asswords.txt');
is($p, '/passwords.txt', 'single percent-decodes');

($p, $b) = TrapGuard::RuleEngine::normalize_url_path('/%2570asswords.txt');
is($p, '/passwords.txt', 'double percent-decodes');

($p, $b) = TrapGuard::RuleEngine::normalize_url_path('http://example.com/old/backup.zip#frag');
is($p, '/old/backup.zip', 'handles absolute URI and fragment');
is($b, 'backup.zip',      'basename from absolute URI');

($p, $b) = TrapGuard::RuleEngine::normalize_url_path('/sub\\backup.zip%00');
is($p, '/sub/backup.zip', 'normalizes backslashes and strips null bytes');

# 2. Default Shipped Rules & Exclusions Verification
my $rules_file = File::Spec->catfile($RealBin, '..', 'config', 'rules.conf');
my $excl_file  = File::Spec->catfile($RealBin, '..', 'config', 'exclusions.conf');

my $engine = TrapGuard::RuleEngine->new(
    rules_file      => $rules_file,
    exclusions_file => $excl_file,
);
is_deeply($engine->errors(), [], 'default rules.conf and exclusions.conf compile cleanly');
ok($engine->rule_count() > 20, 'loaded curated trap rules');

# Must match traps
for my $attack (
    '/passwords.txt',
    '/PASSWORDS.TXT',
    '/admin/passwords.txt?dl=1',
    '/%70asswords.txt',
    '/backup.zip',
    '/site/old/backup.zip',
    '/.env',
    '/app/.env.production',
    '/wp-config.php.bak',
    '/dumps/prod_2026.sql.gz',
    '/.git/config',
    '/.git/HEAD',
    '/blog/.git/config',
    '/.svn/entries',
    '/.aws/credentials',
) {
    my $m = $engine->match($attack, 'example.com');
    ok(defined $m, "matches attack probe: $attack");
}

# Must NOT match benign URLs
for my $benign (
    '/',
    '/index.php',
    '/wp-login.php',
    '/assets/app.js',
    '/downloads/manual.zip',
    '/blog/how-to-manage-passwords-safely',
    '/my-passwords.txt.html',
    '/.well-known/acme-challenge/passwords.txt',
    '/.well-known/pki-validation/backup.zip',
    '/cgi-sys/suspendedpage.cgi',
) {
    my $m = $engine->match($benign, 'example.com');
    ok(!defined $m, "does NOT match benign/excluded path: $benign");
}

# 3. Custom rules: exact, prefix, glob, regex, domain exclusions
my $custom = TrapGuard::RuleEngine->new(
    rules_text => join("\n",
        'passwords.txt',
        '/exact/only.txt',
        '/secretdir/',
        'backup-*.tar.gz',
        'regex:^/admin_dump_\d+\.sql$',
    ),
    exclusions_text => join("\n",
        'domain:trusted.example.com:/downloads/passwords.txt',
        'domain:staging.example.com:*',
    ),
);

ok( defined $custom->match('/exact/only.txt', 'a.com'),     'exact path matches');
ok(!defined $custom->match('/sub/exact/only.txt', 'a.com'), 'exact path does not match nested');
ok( defined $custom->match('/secretdir/a/b', 'a.com'),      'prefix matches nested file');
ok( defined $custom->match('/secretdir', 'a.com'),          'prefix matches directory itself');
ok( defined $custom->match('/x/backup-2026.tar.gz', 'a.com'), 'basename glob matches');
ok( defined $custom->match('/admin_dump_42.sql', 'a.com'),  'regex rule matches');
ok(!defined $custom->match('/admin_dump_abc.sql', 'a.com'), 'regex rule rejects non-match');

# Domain-specific exclusions
ok(!defined $custom->match('/downloads/passwords.txt', 'trusted.example.com'), 'domain+path exclusion works');
ok( defined $custom->match('/downloads/passwords.txt', 'other.example.com'),   'domain exclusion does not leak to other domains');
ok(!defined $custom->match('/passwords.txt', 'staging.example.com'),           'wildcard domain exclusion works');

# 4. Security: reject embedded Perl code in regexes & invalid syntax
my ($ok, $errs) = TrapGuard::RuleEngine::validate_rules_text('regex:(?{ system("id") })');
ok(!$ok, 'rejects (?{...}) code injection in regex');
like($errs->[0], qr/forbidden/i, 'clear error for embedded Perl code');

($ok, $errs) = TrapGuard::RuleEngine::validate_rules_text('regex:[unclosed');
ok(!$ok, 'rejects broken regex syntax');

($ok, $errs) = TrapGuard::RuleEngine::validate_rules_text('ua:regex:(?{ evil() })');
ok(!$ok, 'rejects code injection in ua:regex rules');

# 5. User-Agent rules (ARTEX + scanner fleet)
my $ua_engine = TrapGuard::RuleEngine->new(rules_text => join("\n",
    'ua:artex',
    'ua:norma/',
    'ua:nuclei',
    'ua:sqlmap',
    'ua:regex:^python-requests/',
));

for my $ua (
    'artex-enrich/1.0',
    'norma/1.0',
    'Nuclei - Open-source project (github.com/projectdiscovery/nuclei)',
    'sqlmap/1.8#stable (https://sqlmap.org)',
) {
    my $m = $ua_engine->match('/', 'a.com', $ua);
    ok(defined $m, "scanner UA matched at hit time: $ua");
}

my $human = $ua_engine->match('/', 'a.com', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36');
ok(!defined $human, 'genuine browser UA does not match');

my $req_bot = $ua_engine->match('/', 'a.com', 'python-requests/2.31.0');
ok(defined $req_bot, 'ua:regex rules match (python-requests enabled explicitly)');

# UA rules must NOT fire when no UA at all
ok(!defined $ua_engine->match('/anything', 'a.com', ''), 'empty UA never trips UA rules');

# 6. Query-string exploit rules
my $q_engine = TrapGuard::RuleEngine->new(rules_text => join("\n",
    'query:regex:(?:\\.\\./){2,}',
    'query:regex:/etc/passwd',
    'query:regex:union(?:\\s|\\+|%20){1,3}(?:all(?:\\s|\\+|%20){1,3})?select',
));

# Percent-encoded traversal decodes before matching
ok(defined $q_engine->match('/download?file=..%2F..%2F..%2Fetc%2Fpasswd', 'a.com'), 'encoded traversal query matches');
ok(defined $q_engine->match('/download?file=../../../etc/passwd', 'a.com'), 'plaintext traversal matches');
ok(defined $q_engine->match('/products?id=1 UNION SELECT password FROM users', 'a.com'), 'SQLi union select matches');
ok(defined $q_engine->match('/products?id=1%20UNION%20SELECT%20password', 'a.com'), 'encoded SQLi matches');
ok(!defined $q_engine->match('/search?q=my+great+union+jack+poster', 'a.com'), 'benign query without SELECT does not match');
ok(!defined $q_engine->match('/shop?item=2&color=blue', 'a.com'), 'ordinary shopping query passes');
ok(!defined $q_engine->match('/plain-page', 'a.com'), 'no query string: query rules never fire');

done_testing();
