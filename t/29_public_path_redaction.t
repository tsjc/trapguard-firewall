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
use TrapGuard::MasterStore;
use TrapGuard::MasterClient;
use TrapGuard::Daemon;
use TrapGuard::Config;

my @cases = (
    ['/ashgroveventures.net.sql', undef, '/[redacted-site].sql'],
    ['/starlingdubai.com.sql', undef, '/[redacted-site].sql'],
    ['/blockchain.wiki.sql', undef, '/[redacted-site].sql'],
    ['/www.example.co.uk.tar.gz', undef, '/[redacted-site].tar.gz'],
    ['/sub.client.ae.sql.gz', undef, '/[redacted-site].sql.gz'],
    ['/backup-ashgroveventures.net.zip', undef, '/[redacted-site].zip'],
    ['/backup_ashgroveventures.net.zip', undef, '/backup_[redacted-site].zip'],
    ['/throwaway.io.sql', undef, '/[redacted-site].sql'],
    ['/startup.ai.zip', undef, '/[redacted-site].zip'],
    ['/brand.dev.tar.gz', undef, '/[redacted-site].tar.gz'],
    ['/dubai.properties.sql', undef, '/[redacted-site].sql'],
    ['/ip.ifconfig.dpdns.org:443', undef, '/[redacted-site]:443'],
    ['/sites/example.com/settings.php', undef, '/sites/[redacted-site]/settings.php'],
    ['/var/www/vhosts/myclient.ae/httpdocs/.env', undef, '/var/www/vhosts/[redacted-site]/httpdocs/.env'],
    ['/var/www/ashgroveventures/.env', undef, '/var/www/[redacted-site]/.env'],
    ['/?file=../../../../var/www/html/.env', undef, '/?file=../../../../var/www/html/.env'],
    ['https://alice:s3cret@client.com/admin', undef, 'https://[redacted-user]@[redacted-site]/admin'],
    ['/?url=https://client.com/api', undef, '/?url=https://[redacted-site]/api'],
    ['/?url=http://169.254.169.254/latest/meta-data/', undef, '/?url=http://169.254.169.254/latest/meta-data/'],
    ['/ashgroveventures.sql', undef, '/[redacted-site].sql'],
    ['/starlingdubai_backup.zip', undef, '/[redacted-site].zip'],
    ['/arabranc.tar.gz', undef, '/[redacted-site].tar.gz'],
    ['/cpmove-arabranc.tar.gz', undef, '/cpmove-[redacted-user].tar.gz'],
    ['/backup-12.04.2026_10-00-00_arabranc.tar.gz', undef, '/backup-12.04.2026_10-00-00_[redacted-user].tar.gz'],
    ['/cpanel-trent.zip', undef, '/cpanel-[redacted-user].zip'],
    ['/wp-content/backups/a52palm_2026.sql.gz', undef, '/wp-content/backups/[redacted-site].sql.gz'],
    ['/dump.sql', undef, '/dump.sql'],
    ['/backup.7z', undef, '/backup.7z'],
    ['/backup.sql.gz', undef, '/backup.sql.gz'],
    ['/wp-content/mysql.sql', undef, '/wp-content/mysql.sql'],
    ['/site.zip', undef, '/site.zip'],
    ['/www.zip', undef, '/www.zip'],
    ['/web.zip', undef, '/web.zip'],
    ['/public_html.tar.gz', undef, '/public_html.tar.gz'],
    ['/rockyou.txt.gz', undef, '/rockyou.txt.gz'],
    ['/db_backup_2026.sql', undef, '/db_backup_2026.sql'],
    ['/~arabranc/wp-login.php', undef, '/~[redacted-user]/wp-login.php'],
    ['/~a52palm/.env', undef, '/~[redacted-user]/.env'],
    ['/~/.aws/credentials', undef, '/~/.aws/credentials'],
    ['/~/.aws/cli/cache', undef, '/~/.aws/cli/cache'],
    ['/home/arabranc/public_html/.env', undef, '/home/[redacted-user]/public_html/.env'],
    ['/home2/a52palm/.ssh/id_rsa', undef, '/home2/[redacted-user]/.ssh/id_rsa'],
    ['/Users/trent/.aws/credentials', undef, '/Users/[redacted-user]/.aws/credentials'],
    ['/home/ec2-user/.aws/credentials', undef, '/home/ec2-user/.aws/credentials'],
    ['/home/*/.aws/credentials', undef, '/home/*/.aws/credentials'],
    ['/author/trentchallis/', undef, '/author/[redacted-user]/'],
    ['/users/jdoe/settings', undef, '/users/[redacted-user]/settings'],
    ['/cpanel/arabranc', undef, '/cpanel/[redacted-user]'],
    ['/user/login', undef, '/user/login'],
    ['/users/sign_in', undef, '/users/sign_in'],
    ['/account/login', undef, '/account/login'],
    ['/author/1', undef, '/author/1'],
    ['/reset?email=trent@ashgroveventures.net', undef, '/reset?email=[redacted-email]'],
    ['/wp-login.php?username=trentchallis', undef, '/wp-login.php?username=[redacted-user]'],
    ['/?author_name=jdoe', undef, '/?author_name=[redacted-user]'],
    ['/?author=1', undef, '/?author=1'],
    ['/?domain=ashgroveventures.net', undef, '/?domain=[redacted-site]'],
    ['/?site=starlingdubai', undef, '/?site=[redacted-site]'],
    ['/?user=admin', undef, '/?user=admin'],
    ['/?file=../../../../home/arabranc/public_html/.env', undef, '/?file=../../../../home/[redacted-user]/public_html/.env'],
    ['/almasaman/wp-login.php', 'almasaman.com', '/[redacted-site]/wp-login.php'],
    ['/wp-content/uploads/2026/06/almas-logo-1024-2.png', 'almasaman.com', '/wp-content/uploads/2026/06/[redacted-site]-logo-1024-2.png'],
    ['/ashgroveventures/config.php', 'ashgroveventures.throwaway.io', '/[redacted-site]/config.php'],
    ['/server', 'servercabin.com', '/server'],
    ['/.env', undef, '/.env'],
    ['/dev/.env.dev', undef, '/dev/.env.dev'],
    ['/.git/config', undef, '/.git/config'],
    ['/_profiler/phpinfo', undef, '/_profiler/phpinfo'],
    ['/phpinfo.php.bak', undef, '/phpinfo.php.bak'],
    ['/id_rsa.pub', undef, '/id_rsa.pub'],
    ['/sonar-project.properties.bak', undef, '/sonar-project.properties.bak'],
    ['/Telerik.Web.UI.WebResource.axd', undef, '/Telerik.Web.UI.WebResource.axd'],
    ['/download/resources/jira.webresources:color-picker-popup/images/..::..::..::..::..::META-INF::maven::com.atlassian.jira::atlassian-jira-webapp::pom.properties', undef,
     '/download/resources/jira.webresources:color-picker-popup/images/..::..::..::..::..::META-INF::maven::com.atlassian.jira::atlassian-jira-webapp::pom.properties'],
    ['/ecp/Current/exporttool/microsoft.exchange.ediscovery.exporttool.application', undef,
     '/ecp/Current/exporttool/microsoft.exchange.ediscovery.exporttool.application'],
    ['/appsettings.Production.json', undef, '/appsettings.Production.json'],
    ['/login.php?tgdecoy_abc123=1', undef, '/login.php?[decoy-login-trap]=1'],
);

for my $c (@cases) {
    my ($in, $dom, $exp) = @$c;
    my $got = TrapGuard::MasterStore::sanitize_public_path($in, $dom);
    is($got, $exp, "sanitize_public_path($in" . (defined $dom ? ", $dom" : "") . ")");
}

my $dedup = TrapGuard::MasterStore::sanitize_public_paths(
    ['/ashgroveventures.net.sql', '/starlingdubai.com.sql', '/.env'],
    'ashgroveventures.throwaway.io'
);
is_deeply($dedup, ['/[redacted-site].sql', '/.env'], 'sanitize_public_paths deduplicates redacted paths');

# Username extraction from log file paths
is(TrapGuard::Privacy::extract_username_from_log_path('/etc/apache2/logs/domlogs/ashgrove/ashgroveventures.net-ssl_log'),
    'ashgrove', 'extracts cPanel username from domlogs path');
is(TrapGuard::Privacy::extract_username_from_log_path('/home/a52palm/logs/access_log'),
    'a52palm', 'extracts username from /home/<user>/ path');
is(TrapGuard::Privacy::extract_username_from_log_path('/var/log/nginx/access.log'),
    '', 'returns empty for system nginx log path');
is(TrapGuard::Privacy::extract_username_from_log_path('/etc/apache2/logs/domlogs/root/example.com'),
    '', 'skips generic root username');

# Context username redaction in path
is(TrapGuard::Privacy::sanitize_public_path('/arabranc/wp-login.php', 'arabianranchesmaintenance.com', 'arabranc'),
    '/[redacted-user]/wp-login.php', 'redacts known cPanel username in path');

# Sanitize Apache/NGINX Combined log excerpt (strips vhost, remote_user, Referer, site/user in path)
my $raw_apache = 'ashgroveventures.net:443 192.42.116.113 - ashgrove [04/Dec/2026:09:45:18 +0000] "GET /ashgroveventures.net.sql HTTP/1.1" 404 162 "https://ashgroveventures.net/wp-admin/" "Mozilla/5.0"';
my $clean_apache = TrapGuard::Privacy::sanitize_log_excerpt($raw_apache, 'ashgroveventures.net', 'ashgrove');
unlike($clean_apache, qr/ashgrove/i, 'sanitized Apache excerpt contains no domain or username');
like($clean_apache, qr/\A192\.42\.116\.113 - - \[04\/Dec\/2026:09:45:18 \+0000\] "GET \/\[redacted-site\]\.sql HTTP\/1\.1" 404 162 "-" "Mozilla\/5\.0"\z/,
    'sanitized Apache excerpt preserves IP, method, sanitized path, status, UA');

# Sanitize JSON access log excerpt (drops host, remote_user, referer, cookies; sanitizes uri)
my $raw_json = JSON::PP->new->utf8(0)->encode({
    remote_addr  => '192.42.116.113',
    host         => 'starlingdubai.com',
    remote_user  => 'starling',
    request_method => 'GET',
    request_uri  => '/starlingdubai.com.sql',
    http_referer => 'https://starlingdubai.com/login',
    status       => 404,
});
my $clean_json = TrapGuard::Privacy::sanitize_log_excerpt($raw_json, 'starlingdubai.com', 'starling');
unlike($clean_json, qr/starling/i, 'sanitized JSON excerpt contains no domain or username');
my $parsed_json = JSON::PP->new->utf8(0)->decode($clean_json);
is($parsed_json->{request_uri}, '/[redacted-site].sql', 'sanitized JSON excerpt redacts request_uri');
ok(!exists $parsed_json->{host} && !exists $parsed_json->{remote_user} && !exists $parsed_json->{http_referer},
    'sanitized JSON excerpt omits host, remote_user, and http_referer');

# Outbound firewall message sanitization
my $clean_msg = TrapGuard::Privacy::sanitize_outbound_message(
    'Adding 192.42.116.113 to csf.deny (TrapGuard: /ashgroveventures.net.sql on ashgroveventures.net (rule:*.sql))',
    'ashgroveventures.net', 'ashgrove'
);
unlike($clean_msg, qr/ashgrove/i, 'outbound message omits domain and username');

# End-to-end client software test: Daemon -> MasterClient queue omits domain & usernames AND passes Master evidence check
my $tmp        = tempdir(CLEANUP => 1);
my $etc_dir    = File::Spec->catdir($tmp, 'etc');
my $data_dir   = File::Spec->catdir($tmp, 'data');
my $log_dir    = File::Spec->catdir($tmp, 'log');
my $domlog_dir = File::Spec->catdir($tmp, 'domlogs', 'ashgrove');
my $mdata_dir  = File::Spec->catdir($tmp, 'master_data');
make_path($etc_dir, $data_dir, $log_dir, $domlog_dir, $mdata_dir);

my $domlog_file = File::Spec->catfile($domlog_dir, 'ashgroveventures.net-ssl_log');
open my $dfh, '>', $domlog_file or die $!; close $dfh;

my $qfile = File::Spec->catfile($data_dir, 'master_queue.jsonl');
my $cfg   = TrapGuard::Config::defaults();
$cfg->{dry_run}        = JSON::PP::true;
$cfg->{driver}         = 'noop';
$cfg->{watch_dirs}     = [];
$cfg->{watch_files}    = [$domlog_file];
$cfg->{master_enabled} = JSON::PP::true;
$cfg->{master_url}     = 'http://127.0.0.1:1'; # unreachable; inspect queued payload directly
$cfg->{master_api_key} = 'tgs_' . ('a' x 64);
$cfg->{master_node_name} = 'test-cpanel-node';
TrapGuard::Config::save_config($cfg, File::Spec->catfile($etc_dir, 'config.json'));
TrapGuard::Config::write_file_atomic(File::Spec->catfile($etc_dir, 'rules.conf'), "*.sql\n.env\n", 0644);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($etc_dir, 'allowlist.conf'), "", 0644);
TrapGuard::Config::write_file_atomic(File::Spec->catfile($etc_dir, 'exclusions.conf'), "", 0644);

my $daemon = TrapGuard::Daemon->new(
    paths => {
        config_file       => File::Spec->catfile($etc_dir,  'config.json'),
        rules_file        => File::Spec->catfile($etc_dir,  'rules.conf'),
        allowlist_file    => File::Spec->catfile($etc_dir,  'allowlist.conf'),
        exclusions_file   => File::Spec->catfile($etc_dir,  'exclusions.conf'),
        data_dir          => $data_dir,
        history_file      => File::Spec->catfile($data_dir, 'blocks.jsonl'),
        status_file       => File::Spec->catfile($data_dir, 'status.json'),
        pid_file          => File::Spec->catfile($data_dir, 'tg.pid'),
        cloudflare_file   => File::Spec->catfile($data_dir, 'cf.conf'),
        master_queue_file => $qfile,
        master_rules_file => File::Spec->catfile($data_dir, 'master_rules.conf'),
        master_meta_file  => File::Spec->catfile($data_dir, 'master_meta.json'),
        log_file          => File::Spec->catfile($log_dir,  'tg.log'),
    },
);
$daemon->load_all();
# Prevent background fork flush so we can inspect master_queue.jsonl deterministically
$daemon->{master}{_flush_pid} = $$;
no warnings 'redefine';
local *TrapGuard::MasterClient::flush_async = sub { 0 };
use warnings 'redefine';

my $pres = $daemon->process_line($raw_apache, $domlog_file);
is($pres->{status}, 'dry_run', 'daemon matched *.sql probe from cPanel domlog');

my $qraw = TrapGuard::Config::read_text_file($qfile);
unlike($qraw, qr/ashgrove/i, 'outbound master_queue.jsonl contains ZERO domain or username strings');
my $qev = JSON::PP->new->utf8->decode($qraw);
ok(!exists $qev->{domain}, 'outbound event completely omits domain field');
ok(!exists $qev->{source_domain} && !exists $qev->{source_user}, 'internal redaction hints are never serialized');
is($qev->{path}, '/[redacted-site].sql', 'outbound event path is pre-redacted by client software');

# Verify MasterStore accepts the client-redacted event under strict require_log_proof=1
my $mstore = TrapGuard::MasterStore->new(data_dir => $mdata_dir);
$mstore->save_master_rules("*.sql\n.env\n.env.*\npasswords.txt\nbackup.zip\n", allow_small => 1);
my ($ev_ok, $ev_err) = $mstore->verify_event_evidence(
    $qev,
    { is_legacy_key => 0, token_id => 'tok_test', trust_tier => 'trusted' },
    { require_log_proof => 1 },
);
ok($ev_ok, 'MasterStore::verify_event_evidence accepts client-sanitized event') or diag("err=$ev_err");

done_testing();
