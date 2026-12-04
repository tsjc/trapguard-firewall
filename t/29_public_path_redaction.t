#!/usr/bin/env perl
use strict;
use warnings;
use Test::More;
use lib 'lib';

use TrapGuard::MasterStore;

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

done_testing();
