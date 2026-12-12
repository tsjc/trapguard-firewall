package TrapGuard::Privacy;

use strict;
use warnings;
use JSON::PP ();
use TrapGuard::IP ();

# Client- and server-side privacy redaction helpers.
# Strips customer domain names, site names, usernames, emails, and secret decoy
# markers from outbound telemetry, request paths, access-log excerpts, and
# public portal views while keeping generic attack signatures intact.

my $_UNAMBIGUOUS_TLDS =
    'co\.uk|org\.uk|ac\.uk|gov\.uk|com\.au|net\.au|org\.au|co\.nz|co\.za|co\.in|co\.jp|co\.kr|co\.il|co\.id|'
  . 'com\.br|com\.mx|com\.ar|com\.tr|com\.sg|com\.hk|com\.tw|com\.my|com\.ph|com\.vn|com\.ua|com\.pl|com\.sa|'
  . 'com\.eg|com\.pk|com\.ng|com\.co|com\.pe|com\.cl|com\.cn|net\.cn|org\.cn|com\.ae|'
  . 'com|net|org|edu|gov|mil|int|biz|info|name|pro|mobi|tel|jobs|travel|aero|coop|museum|asia|cat|xxx|'
  . 'xyz|site|online|store|shop|tech|cloud|digital|agency|studio|media|news|blog|wiki|world|global|network|'
  . 'systems|solutions|services|consulting|ventures|capital|finance|group|company|center|club|space|live|life|'
  . 'today|zone|design|works|tools|host|hosting|domains|website|email|press|reviews|guide|academy|institute|'
  . 'foundation|charity|church|community|social|team|care|health|clinic|dental|law|legal|realty|estate|homes|'
  . 'house|property|rentals|villas|luxury|hotels|tours|events|market|deals|exchange|trade|trading|'
  . 'fund|holdings|partners|associates|management|international|industries|enterprises|engineering|construction|'
  . 'maintenance|security|software|codes|plus|vip|top|icu|fun|win|bid|click|link|lol|wtf|art|nyc|london|dubai|'
  . 'berlin|paris|tokyo|miami|vegas|melbourne|sydney|africa|lat|kiwi|one|ooo|run|fyi|bio|eco|green|blue|red|'
  . 'black|gold|silver|cash|money|bank|pay|loan|loans|credit|insure|tax|accounting|marketing|productions|'
  . 'graphics|photos|photography|gallery|video|film|music|audio|games|gaming|casino|bet|poker|sport|sports|'
  . 'fitness|yoga|coffee|cafe|bar|pizza|restaurant|kitchen|recipes|food|wine|beer|fashion|style|beauty|'
  . 'boutique|shoes|watch|jewelry|gifts|flowers|garden|farm|pet|dog|auto|car|cars|bike|boats|flights|cruises|'
  . 'vacations|holiday|camp|golf|ski|surf|racing|dating|singles|wedding|family|kids|college|university|courses|'
  . 'study|training|coach|expert|guru|ninja|rocks|cool|best|free|monster|quest|bond|cfd|sbs|cyou|buzz|rest|'
  . 'cam|casa|ink|kim|uno|wang|xin|ren|dpdns\.org|duckdns\.org|eu\.org|'
  . 'ae|uk|de|fr|nl|be|ch|au|nz|ca|us|eu|ro|ru|ua|cz|sk|hu|bg|hr|gr|se|no|dk|fi|ie|jp|kr|sg|hk|tw|vn|th|ph|'
  . 'sa|qa|kw|bh|om|jo|lb|eg|za|ng|ke|br|ar|cl|mx|uy|ec|pk|bd|lk|kz|uz|az|ee|lv|lt|lu|mt|cy';

my $_AMBIGUOUS_TLDS =
    'io|ai|co|app|dev|me|tv|cc|gg|ly|to|it|es|pt|in|id|my|vc|im|fm|st|ws|nu|su|tk|cn|pl|ma|ge|is|properties|pub';

my %_GENERIC_SYS_USERS = map { $_ => 1 } qw(
    * root admin administrator ubuntu ec2-user centos debian alpine fedora rocky alma rhel suse arch
    user users guest test demo www-data nginx apache httpd nobody node app deploy vagrant bitnami forge
    docker runner jenkins gitlab-runner postgres postgresql mysql mariadb redis mongo mongodb ftp anonymous
    public default git www web site service system logs domlogs access error
);

my %_GENERIC_VHOST_DIRS = map { $_ => 1 } qw(
    * html public public_html htdocs httpdocs default localhost www site sites web app apps wordpress wp
    vhosts cgi-bin all available enabled api static assets media uploads files shared current releases
    staging dev test prod production backup backups tmp temp
);

my %_GENERIC_ROUTE_SEGS = map { $_ => 1 } qw(
    login logout signin sign_in sign-in signup sign_up sign-up register password passwords reset forgot
    recover recovery verify confirm activate profile profiles settings edit update delete remove create new
    add list all search find me self current index home dashboard billing orders payments invoices api auth
    oauth sso token tokens session sessions avatar photo image images export import feed rss xml json admin
    administrator root guest test demo anonymous system support staff moderator editor info status health
    help docs check validate callback webhook webhooks notify subscribe unsubscribe preferences security
    privacy terms contact about invite join welcome setup portal panel console manage management overview
    summary activity history notifications messages inbox chat groups teams roles permissions keys mfa 2fa
    devices apps logs audit usage plan plans subscription subscriptions checkout cart downloads uploads
    files media posts comments reviews reports analytics metrics stats themes plugins modules templates
    pages forms tags categories items products services events tickets tasks projects clients customers
    contacts backup backups restore sync ping version config env debug graphql rest v1 v2 v3 internal
    public private static assets cache tmp temp error errors
);

my %_GENERIC_ARCHIVE_WORDS = map { $_ => 1 } qw(
    db database databases dump dumps mysqldump pgdump backup backups bak bkp fullbackup sitebackup
    webbackup dbbackup mysql mariadb postgres postgresql pgsql pg mongo mongodb redis sqlite sqlite3 sql
    data datafile schema structure seed init install installer setup test testing tests dev devel
    development stage staging uat qa prod production live local localhost old new temp tmp copy orig
    original archive archives export exports import imports full complete all master main default sample
    demo example site sites website websites web www app apps api admin cms blog shop store forum portal
    panel wordpress wp joomla drupal magento laravel symfony opencart prestashop woocommerce moodle phpbb
    vbulletin xenforo ghost typo3 users user orders members clients customers invoices products posts pages
    tables logs log today latest current final public html htdocs httpdocs home root webroot wwwroot files
    file assets uploads media images img src source code repo git dist build release releases cpanel plesk
    directadmin vhosts var etc opt srv config conf configs settings secret secrets credentials creds
    password passwords passwd rockyou wordlist wordlists txt csv json xml php env tar gz bz2 zip migration
    migrations migrate snapshot snapshots restore recovery deploy deployment package bundle theme themes
    plugin plugins module modules vendor storage cache session sessions mail email emails contact contacts
    leads crm erp billing payment payments account accounts auth login register profile profiles dashboard
    backend frontend server client mobile android ios desktop docs documentation help support ticket
    tickets chat wiki news press video audio music photo photos gallery calendar events booking bookings
    catalog inventory shipping checkout cart review reviews analytics metrics stats report reports audit
    security firewall proxy vpn dns ssl tls cert certs key keys token tokens index about info search query
    feed rss sitemap robots favicon manifest worker cron job jobs queue task tasks script scripts tool
    tools util utils lib libs bin sbin usr core base common shared global system ftp sftp ssh http https
    net network internal external my our the project service services node cluster replica primary
    secondary mirror sync clean fresh empty blank lite pro plus enterprise business personal free trial
    beta alpha rc nightly daily weekly monthly yearly hourly auto manual duplicator updraft akeeba
    jetbackup softaculous installatron phpmyadmin adminer bigdump a b c x y z
);

my %_GENERIC_DOMAIN_LABELS = map { $_ => 1 } qw(
    www mail webmail smtp imap pop ftp cpanel whm webdisk autoconfig autodiscover admin panel portal blog
    shop store forum wiki docs help support status api app apps dev test stage staging beta alpha demo
    sandbox prod production live site sites web static assets cdn media img images files download downloads
    login auth sso account accounts secure my home server host node cloud ns1 ns2 dns vpn proxy access
    default unknown master omitted redacted wordpress drupal joomla magento laravel backup backups database
    mysql public private internal client clients customer customers service services security probes network
    hosting domain website content include includes plugin plugins theme themes upload uploads image photo
    video music world global digital smart super quick first index about asset style brand apple google
    script cache debug error check member system config secret secrets local localhost
);

sub redact_decoy_marker {
    my ($path) = @_;
    return '/' unless defined $path && $path ne '';
    my $p = $path;
    $p =~ s/\btgdecoy[a-z0-9_]+\b/[decoy-login-trap]/ig;
    return $p;
}

sub _is_generic_name {
    my ($name, $allow) = @_;
    my $low = lc($name // '');
    $low =~ s/\A\s+|\s+\z//g;
    return 1 if $low eq '' || $low =~ /\A\[(?:redacted|decoy)-/;
    return $allow->{$low} ? 1 : 0;
}

sub extract_username_from_log_path {
    my ($source_path) = @_;
    return '' unless defined $source_path && $source_path ne '';

    # cPanel domlogs: /etc/apache2/logs/domlogs/<cpanel_user>/<domain> or /usr/local/apache/domlogs/<user>/<domain>
    if ($source_path =~ m{(?:\A|/)domlogs/([a-z0-9][a-z0-9._\-]{1,47})/[^/]+\z}i) {
        my $u = lc($1);
        return '' if index($u, '.') >= 0 || $_GENERIC_SYS_USERS{$u};
        return $u;
    }

    # Home directories: /home/<user>/... or /home2/<user>/...
    if ($source_path =~ m{(?:\A|/)home\d*/([a-z0-9][a-z0-9._\-]{1,47})/}i) {
        my $u = lc($1);
        return '' if index($u, '.') >= 0 || $_GENERIC_SYS_USERS{$u};
        return $u;
    }

    return '';
}

sub _redact_domains_and_paths {
    my ($text) = @_;

    # 0a. Redact leaked API keys, cloud keys, JWTs, and cPanel session tokens
    $text =~ s/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\b(?:sk_live|sk_test|pk_live|rk_live)_[A-Za-z0-9]{16,}\b|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bxox[baprs]-[A-Za-z0-9\-]{10,}\b|\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b/[redacted-secret]/g;
    $text =~ s/\bcpsess\d{6,16}\b/[redacted-session]/ig;

    # 0b. Normalize percent-encoded tilde (~) and @ for detection
    $text =~ s{/%7e([a-z0-9][a-z0-9._\-]{1,47})(?=/|\z)}{/~$1}ig;
    $text =~ s/\b[a-z0-9._%+\-]{1,64}%40[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+\b/[redacted-email]/ig;

    # 0c. Internal/private hostnames (*.internal, *.local, *.lan, *.corp, *.home.arpa) except cloud metadata
    $text =~ s{(?<![a-z0-9.\[])(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:internal|local|lan|corp|home\.arpa)(?=\z|/|\?|#|:\d{1,5}\b|[_-]|\.(?:sql|zip|tar|gz|bak)\b)}{
        lc($&) eq 'metadata.google.internal' ? $& : '[redacted-site]';
    }ige;

    # 1. Scheme URLs with optional userinfo
    $text =~ s{\b(https?|ftp|sftp|ssh)://(?:([^/\@\s]+)\@)?([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+)(:\d{1,5})?}{
        my ($scheme, $user, $host, $port) = ($1, $2 // '', $3, $4 // '');
        my $uout = $user ne '' ? '[redacted-user]@' : '';
        (defined TrapGuard::IP::normalize_ip($host) || lc($host) eq 'localhost')
            ? "$scheme://$uout$host$port"
            : "$scheme://$uout\[redacted-site]$port";
    }ige;

    # 2. Email addresses
    $text =~ s/\b[a-z0-9._%+\-]{1,64}\@[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+\b/[redacted-email]/ig;

    # 3. Explicit FQDNs with unambiguous TLDs
    $text =~ s{(?<![a-z0-9.\[])(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:$_UNAMBIGUOUS_TLDS)(?=\z|/|\?|#|:\d{1,5}\b|[_-]|\.(?:sql|zip|tar|gz|tgz|bz2|tbz2|xz|zst|7z|rar|bak|old|dump|dmp|sqlite3?|rdb|log|txt|conf|cfg|ini|json|xml|ya?ml|csv|db)\b)}{
        my $m = $&;
        defined TrapGuard::IP::normalize_ip($m) ? $m : '[redacted-site]';
    }ige;

    # 4. Ambiguous TLDs in unambiguous domain context
    $text =~ s{(?<![a-z0-9.\[])(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:$_AMBIGUOUS_TLDS)(?=:\d{1,5}\b|\.(?:sql|zip|tar|gz|tgz|bz2|tbz2|xz|zst|7z|rar|dump|dmp|sqlite3?|rdb)\b)}{[redacted-site]}ig;
    $text =~ s{(?<![a-z0-9.\[])www\.(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:$_AMBIGUOUS_TLDS)(?=\z|/|\?|#|:\d{1,5}\b|[_-])}{[redacted-site]}ig;

    # 5. Hosting vhost / site directories
    $text =~ s{((?:\A|/)(?:var/www/vhosts|var/www|srv/www|vhosts|domains|sites)/)([^/?#]+)}{
        my ($pre, $seg) = ($1, $2);
        (_is_generic_name($seg, \%_GENERIC_VHOST_DIRS) || $seg =~ /\A\./ || $seg =~ /\.(?:php|html?|js|css|json|xml|txt|png|jpe?g|gif|svg|ico|webp)\z/i)
            ? "$pre$seg"
            : "$pre\[redacted-site]";
    }ige;

    # 6. Apache/cPanel mod_userdir tilde usernames (preserves literal /~/.aws/credentials)
    $text =~ s{(/~)([a-z0-9][a-z0-9._\-]{1,47})(?=/|\z)}{
        my ($pre, $u) = ($1, $2);
        (lc($u) eq 'root' || lc($u) =~ /\A\[redacted-/) ? "$pre$u" : "$pre\[redacted-user]";
    }ige;

    # 7. Home directory usernames
    $text =~ s{((?:\A|/)home\d*/)([^/?#]+)(?=/|\z)}{
        my ($pre, $u) = ($1, $2);
        (_is_generic_name($u, \%_GENERIC_SYS_USERS) || $u =~ /\A\./) ? "$pre$u" : "$pre\[redacted-user]";
    }ige;
    $text =~ s{((?:\A|/|C:/)Users/)([^/?#]+)(?=/|\z)}{
        my ($pre, $u) = ($1, $2);
        (_is_generic_name($u, \%_GENERIC_SYS_USERS) || _is_generic_name($u, \%_GENERIC_ROUTE_SEGS) || $u =~ /\A\./)
            ? "$pre$u" : "$pre\[redacted-user]";
    }ge;

    # 8. Web / CMS user/author/profile/cpanel path segments
    $text =~ s{((?:\A|/)(?:author|user|users|u|profile|profiles|member|members|account|accounts|cpanel)/)([^/?#]+)(?=/|\z)}{
        my ($pre, $u) = ($1, $2);
        ($u =~ /\A\d+\z/ || $u =~ /\A\./ || _is_generic_name($u, \%_GENERIC_ROUTE_SEGS)
         || $u =~ /\.(?:php|html?|js|css|json|xml|txt|png|jpe?g|gif|svg|ico|webp|asp|aspx|jsp|cfm|cgi|pl|py|rb|sh|do|action|axd)\z/i)
            ? "$pre$u" : "$pre\[redacted-user]";
    }ige;

    # 9. Hosting backup filename patterns with usernames
    my $arc_ext = '(?:\.sql(?:\.(?:gz|bz2|xz|zst|zip|tar\.gz|tgz))?|\.sqlite3?|\.rdb|\.dump|\.dmp|\.tar\.(?:gz|bz2|xz|zst)|\.tgz|\.tbz2|\.tar|\.zip|\.7z|\.rar)';
    $text =~ s{((?:\A|/)cpmove-)([a-z0-9][a-z0-9._\-]{1,47})($arc_ext)\z}{$1\[redacted-user]$3}i;
    $text =~ s{((?:\A|/)backup-\d{1,2}\.\d{1,2}\.\d{4}_\d{2}-\d{2}-\d{2}_)([a-z0-9][a-z0-9._\-]{1,47})($arc_ext)\z}{$1\[redacted-user]$3}i;
    $text =~ s{((?:\A|/)(?:cpanel|plesk|directadmin|whm)[-_])([a-z0-9][a-z0-9._\-]{1,47})($arc_ext)\z}{
        my ($pre, $u, $ext) = ($1, $2, $3);
        _is_generic_name($u, \%_GENERIC_ARCHIVE_WORDS) ? "$pre$u$ext" : "$pre\[redacted-user]$ext";
    }ie;

    # 10. Non-TLD site/username database dumps & archives
    $text =~ s{(\A|/)([^/?#]+)($arc_ext)\z}{
        my ($pre, $stem, $ext) = ($1, $2, $3);
        if ($stem =~ /\[(?:redacted|decoy)-/
            || $stem =~ /\.(?:php|json|ya?ml|xml|txt|csv|ini|conf|cfg|env|js|css|html?|htaccess|htpasswd|key|pem|crt|log|md|sh|py|pl|rb|asp|aspx|jsp|inc)\z/i)
        {
            "$pre$stem$ext";
        } else {
            my $custom = 0;
            for my $tok (split /[-_.]+/, lc($stem)) {
                next if $tok eq '';
                next if $tok =~ /\A(?:\d+|v\d+|(?:db|site|web|www|backup|dump|test|old|new|copy|dev|prod|stage|bak|app|archive)\d+)\z/;
                if (!$_GENERIC_ARCHIVE_WORDS{$tok}) { $custom = 1; last; }
            }
            $custom ? "$pre\[redacted-site]$ext" : "$pre$stem$ext";
        }
    }ie;

    return $text;
}

sub _redact_context_identity {
    my ($text, $context_domain, $context_user) = @_;

    if (defined $context_domain && $context_domain ne '') {
        my $dom = lc($context_domain);
        $dom =~ s/\A\s+|\s+\z//g;
        $dom =~ s/:\d+\z//;
        $dom =~ s/\Awww\.//;
        if ($dom ne '' && !defined TrapGuard::IP::normalize_ip($dom) && index($dom, '.') >= 0
            && $dom !~ /\A(?:unknown|master|server-default|default|localhost|security-probes|omitted|redacted)\z/)
        {
            my $qdom = quotemeta($dom);
            $text =~ s/(?<![a-z0-9])$qdom(?![a-z0-9])/[redacted-site]/ig;

            my @parts = split /\./, $dom;
            if (@parts >= 2) {
                pop @parts;
                pop @parts if @parts >= 2 && $parts[-1] =~ /\A(?:co|com|net|org|gov|ac|edu)\z/;
            }

            my (@cands, @primary, %seen);
            for my $lbl (@parts) {
                next if length($lbl) < 4 || $_GENERIC_DOMAIN_LABELS{$lbl};
                push @cands,   $lbl unless $seen{$lbl}++;
                push @primary, $lbl;
                (my $col = $lbl) =~ s/-//g;
                if ($col ne $lbl && length($col) >= 4 && !$_GENERIC_DOMAIN_LABELS{$col}) {
                    push @cands, $col unless $seen{$col}++;
                }
            }
            for my $lbl (@cands) {
                my $ql = quotemeta($lbl);
                $text =~ s/(?<![a-z0-9])$ql(?![a-z0-9])/[redacted-site]/ig;
            }
            if (@primary) {
                $text =~ s{(\A|/)([^/?#]+)\z}{
                    my ($pre, $base) = ($1, $2);
                    $base =~ s{(?<![a-z0-9\[])([a-z][a-z0-9]{4,31})(?=[-_](?:logo|brand|icon|banner|header|footer|favicon|backup|dump|db|sql|site|web|archive|export|staging|prod|dev|old|new|\d{4})\b)}{
                        my $tok = lc($1);
                        my $hit = 0;
                        if (!$_GENERIC_DOMAIN_LABELS{$tok} && !$_GENERIC_ARCHIVE_WORDS{$tok}) {
                            for my $pl (@primary) {
                                if (index($pl, $tok) == 0) { $hit = 1; last; }
                            }
                        }
                        $hit ? '[redacted-site]' : $1;
                    }ige;
                    "$pre$base";
                }e;
            }
        }
    }

    if (defined $context_user && $context_user ne '') {
        my $u = lc($context_user);
        $u =~ s/\A\s+|\s+\z//g;
        if (length($u) >= 4
            && !$_GENERIC_SYS_USERS{$u}
            && !$_GENERIC_DOMAIN_LABELS{$u}
            && !$_GENERIC_ARCHIVE_WORDS{$u}
            && !$_GENERIC_ROUTE_SEGS{$u})
        {
            my $qu = quotemeta($u);
            $text =~ s/(?<![a-z0-9])$qu(?![a-z0-9])/[redacted-user]/ig;
        }
    }

    return $text;
}

sub sanitize_public_path {
    my ($path, $context_domain, $context_user) = @_;
    return '/' unless defined $path && $path ne '';
    my $p = redact_decoy_marker($path);

    my $qpos = index($p, '?');
    my $path_part  = $qpos < 0 ? $p : substr($p, 0, $qpos);
    my $query_part = $qpos < 0 ? undef : substr($p, $qpos + 1);

    $path_part = _redact_context_identity(_redact_domains_and_paths($path_part), $context_domain, $context_user);

    if (defined $query_part) {
        my %user_keys = map { $_ => 1 } qw(user username user_name uname login log author author_name email mail e-mail account acct cpanel_user owner member);
        my %site_keys = map { $_ => 1 } qw(domain host hostname site sitename site_name vhost tenant org organization company client customer);
        my %gen_vals  = map { $_ => 1 } qw(admin administrator root test demo guest user users true false null none localhost default example);

        my @pairs = split /&/, $query_part, -1;
        for my $pair (@pairs) {
            my $eq = index($pair, '=');
            if ($eq < 0) {
                $pair = _redact_context_identity(_redact_domains_and_paths($pair), $context_domain, $context_user);
                next;
            }
            my $k = substr($pair, 0, $eq);
            my $v = substr($pair, $eq + 1);
            (my $klow = lc($k)) =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg;
            (my $vdec = $v)     =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg;
            my $is_atk = ($vdec =~ /['"<>()\\]|(?:\.\.\/|\$\{|union\s+select|select\s+|invokefunction)/i) ? 1 : 0;

            if ($site_keys{$klow} && $vdec ne '' && !$is_atk && $vdec !~ /\A\d+\z/ && !$gen_vals{lc($vdec)}) {
                $pair = "$k=[redacted-site]";
            } elsif ($user_keys{$klow} && $vdec ne '' && !$is_atk && $vdec !~ /\A\d+\z/ && !$gen_vals{lc($vdec)}) {
                $pair = "$k=" . (index($vdec, '@') >= 0 ? '[redacted-email]' : '[redacted-user]');
            } else {
                my $vc = _redact_context_identity(_redact_domains_and_paths($v), $context_domain, $context_user);
                $pair = "$k=$vc";
            }
        }
        $query_part = join('&', @pairs);
    }

    my $out = defined $query_part ? "$path_part?$query_part" : $path_part;
    $out =~ s/\[redacted-site\](?:\.\[redacted-site\])+/[redacted-site]/g;
    return $out;
}

sub sanitize_public_paths {
    my ($paths, $context_domain, $context_user) = @_;
    my (@out, %seen);
    for my $p (@{$paths || []}) {
        my $sp = sanitize_public_path($p, $context_domain, $context_user);
        push @out, $sp unless $seen{$sp}++;
    }
    return \@out;
}

# Sanitize a raw access-log excerpt before transmitting to Master so that
# vhost/domain names, remote_user, Referer URLs, and site/username paths are
# omitted at the source while preserving LogWatcher proof (IP, method, path, status).
sub sanitize_log_excerpt {
    my ($excerpt, $context_domain, $context_user) = @_;
    return '' unless defined $excerpt && $excerpt ne '';

    my $ex = $excerpt;
    $ex =~ tr/\r\n/  /;
    $ex =~ s/\A\s+|\s+\z//g;
    $ex =~ s/\btgdecoy[a-z0-9_]+\b/[decoy-login-trap]/ig;

    # 1. Native JSON access log line (NGINX / Caddy / Traefik)
    if (substr($ex, 0, 1) eq '{') {
        my $obj = eval { JSON::PP->new->utf8(0)->decode($ex) };
        if (ref($obj) eq 'HASH') {
            my @drop_keys = qw(
                host http_host server_name vhost domain RequestHost
                remote_user user username http_referer referer Referer
                http_cookie cookie Cookie authorization Authorization
            );
            delete $obj->{$_} for @drop_keys;
            if (ref($obj->{request}) eq 'HASH') {
                delete $obj->{request}{$_} for @drop_keys;
                if (ref($obj->{request}{headers}) eq 'HASH') {
                    delete $obj->{request}{headers}{$_} for qw(Host host Referer referer Cookie cookie Authorization authorization);
                }
                if (defined $obj->{request}{uri} && !ref($obj->{request}{uri})) {
                    $obj->{request}{uri} = sanitize_public_path($obj->{request}{uri}, $context_domain, $context_user);
                }
            }
            for my $uk (qw(uri request_uri RequestPath)) {
                if (defined $obj->{$uk} && !ref($obj->{$uk})) {
                    my $u = sanitize_public_path($obj->{$uk}, $context_domain, $context_user);
                    if (length($u) > 200) {
                        my ($p, $q) = split /\?/, $u, 2;
                        $p = substr($p, 0, 180) if length($p) > 180;
                        $u = defined($q) ? $p . '?' . substr($q, 0, 200 - length($p) - 1) : $p;
                    }
                    $obj->{$uk} = $u;
                }
            }
            if (defined $obj->{request} && !ref($obj->{request})
                && $obj->{request} =~ m{\A([A-Z]+)\s+(.+?)(\s+HTTP/[0-9.]+)?\z})
            {
                my ($m, $t, $v) = ($1, $2, $3 // '');
                my $st = sanitize_public_path($t, $context_domain, $context_user);
                if (length($st) > 200) {
                    my ($p, $q) = split /\?/, $st, 2;
                    $p = substr($p, 0, 180) if length($p) > 180;
                    $st = defined($q) ? $p . '?' . substr($q, 0, 200 - length($p) - 1) : $p;
                }
                $obj->{request} = $m . ' ' . $st . $v;
            }
            for my $uak (qw(user_agent http_user_agent UserAgent)) {
                if (defined $obj->{$uak} && !ref($obj->{$uak}) && length($obj->{$uak}) > 120) {
                    $obj->{$uak} = substr($obj->{$uak}, 0, 120);
                }
            }
            my $enc = eval { JSON::PP->new->utf8(0)->canonical->encode($obj) };
            # Keep valid JSON intact (never chop mid-JSON object!)
            if (defined $enc && length($enc) > 512) {
                my %slim;
                for my $keep (qw(remote_addr client_ip ip ClientHost request_method method RequestMethod request_uri uri RequestPath request status DownstreamStatus OriginStatus ts time)) {
                    $slim{$keep} = $obj->{$keep} if exists $obj->{$keep};
                }
                $enc = eval { JSON::PP->new->utf8(0)->canonical->encode(\%slim) };
            }
            return $enc if defined $enc && $enc ne '' && length($enc) <= 1024;
        }
    }

    # 2. Apache / NGINX / LiteSpeed Combined or Vhost-prefixed access log line
    # Strip leading vhost/domain prefix (e.g. "victim.com:443 1.2.3.4 ...")
    $ex =~ s/\A[A-Za-z0-9._:\-]+\s+(?="?[0-9a-fA-F:.]+"?\s+\S+\s+\S+\s+\[)//;

    # Omit ident and remote_user fields (replace with "- -") and sanitize request target + strip Referer
    if ($ex =~ m{\A("?[0-9a-fA-F:.]+"?)\s+\S+\s+\S+\s+(\[[^\]]+\])\s+"([A-Z]+)\s+(.+?)(\s+HTTP/[0-9.]+)?"\s+(\d{3}|-)(.*)\z}) {
        my ($ip_tok, $ts_tok, $method, $target, $ver, $status, $tail) = ($1, $2, $3, $4, $5 // '', $6, $7 // '');
        my $safe_target = sanitize_public_path($target, $context_domain, $context_user);
        # Preserve request envelope ("METHOD target HTTP/x.y" STATUS) intact so Master log_excerpt parser never fails!
        if (length($safe_target) > 220) {
            my ($tp, $tq) = split /\?/, $safe_target, 2;
            if (defined $tq && length($tp) <= 200) {
                my $rem = 220 - length($tp) - 1;
                $safe_target = $rem > 0 ? "$tp?" . substr($tq, 0, $rem) : $tp;
            } else {
                $safe_target = substr($safe_target, 0, 220);
            }
        }
        # Strip Referer quoted string (first quoted string after status + bytes) to "-"
        $tail =~ s{\A(\s+\S+\s+)"[^"]*"}{$1"-"}s;
        $tail = _redact_context_identity($tail, $context_domain, $context_user);
        my $head = qq{$ip_tok - - $ts_tok "$method $safe_target$ver" $status};
        my $budget = 512 - length($head);
        $tail = ($budget > 0) ? substr($tail, 0, $budget) : '';
        return $head . $tail;
    } else {
        $ex = _redact_context_identity(_redact_domains_and_paths($ex), $context_domain, $context_user);
    }

    return substr($ex, 0, 512);
}

# Sanitize outbound firewall status messages (e.g. CSF stdout echoing "TrapGuard: /path on domain")
sub sanitize_outbound_message {
    my ($msg, $context_domain, $context_user) = @_;
    return '' unless defined $msg && $msg ne '';
    my $m = $msg;
    $m =~ s/\btgdecoy[a-z0-9_]+\b/[decoy-login-trap]/ig;
    # Strip "on <domain>" clauses from firewall comments
    $m =~ s/\s+\bon\s+[a-z0-9][a-z0-9._\-]{1,120}(?=\s|\)|$)//ig;
    $m = _redact_context_identity(_redact_domains_and_paths($m), $context_domain, $context_user);
    return substr($m, 0, 300);
}

1;
