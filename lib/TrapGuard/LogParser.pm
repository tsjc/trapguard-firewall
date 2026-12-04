package TrapGuard::LogParser;

use strict;
use warnings;
use File::Basename qw(basename);
use JSON::PP ();
use TrapGuard::IP ();

# Parses standard Apache EA4, LiteSpeed, and cPanel ea-nginx access log lines:
#   1) Standard Common/Combined:
#      203.0.113.10 - - [01/Dec/2026:12:00:00 +0000] "GET /passwords.txt HTTP/1.1" 404 162 "-" "curl/8.0"
#   2) Vhost-prefixed (e.g. non-piped ea-nginx or Apache vhost_combined):
#      example.com:443 203.0.113.10 - - [01/Dec/2026:12:00:00 +0000] "GET /passwords.txt HTTP/1.1" 404 162 "-" "curl/8.0"
#   3) IPv6 client (bare or bracketed):
#      2001:db8::5 - - [01/Dec/2026:12:00:00 +0000] "GET /backup.zip HTTP/2.0" 404 162 "-" "Agent"

my $RE_COMBINED = qr{\A(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"((?:\\.|[^"\\])*)"\s+(\d{3}|-)(.*)\z};
my $RE_VHOST    = qr{\A(\S+)\s+(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"((?:\\.|[^"\\])*)"\s+(\d{3}|-)(.*)\z};
my $RE_REQ      = qr{\A([A-Z]+)\s+(.+?)(?:\s+(HTTP/[0-9.]+))?\z};
my $RE_UA       = qr{"(?:\\.|[^"\\])*"\s+"((?:\\.|[^"\\])*)"};
my %DOMAIN_PATH_CACHE;

sub parse_line {
    my ($line, $source_path) = @_;
    return undef unless defined $line && $line ne '';

    $line =~ s/\r?\n\z//;
    return undef if $line eq '';

    # Native JSON access logs (NGINX JSON / Caddy JSON / Traefik JSON)
    if (substr($line, 0, 1) eq '{') {
        return _parse_json_line($line, $source_path);
    }

    my ($domain, $ip_raw, $timestamp, $request, $status, $tail);

    # Fast-path: 95%+ of Apache/NGINX/LiteSpeed logs begin directly with the client IP.
    # Try standard Combined first when first char looks like IPv4/IPv6 to avoid backtracking!
    my $c0 = substr($line, 0, 1);
    if ($c0 =~ /[0-9\[]/ || $line =~ /\A[0-9a-fA-F:]+:/) {
        if ($line =~ $RE_COMBINED) {
            my ($tok1, $ts, $req, $st, $t) = ($1, $2, $3, $4, $5);
            my $norm1 = TrapGuard::IP::normalize_ip($tok1);
            if (defined $norm1) {
                $ip_raw    = $norm1;
                $timestamp = $ts;
                $request   = $req;
                $status    = $st;
                $tail      = $t;
            }
        }
    }

    # Format 2: <vhost[:port]> <ip> ... (Apache vhost_combined / non-piped ea-nginx)
    if (!defined $ip_raw && $line =~ $RE_VHOST) {
        my ($tok1, $tok2, $ts, $req, $st, $t) = ($1, $2, $3, $4, $5, $6);
        my $norm2 = TrapGuard::IP::normalize_ip($tok2);
        if (defined $norm2) {
            $domain    = _clean_vhost($tok1);
            $ip_raw    = $norm2;
            $timestamp = $ts;
            $request   = $req;
            $status    = $st;
            $tail      = $t;
        }
    }

    # Fallback: try Combined even if first char wasn't numeric (e.g. uncommon IPv6 prefix)
    if (!defined $ip_raw && $line =~ $RE_COMBINED) {
        my ($tok1, $ts, $req, $st, $t) = ($1, $2, $3, $4, $5);
        my $norm1 = TrapGuard::IP::normalize_ip($tok1);
        if (defined $norm1) {
            $ip_raw    = $norm1;
            $timestamp = $ts;
            $request   = $req;
            $status    = $st;
            $tail      = $t;
        }
    }

    return undef unless defined $ip_raw;

    # Parse HTTP request line: METHOD TARGET [HTTP/x.y]
    # Use lazy (.+?) so attack payloads containing literal unencoded spaces
    # (e.g. "GET /item?id=1 UNION SELECT 1 HTTP/1.1") are still parsed and caught!
    my ($method, $target, $protocol) = ('', '', '');
    if ($request =~ $RE_REQ) {
        ($method, $target, $protocol) = ($1, $2, defined $3 ? $3 : '');
    }
    else {
        # Ignore malformed non-HTTP garbage lines (e.g. TLS handshakes on port 80)
        return undef;
    }

    # Extract User-Agent if combined log format is present
    my $user_agent = '';
    if (defined $tail && index($tail, '"') >= 0 && $tail =~ $RE_UA) {
        $user_agent = $1;
        $user_agent =~ s/\\"/"/g if index($user_agent, '\\"') >= 0;
    }

    if (!defined $domain || $domain eq '') {
        if (defined $source_path && $source_path ne '') {
            if (exists $DOMAIN_PATH_CACHE{$source_path}) {
                $domain = $DOMAIN_PATH_CACHE{$source_path};
            }
            else {
                %DOMAIN_PATH_CACHE = () if scalar(keys %DOMAIN_PATH_CACHE) > 2048;
                $domain = $DOMAIN_PATH_CACHE{$source_path} = infer_domain_from_path($source_path);
            }
        }
        else {
            $domain = 'unknown';
        }
    }

    return {
        ip         => $ip_raw,
        domain     => $domain,
        timestamp  => $timestamp,
        method     => $method,
        target     => $target,
        protocol   => $protocol,
        status     => ($status ne '-' && length($status) == 3) ? int($status) : 0,
        user_agent => $user_agent,
        source     => defined $source_path ? $source_path : '',
    };
}

sub _clean_vhost {
    my ($vhost) = @_;
    return '' unless defined $vhost;
    $vhost = lc($vhost);
    $vhost =~ s/:\d+\z//;
    $vhost =~ s/[^a-z0-9.\-_]//g;
    return $vhost;
}

sub infer_domain_from_path {
    my ($path) = @_;
    return 'unknown' unless defined $path && $path ne '';

    my $base = basename($path);
    return 'server-default' if $base =~ /\Aaccess[_.]log\z/i;

    # Strip cPanel SSL log suffix: example.com-ssl_log -> example.com
    $base =~ s/-ssl_log\z//i;
    $base =~ s/\.log\z//i;
    return $base ne '' ? lc($base) : 'unknown';
}

sub _parse_json_line {
    my ($line, $source_path) = @_;
    my $obj = eval { JSON::PP->new->utf8->decode($line) };
    return undef if $@ || ref($obj) ne 'HASH';

    my $req = ref($obj->{request}) eq 'HASH' ? $obj->{request} : {};

    # Client IP: Caddy (request.client_ip / request.remote_ip), NGINX (remote_addr), Traefik (ClientHost / ClientAddr), Envoy (downstream_remote_address)
    my $raw_ip = $req->{client_ip} // $req->{remote_ip} // $obj->{remote_addr}
              // $obj->{ClientHost} // $obj->{ClientAddr} // $obj->{downstream_remote_address}
              // $obj->{client_ip} // $obj->{ip};
    if (defined $raw_ip) {
        $raw_ip =~ s/:\d+\z// if $raw_ip =~ /\A\d+\.\d+\.\d+\.\d+:\d+\z/;
        $raw_ip =~ s/\A\[([^\]]+)\](?::\d+)?\z/$1/;
    }
    my $ip = TrapGuard::IP::normalize_ip($raw_ip);
    return undef unless defined $ip;

    my $method = uc($req->{method} // $obj->{request_method} // $obj->{method} // $obj->{RequestMethod} // '');
    my $target = $req->{uri} // $obj->{request_uri} // $obj->{uri} // $obj->{RequestPath} // '';

    # Handle NGINX JSON combined "request": "GET /path HTTP/1.1"
    if (($method eq '' || $target eq '') && defined $obj->{request} && !ref($obj->{request})) {
        if ($obj->{request} =~ m{\A([A-Z]+)\s+(.+?)(?:\s+(HTTP/[0-9.]+))?\z}) {
            $method ||= $1;
            $target ||= $2;
        }
    }
    return undef if $method eq '' || $target eq '';

    my $status = $obj->{status} // $obj->{DownstreamStatus} // $obj->{OriginStatus} // 0;
    $status = ($status =~ /\A\d{3}\z/) ? int($status) : 0;

    my $ua = '';
    if (ref($req->{headers}) eq 'HASH') {
        my $uav = $req->{headers}{'User-Agent'} // $req->{headers}{'user-agent'};
        $ua = ref($uav) eq 'ARRAY' ? ($uav->[0] // '') : ($uav // '');
    }
    $ua ||= $obj->{http_user_agent} // $obj->{user_agent} // $obj->{'request_User-Agent'} // '';

    my $dom = _clean_vhost($req->{host} // $obj->{host} // $obj->{server_name} // $obj->{RequestHost} // '');
    $dom = infer_domain_from_path($source_path) if $dom eq '';

    return {
        ip         => $ip,
        domain     => $dom,
        timestamp  => ($obj->{ts} // $obj->{time_iso8601} // $obj->{time} // $obj->{StartUTC} // ''),
        method     => $method,
        target     => $target,
        protocol   => ($req->{proto} // $obj->{RequestProtocol} // 'HTTP/1.1'),
        status     => $status,
        user_agent => $ua,
        source     => defined $source_path ? $source_path : '',
    };
}

1;
