package TrapGuard::LogParser;

use strict;
use warnings;
use File::Basename qw(basename);
use JSON::PP ();
use TrapGuard::Config ();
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
my $RE_HAPROXY  = qr{\b([0-9A-Fa-f:.]+):\d+\s+\[([^\]]+)\]\s+\S+\s+\S+\s+-?\d+/-?\d+/-?\d+/-?\d+/-?\d+\s+(\d{3})\s+\d+\s+.*"((?:\\.|[^"\\])*)"};
my $RE_IIS_W3C  = qr{\A(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+([A-Z]+)\s+(\S+)\s+(\S+)\s+\d+\s+\S+\s+([0-9A-Fa-f:.]+)\s+(\S+)\s+(?:\S+\s+)?(\d{3})\b};
my $MAX_LINE_LEN = 65536;
my %DOMAIN_PATH_CACHE;

sub _sanitize_utf8_ctrl {
    my ($s) = @_;
    return '' unless defined $s;
    # Strip NUL and C0 control bytes (keep tab/space) so invalid log bytes never poison parsers/JSON
    $s =~ tr/\x00-\x08\x0b\x0c\x0e-\x1f\x7f//d;
    return $s;
}

sub parse_line {
    my ($line, $source_path, $custom_re) = @_;
    return undef unless defined $line && $line ne '';

    $line = substr($line, 0, $MAX_LINE_LEN) if length($line) > $MAX_LINE_LEN;
    $line =~ s/\r?\n\z//;
    return undef if $line eq '';
    $line = _sanitize_utf8_ctrl($line) if $line =~ /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;

    # Optional custom regex log-format override with named captures:
    # (?<ip>...), (?<method>...), (?<target>...), (?<status>...), (?<ua>...), (?<domain>...)
    if (defined $custom_re && ref($custom_re) eq 'Regexp') {
        if ($line =~ $custom_re) {
            my %cap = %+;
            my $ip = TrapGuard::IP::normalize_ip($cap{ip});
            if (defined $ip && defined $cap{target} && $cap{target} ne '') {
                my $dom = _clean_vhost($cap{domain} // '');
                $dom = infer_domain_from_path($source_path) if $dom eq '';
                return {
                    ip         => $ip,
                    domain     => $dom,
                    timestamp  => ($cap{ts} // $cap{timestamp} // ''),
                    method     => uc($cap{method} // 'GET'),
                    target     => $cap{target},
                    protocol   => ($cap{protocol} // 'HTTP/1.1'),
                    status     => (defined $cap{status} && $cap{status} =~ /\A\d{3}\z/) ? int($cap{status}) : 0,
                    user_agent => ($cap{ua} // $cap{user_agent} // ''),
                    source     => defined $source_path ? $source_path : '',
                };
            }
        }
    }

    # Native JSON access logs (NGINX JSON / Caddy JSON / Traefik JSON / Envoy / OpenResty / Kong)
    if (substr($line, 0, 1) eq '{') {
        return _parse_json_line($line, $source_path);
    }

    # Skip W3C comment header lines early
    return undef if substr($line, 0, 1) eq '#';

    # Fast short-circuit on internal loopback healthcheck lines before regex/hash allocation (#1036)
    if ((substr($line, 0, 10) eq '127.0.0.1 ' || substr($line, 0, 4) eq '::1 ')
        && (index($line, '"GET /healthz ') >= 0 || index($line, '"GET /ping ') >= 0 || index($line, '"GET /server-status ') >= 0))
    {
        return undef;
    }

    # Cheap index() pre-screen: valid HTTP access/proxy lines always contain a space and quote (except IIS W3C) (#1043)
    return undef if index($line, ' ') < 0;

    # IIS W3C Extended log format (YYYY-MM-DD HH:MM:SS s-ip cs-method cs-uri-stem cs-uri-query ...)
    if ($line =~ /\A\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+/ && $line =~ $RE_IIS_W3C) {
        my ($ts, $m, $stem, $qs, $raw_ip, $ua, $st) = ($1, $2, $3, $4, $5, $6, $7);
        my $ip = TrapGuard::IP::normalize_ip($raw_ip);
        if (defined $ip) {
            my $target = (defined $qs && $qs ne '-' && $qs ne '') ? "$stem?$qs" : $stem;
            $ua = '' if !defined $ua || $ua eq '-';
            $ua =~ tr/+/ /;
            return {
                ip         => $ip,
                domain     => infer_domain_from_path($source_path),
                timestamp  => $ts,
                method     => uc($m),
                target     => $target,
                protocol   => 'HTTP/1.1',
                status     => int($st),
                user_agent => $ua,
                source     => defined $source_path ? $source_path : '',
            };
        }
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

    # Format 4: HAProxy HTTP log format (syslog prefix + client_ip:port [ts] fe be/srv timers status bytes ... "METHOD /path HTTP/1.1")
    if (!defined $ip_raw && index($line, 'haproxy') >= 0 && $line =~ $RE_HAPROXY) {
        my ($tok_ip, $ts, $st, $req) = ($1, $2, $3, $4);
        my $norm_h = TrapGuard::IP::normalize_ip($tok_ip);
        if (defined $norm_h) {
            $ip_raw    = $norm_h;
            $timestamp = $ts;
            $request   = $req;
            $status    = $st;
            $tail      = '';
        }
    }

    # Format 5: AWS ALB access log format (http|https|h2 <iso_ts> app/... <client_ip>:<port> ... <elb_status> ... "METHOD https://host:443/path HTTP/2.0" "UA")
    if (!defined $ip_raw && $line =~ m{\A(?:https?|h2|ws|wss)\s+(\d{4}-\d{2}-\d{2}T\S+)\s+\S+\s+([0-9A-Fa-f:.]+):\d+\s+\S+\s+[\d.\-]+\s+[\d.\-]+\s+[\d.\-]+\s+(\d{3})\s+\S+\s+\d+\s+\d+\s+"((?:\\.|[^"\\])*)"\s+"((?:\\.|[^"\\]*))"}) {
        my ($ts, $tok_ip, $st, $req, $ua) = ($1, $2, $3, $4, $5);
        my $norm_alb = TrapGuard::IP::normalize_ip($tok_ip);
        if (defined $norm_alb && $req =~ $RE_REQ) {
            my ($m, $t, $proto) = ($1, $2, $3 // 'HTTP/1.1');
            my $dom = infer_domain_from_path($source_path);
            if ($t =~ m{\Ahttps?://([^/:?#]+)(?::\d+)?(/.*)\z}i) {
                $dom = _clean_vhost($1) || $dom;
                $t   = $2;
            }
            return {
                ip         => $norm_alb,
                domain     => $dom,
                timestamp  => $ts,
                method     => uc($m),
                target     => $t,
                protocol   => $proto,
                status     => int($st),
                user_agent => ($ua eq '-' ? '' : $ua),
                source     => defined $source_path ? $source_path : '',
            };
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

    # Extract response byte length, User-Agent, Referer & optional JA3/JA4 from combined log tail
    my $bytes = 0;
    my $referer = '';
    my $user_agent = '';
    my ($ja3, $ja4) = ('', '');
    my $duration_sec = undef;
    if (defined $tail && $tail ne '') {
        $bytes = int($1) if $tail =~ /\A\s+(\d+)\b/;
        if (index($tail, '"') >= 0 && $tail =~ /"((?:\\.|[^"\\])*)"\s+"((?:\\.|[^"\\])*)"/) {
            ($referer, $user_agent) = ($1, $2);
            $user_agent =~ s/\\"/"/g if index($user_agent, '\\"') >= 0;
        }
        if ($tail =~ /\bja3=([0-9a-fA-F]{32})\b/i) {
            $ja3 = lc($1);
        }
        if ($tail =~ /\bja4=([a-z0-9_]{10,64})\b/i) {
            $ja4 = lc($1);
        }
        if ($tail =~ /\b(?:rt|request_time|duration)=([0-9]+(?:\.[0-9]+)?)\b/i) {
            $duration_sec = $1 + 0;
        }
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
        bytes      => $bytes,
        referer    => $referer,
        user_agent => $user_agent,
        ($ja3 ne '' ? (ja3 => $ja3) : ()),
        ($ja4 ne '' ? (ja4 => $ja4) : ()),
        (defined $duration_sec ? (duration_sec => $duration_sec) : ()),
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
    my $obj = eval { TrapGuard::Config::json_codec(0)->decode($line) };
    return undef if $@ || ref($obj) ne 'HASH';

    # Docker container stdout JSON-file log driver wrapper: {"log":"<inner access line>\n","stream":"stdout","time":"..."}
    if (defined $obj->{log} && !ref($obj->{log}) && defined $obj->{stream} && !defined $obj->{remote_addr} && !defined $obj->{ClientIP}) {
        return parse_line($obj->{log}, $source_path);
    }

    my $req = ref($obj->{request}) eq 'HASH' ? $obj->{request} : {};

    # Client IP: Caddy, NGINX, Traefik, Envoy, OpenResty/Kong, Cloudflare Logpush (ClientIP)
    my $raw_ip = $req->{client_ip} // $req->{remote_ip} // $obj->{remote_addr}
              // $obj->{ClientIP} // $obj->{ClientHost} // $obj->{ClientAddr} // $obj->{downstream_remote_address}
              // $obj->{client_ip} // $obj->{client_addr} // $obj->{ip};
    if (defined $raw_ip) {
        $raw_ip =~ s/:\d+\z// if $raw_ip =~ /\A\d+\.\d+\.\d+\.\d+:\d+\z/;
        $raw_ip =~ s/\A\[([^\]]+)\](?::\d+)?\z/$1/;
    }
    my $ip = TrapGuard::IP::normalize_ip($raw_ip);
    return undef unless defined $ip;

    my $method = uc($req->{method} // $obj->{request_method} // $obj->{ClientRequestMethod} // $obj->{method} // $obj->{RequestMethod} // '');
    my $target = $req->{uri} // $obj->{request_uri} // $obj->{ClientRequestURI} // $obj->{uri} // $obj->{RequestPath} // '';

    # Handle NGINX JSON combined "request": "GET /path HTTP/1.1"
    if (($method eq '' || $target eq '') && defined $obj->{request} && !ref($obj->{request})) {
        if ($obj->{request} =~ m{\A([A-Z]+)\s+(.+?)(?:\s+(HTTP/[0-9.]+))?\z}) {
            $method ||= $1;
            $target ||= $2;
        }
    }
    return undef if $method eq '' || $target eq '';

    my $resp = ref($obj->{response}) eq 'HASH' ? $obj->{response} : {};
    my $status = $obj->{status} // $resp->{status} // $obj->{EdgeResponseStatus} // $obj->{DownstreamStatus} // $obj->{OriginStatus} // 0;
    $status = ($status =~ /\A\d{3}\z/) ? int($status) : 0;

    my $ua = '';
    if (ref($req->{headers}) eq 'HASH') {
        my $uav = $req->{headers}{'User-Agent'} // $req->{headers}{'user-agent'};
        $ua = ref($uav) eq 'ARRAY' ? ($uav->[0] // '') : ($uav // '');
    }
    $ua ||= $obj->{http_user_agent} // $obj->{ClientRequestUserAgent} // $obj->{user_agent} // $obj->{'request_User-Agent'} // '';

    my $dom = _clean_vhost($req->{host} // $obj->{host} // $obj->{ClientRequestHost} // $obj->{server_name} // $obj->{RequestHost} // '');
    $dom = infer_domain_from_path($source_path) if $dom eq '';

    my $ja3  = lc($obj->{ja3}  // $obj->{ssl_ja3}  // $obj->{tls_ja3}  // $obj->{ClientRequestJA3}  // '');
    my $ja4  = lc($obj->{ja4}  // $obj->{ssl_ja4}  // $obj->{tls_ja4}  // $obj->{ClientRequestJA4}  // '');
    my $ja4h = lc($obj->{ja4h} // $obj->{http_ja4h} // $obj->{ClientRequestJA4H} // '');
    my $ja4t = lc($obj->{ja4t} // $obj->{tcp_ja4t}  // $obj->{ClientRequestJA4T} // '');
    $ja3  = '' unless $ja3  =~ /\A[0-9a-f]{32}\z/;
    $ja4  = '' unless $ja4  =~ /\A[a-z0-9_]{10,64}\z/;
    $ja4h = '' unless $ja4h =~ /\A[a-z0-9_]{8,64}\z/;
    $ja4t = '' unless $ja4t =~ /\A[0-9_\-]{5,64}\z/;
    my $tcp_rtt = defined $obj->{tcp_rtt_ms} ? ($obj->{tcp_rtt_ms} + 0) : undef;
    my $app_rtt = defined $obj->{app_rtt_ms} ? ($obj->{app_rtt_ms} + 0) : undef;
    my $catchall = $obj->{vhost_catchall} ? 1 : 0;
    my $sig_input = $obj->{signature_input} // $obj->{'http_signature_input'} // '';
    my $sig_agent = $obj->{signature_agent} // $obj->{'http_signature_agent'} // '';

    return {
        ip         => $ip,
        domain     => $dom,
        timestamp  => ($obj->{ts} // $obj->{EdgeStartTimestamp} // $obj->{time_iso8601} // $obj->{time} // $obj->{StartUTC} // ''),
        method     => $method,
        target     => $target,
        protocol   => ($req->{proto} // $obj->{ClientRequestProtocol} // $obj->{RequestProtocol} // 'HTTP/1.1'),
        status     => $status,
        user_agent => $ua,
        ($ja3  ne '' ? (ja3  => $ja3)  : ()),
        ($ja4  ne '' ? (ja4  => $ja4)  : ()),
        ($ja4h ne '' ? (ja4h => $ja4h) : ()),
        ($ja4t ne '' ? (ja4t => $ja4t) : ()),
        (defined $tcp_rtt ? (tcp_rtt_ms => $tcp_rtt) : ()),
        (defined $app_rtt ? (app_rtt_ms => $app_rtt) : ()),
        ($catchall ? (vhost_catchall => 1) : ()),
        ($sig_input ne '' ? (signature_input => $sig_input) : ()),
        ($sig_agent ne '' ? (signature_agent => $sig_agent) : ()),
        source     => defined $source_path ? $source_path : '',
    };
}

# ModSecurity audit/error log correlation parser (extracts client IP, rule ID & URI)
sub parse_modsec_line {
    my ($line, $source_path) = @_;
    return undef unless defined $line && index($line, 'ModSecurity') >= 0;
    my ($raw_ip, $id, $uri) = ('', '', '/');
    $raw_ip = $1 if $line =~ /\[client\s+([0-9A-Fa-f:.]+)(?::\d+)?\]/i || $line =~ /\bclient:\s*([0-9A-Fa-f:.]+)/i;
    my $ip = TrapGuard::IP::normalize_ip($raw_ip);
    return undef unless defined $ip;
    $id  = $1 if $line =~ /\[id\s+"(\d+)"\]/i;
    $uri = $1 if $line =~ /\[uri\s+"([^"]+)"\]/i;
    return {
        ip      => $ip,
        rule_id => $id,
        uri     => $uri,
        source  => ($source_path // ''),
    };
}

# Multi-protocol companion auth-log parser (SSH sshd, Exim, Dovecot, Pure-FTPd/ProFTPD)
sub parse_auth_line {
    my ($line, $source_path) = @_;
    return undef unless defined $line && $line ne '';
    my ($proto, $raw_ip);
    if ($line =~ /\bsshd\[\d+\]:.*(?:Failed password|Invalid user|authentication failure).*\bfrom\s+([0-9A-Fa-f:.]+)/i) {
        ($proto, $raw_ip) = ('ssh', $1);
    }
    elsif ($line =~ /\b(?:dovecot|imap-login|pop3-login).*(?:auth failed|Aborted login).*rip=([0-9A-Fa-f:.]+)/i) {
        ($proto, $raw_ip) = ('mail', $1);
    }
    elsif ($line =~ /\bauthenticator failed\b.*\[([0-9A-Fa-f:.]+)\]/i) {
        ($proto, $raw_ip) = ('exim', $1);
    }
    elsif ($line =~ /\b(?:pure-ftpd|proftpd).*?\((?:\?@)?([0-9A-Fa-f:.]{7,45})\).*(?:Authentication failed|Login failed)/i
        || $line =~ /\b(?:pure-ftpd|proftpd).*(?:Authentication failed|Login failed).*?([0-9A-Fa-f:.]{7,45})/i)
    {
        ($proto, $raw_ip) = ('ftp', $1);
    }
    return undef unless defined $proto && defined $raw_ip;
    my $ip = TrapGuard::IP::normalize_ip($raw_ip);
    return undef unless defined $ip;
    return {
        ip     => $ip,
        proto  => $proto,
        source => ($source_path // ''),
    };
}

# Zero-allocation hot-loop log parser (#695): reuses caller-supplied scratch hashref
# and uses index()/substr() splitting on the common Apache/NGINX combined fast path,
# avoiding per-line hash and regex-capture allocations. Falls back to parse_line() for
# JSON, IIS W3C, HAProxy, vhost-prefixed, or custom-regex formats.
sub parse_line_into {
    my ($line, $source_path, $out, $custom_re) = @_;
    return undef unless defined $line && $line ne '';
    $out = {} unless ref($out) eq 'HASH';

    $line = substr($line, 0, $MAX_LINE_LEN) if length($line) > $MAX_LINE_LEN;
    $line = _sanitize_utf8_ctrl($line) if $line =~ /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;

    if (!defined $custom_re) {
        my $c0 = substr($line, 0, 1);
        if ($c0 ne '{' && $c0 ne '#') {
            # Fast loopback healthcheck short-circuit before touching scratch hash
            if (($c0 eq '1' && substr($line, 0, 10) eq '127.0.0.1 ') || ($c0 eq ':' && substr($line, 0, 4) eq '::1 ')) {
                return undef if index($line, '"GET /healthz ') >= 0
                             || index($line, '"GET /ping ') >= 0
                             || index($line, '"GET /server-status ') >= 0;
            }
            my $sp1 = index($line, ' ');
            my $lb  = $sp1 > 0 ? index($line, ' [', $sp1) : -1;
            if ($lb > $sp1) {
                my $ip_raw = substr($line, 0, $sp1);
                # Confirm standard Combined/Common format (no vhost column before IP: "IP ident user [ts]")
                my $between = substr($line, $sp1 + 1, $lb - $sp1 - 1);
                my $sp_b = index($between, ' ');
                my $is_std_ip_col = ($sp_b > 0 && index($between, ' ', $sp_b + 1) < 0)
                    && (index($ip_raw, ':') < 0 || $ip_raw =~ /\A\[?[0-9a-fA-F:]+\]?\z/);
                if ($is_std_ip_col) {
                    my $rb = index($line, '] "', $lb + 2);
                    if ($rb > $lb + 2) {
                        my $rq_start = $rb + 3;
                        my $rq_end   = index($line, '" ', $rq_start);
                        # Ensure no escaped quote inside request line on fast path
                        if ($rq_end > $rq_start && index(substr($line, $rq_start, $rq_end - $rq_start), '\\"') < 0) {
                            my $req_str = substr($line, $rq_start, $rq_end - $rq_start);
                            my $msp = index($req_str, ' ');
                            if ($msp > 0) {
                                my $method = substr($req_str, 0, $msp);
                                my $rest   = substr($req_str, $msp + 1);
                                my ($target, $proto) = ($rest, '');
                                my $hidx = rindex($rest, ' HTTP/');
                                if ($hidx > 0) {
                                    $target = substr($rest, 0, $hidx);
                                    $proto  = substr($rest, $hidx + 1);
                                }
                                my $ip = TrapGuard::IP::normalize_ip($ip_raw);
                                if (defined $ip && $method =~ /\A[A-Z]+\z/ && $target ne '') {
                                    my $tail = substr($line, $rq_end + 2);
                                    $tail =~ s/\r?\n\z//;
                                    my $st_sp = index($tail, ' ');
                                    my $st_s  = $st_sp > 0 ? substr($tail, 0, $st_sp) : $tail;
                                    my $status = (length($st_s) == 3 && $st_s =~ /\A\d{3}\z/) ? int($st_s) : 0;
                                    my $bytes = 0;
                                    my $referer = '';
                                    my $ua = '';
                                    my ($ja3, $ja4, $ja4h, $ja4t, $dur, $tcp_rtt, $app_rtt) = ('', '', '', '', undef, undef, undef);
                                    if ($st_sp > 0) {
                                        my $after_st = substr($tail, $st_sp + 1);
                                        my $bsp = index($after_st, ' ');
                                        my $b_s = $bsp > 0 ? substr($after_st, 0, $bsp) : $after_st;
                                        $bytes = int($b_s) if $b_s =~ /\A\d+\z/;
                                        if ($bsp > 0 && index($after_st, '"', $bsp) >= 0) {
                                            if ($after_st =~ /"((?:\\.|[^"\\])*)"\s+"((?:\\.|[^"\\])*)"/) {
                                                ($referer, $ua) = ($1, $2);
                                                $ua =~ s/\\"/"/g if index($ua, '\\"') >= 0;
                                            }
                                            $ja3  = lc($1) if index($after_st, 'ja3=')  >= 0 && $after_st =~ /\bja3=([0-9a-fA-F]{32})\b/i;
                                            $ja4  = lc($1) if index($after_st, 'ja4=')  >= 0 && $after_st =~ /\bja4=([a-z0-9_]{10,64})\b/i;
                                            $ja4h = lc($1) if index($after_st, 'ja4h=') >= 0 && $after_st =~ /\bja4h=([a-z0-9_]{8,64})\b/i;
                                            $ja4t = lc($1) if index($after_st, 'ja4t=') >= 0 && $after_st =~ /\bja4t=([0-9_\-]{5,64})\b/i;
                                            $dur     = $1 + 0 if $after_st =~ /\b(?:rt|request_time|duration)=([0-9]+(?:\.[0-9]+)?)\b/i;
                                            $tcp_rtt = $1 + 0 if index($after_st, 'tcp_rtt=') >= 0 && $after_st =~ /\btcp_rtt=([0-9]+(?:\.[0-9]+)?)\b/i;
                                            $app_rtt = $1 + 0 if index($after_st, 'app_rtt=') >= 0 && $after_st =~ /\bapp_rtt=([0-9]+(?:\.[0-9]+)?)\b/i;
                                        }
                                    }
                                    my $domain;
                                    if (defined $source_path && $source_path ne '') {
                                        if (exists $DOMAIN_PATH_CACHE{$source_path}) {
                                            $domain = $DOMAIN_PATH_CACHE{$source_path};
                                        } else {
                                            %DOMAIN_PATH_CACHE = () if scalar(keys %DOMAIN_PATH_CACHE) > 2048;
                                            $domain = $DOMAIN_PATH_CACHE{$source_path} = infer_domain_from_path($source_path);
                                        }
                                    } else {
                                        $domain = 'unknown';
                                    }
                                    %{$out} = (
                                        ip         => $ip,
                                        domain     => $domain,
                                        timestamp  => substr($line, $lb + 2, $rb - $lb - 2),
                                        method     => $method,
                                        target     => $target,
                                        protocol   => $proto,
                                        status     => $status,
                                        bytes      => $bytes,
                                        referer    => $referer,
                                        user_agent => $ua,
                                        source     => defined $source_path ? $source_path : '',
                                    );
                                    $out->{ja3}  = $ja3  if $ja3  ne '';
                                    $out->{ja4}  = $ja4  if $ja4  ne '';
                                    $out->{ja4h} = $ja4h if $ja4h ne '';
                                    $out->{ja4t} = $ja4t if $ja4t ne '';
                                    $out->{duration_sec} = $dur     if defined $dur;
                                    $out->{tcp_rtt_ms}   = $tcp_rtt if defined $tcp_rtt;
                                    $out->{app_rtt_ms}   = $app_rtt if defined $app_rtt;
                                    return $out;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    my $parsed = parse_line($line, $source_path, $custom_re);
    return undef unless defined $parsed;
    %{$out} = %{$parsed};
    return $out;
}

# HAProxy PROXY protocol v1 header parser (#535)
sub parse_proxy_protocol_v1 {
    my ($line) = @_;
    return undef unless defined $line && $line =~ /\APROXY\s+(TCP4|TCP6)\s+(\S+)\s+(\S+)\s+(\d{1,5})\s+(\d{1,5})\r?\n?\z/;
    my ($proto, $src_raw, $dst_raw, $sp, $dp) = ($1, $2, $3, int($4), int($5));
    my $src = TrapGuard::IP::normalize_ip($src_raw);
    my $dst = TrapGuard::IP::normalize_ip($dst_raw);
    return undef unless defined $src && defined $dst && $sp <= 65535 && $dp <= 65535;
    return { proto => $proto, src_ip => $src, dst_ip => $dst, src_port => $sp, dst_port => $dp };
}

# HTTP/2 Rapid Reset (CVE-2023-44487) NGINX/Apache error-log parser (#741)
sub parse_http2_reset_line {
    my ($line) = @_;
    return undef unless defined $line && $line =~ /(?:client prematurely closed|HTTP\/2.*RST_STREAM|too many.*reset|h2_stream.*reset)/i;
    my $raw_ip;
    $raw_ip = $1 if $line =~ /\bclient:\s*([0-9A-Fa-f:.]+)/i || $line =~ /\[client\s+([0-9A-Fa-f:.]+)(?::\d+)?\]/i;
    my $ip = TrapGuard::IP::normalize_ip($raw_ip);
    return defined $ip ? { ip => $ip, event => 'http2_rapid_reset' } : undef;
}

# DNS amplification / recursion abuse correlation parser for BIND/PowerDNS logs (#745)
sub parse_dns_abuse_line {
    my ($line) = @_;
    return undef unless defined $line && $line ne '';
    if ($line =~ /\bclient(?:\s+\@0x[0-9a-f]+)?\s+([0-9A-Fa-f:.]+)#\d+.*\b(?:ANY|RRSIG|DNSKEY|query\s*\(cache\)\s*'[^']*'\s*denied|REFUSED)\b/i) {
        my $ip = TrapGuard::IP::normalize_ip($1);
        return defined $ip ? { ip => $ip, event => 'dns_amplification_probe', proto => 'dns' } : undef;
    }
    return undef;
}

# cPanel cpsrvd login brute-force log parser (/usr/local/cpanel/logs/login_log, #598)
sub parse_cpsrvd_line {
    my ($line, $source_path) = @_;
    return undef unless defined $line && $line ne '';
    if ($line =~ /\A\[[^\]]+\]\s+info\s+\[(?:cpsrvd|whostmgrd|webmaild|cpaneld)\]\s+([0-9A-Fa-f:.]+)\s+-\s+(\S+)\s+FAILED LOGIN\b/i
        || $line =~ /\A([0-9A-Fa-f:.]+)\s+-\s+(\S+)\s+\[[^\]]+\]\s+FAILED LOGIN\s+(?:cpaneld|whostmgrd|webmaild|cpsrvd)/i)
    {
        my ($raw_ip, $user) = ($1, $2);
        my $ip = TrapGuard::IP::normalize_ip($raw_ip);
        return defined $ip ? { ip => $ip, proto => 'cpsrvd', user => $user, source => ($source_path // '') } : undef;
    }
    return undef;
}

# Dynamic log-format auto-probing & sample-line diagnostics (#90)
sub probe_log_format {
    my ($lines) = @_;
    $lines = [] unless ref($lines) eq 'ARRAY';
    my (%counts, @samples);
    my $total = 0;
    my $matched = 0;
    for my $ln (@{$lines}) {
        next unless defined $ln && $ln =~ /\S/;
        $total++;
        my $fmt = 'unknown';
        my $parsed;
        if ($ln =~ /\A\s*\{/) {
            $parsed = parse_line($ln, 'probe.local');
            $fmt = 'json_access' if $parsed;
        }
        elsif ($ln =~ /\A\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+/) {
            $parsed = parse_line($ln, 'probe.local');
            $fmt = 'iis_w3c' if $parsed;
        }
        elsif ($parsed = parse_line($ln, 'probe.local')) {
            $fmt = ($ln =~ /\bhaproxy\[\d+\]:/i) ? 'haproxy_http' : 'combined_access';
        }
        elsif ($parsed = parse_cpsrvd_line($ln, 'probe')) {
            $fmt = 'cpanel_cpsrvd';
        }
        elsif ($parsed = parse_auth_line($ln, 'probe')) {
            $fmt = 'auth_' . ($parsed->{proto} || 'generic');
        }
        elsif ($parsed = parse_modsec_line($ln, 'probe')) {
            $fmt = 'modsecurity';
        }
        elsif ($parsed = parse_dns_abuse_line($ln)) {
            $fmt = 'dns_abuse';
        }
        $counts{$fmt}++;
        if ($parsed) {
            $matched++;
            push @samples, { format => $fmt, ip => $parsed->{ip}, path => ($parsed->{path} // $parsed->{uri} // '') }
                if @samples < 5;
        }
    }
    my ($top_fmt) = sort { $counts{$b} <=> $counts{$a} } grep { $_ ne 'unknown' } keys %counts;
    $top_fmt ||= 'unknown';
    return {
        detected_format => $top_fmt,
        total_lines     => $total,
        matched_lines   => $matched,
        match_pct       => $total ? sprintf('%.1f', ($matched * 100.0) / $total) + 0 : 0,
        format_counts   => \%counts,
        samples         => \@samples,
    };
}

1;
