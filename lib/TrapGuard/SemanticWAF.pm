package TrapGuard::SemanticWAF;

use strict;
use warnings;
use MIME::Base64 qw(decode_base64);

# TrapGuard v8.0.0 Semantic AST/Grammar WAF Engine (SafeLine + Coraza/CRS v4 inspired)
# Zero external dependencies, strictly bounded & ReDoS-immune (linear-time lexing).
#
# Provides:
#   - Multi-pass canonical payload decoding (URL, hex, unicode, HTML entities, SQL inline comments, base64 probes)
#   - Context-aware SQL token-sequence grammar analyzer (low FP on natural English prose)
#   - Shell command-pipeline AST detector
#   - PHP stream-wrapper / eval / object-injection analyzer
#   - NoSQL / MongoDB operator injection detector ($ne, $gt, $where, $regex, $exists, $elemMatch)
#   - XSS / DOM event-handler & URI-scheme lexer
#   - SSTI / JNDI / EL / XXE grammar analyzer
#   - Dual paranoia scoring: blocking `paranoia_level` (1..4) + shadow `detection_paranoia_level` (1..4)
#   - Continuous 1..99 Attack Score + explainable findings
#   - Polyglot file-upload magic-byte vs. extension inspector

my $MAX_INPUT_LEN = 8192;

my %SQL_KEYWORDS = map { $_ => 1 } qw(
    select union from where drop alter delete insert update create replace truncate
    exec execute declare cast convert having group order limit offset into outfile
    dumpfile load_file information_schema sleep benchmark pg_sleep waitfor delay
    extractvalue updatexml concat group_concat char ascii hex unhex md5 sha1
    xp_cmdshell sp_executesql
);

my %SHELL_EXEC_VERBS = map { $_ => 1 } qw(
    cat id whoami uname pwd ls env printenv curl wget fetch nc ncat netcat socat
    bash sh dash zsh ksh ash python python3 perl ruby php lua awk sed base64
    chmod chown chattr crontab useradd passwd sudo su mkfifo mknod telnet ping
    nslookup dig host tar gzip gunzip dd head tail xxd od
);

sub new {
    my ($class, %opts) = @_;
    my $pl  = int($opts{paranoia_level}           // 1);
    my $dpl = int($opts{detection_paranoia_level} // 2);
    $pl  = 1 if $pl  < 1; $pl  = 4 if $pl  > 4;
    $dpl = $pl if $dpl < $pl; $dpl = 4 if $dpl > 4;

    my $mode = lc($opts{mode} // 'balance');
    $mode = 'balance' unless $mode eq 'audit' || $mode eq 'balance' || $mode eq 'strict';

    my $block_score = defined $opts{block_score}
        ? int($opts{block_score})
        : ($mode eq 'strict' ? 50 : 70);
    $block_score = 20 if $block_score < 20;
    $block_score = 99 if $block_score > 99;

    return bless {
        mode                     => $mode,
        paranoia_level           => $pl,
        detection_paranoia_level => $dpl,
        block_score              => $block_score,
        domain_overrides         => (ref($opts{domain_overrides}) eq 'HASH' ? $opts{domain_overrides} : {}),
        uri_overrides            => (ref($opts{uri_overrides})    eq 'HASH' ? $opts{uri_overrides}    : {}),
        param_exclusions         => (ref($opts{param_exclusions}) eq 'ARRAY'
                                        ? { map { lc($_) => 1 } @{$opts{param_exclusions}} }
                                        : (ref($opts{param_exclusions}) eq 'HASH' ? $opts{param_exclusions} : {})),
        cms_profile              => ($opts{cms_profile} // ''),
    }, $class;
}

# Bounded multi-pass payload decoder catching URL, double-URL, %uXXXX, \xNN, HTML entities,
# SQL inline comments (/*!50000UNION*/), and Base64-wrapped payloads.
sub decode_payload {
    my ($raw) = @_;
    return '' unless defined $raw && $raw ne '';
    my $s = length($raw) > $MAX_INPUT_LEN ? substr($raw, 0, $MAX_INPUT_LEN) : $raw;

    # Strip NUL bytes & carriage returns
    $s =~ tr/\x00\r//d;

    # Up to 3 URL-decode passes (bounded)
    for (1 .. 3) {
        my $prev = $s;
        $s =~ s/\+/ /g if index($s, '=') >= 0 || index($s, '&') >= 0;
        $s =~ s/%u([0-9a-fA-F]{4})/chr(hex($1) & 0xFF)/ge if index($s, '%u') >= 0 || index($s, '%U') >= 0;
        $s =~ s/%([0-9a-fA-F]{2})/chr(hex($1))/ge if index($s, '%') >= 0;
        last if $s eq $prev;
    }

    # Hex & Unicode escapes (\x41, \u0041)
    if (index($s, '\\') >= 0) {
        $s =~ s/\\x([0-9a-fA-F]{2})/chr(hex($1))/ge;
        $s =~ s/\\u([0-9a-fA-F]{4})/chr(hex($1) & 0xFF)/ge;
    }

    # HTML numeric & common named entities
    if (index($s, '&') >= 0) {
        $s =~ s/&#x([0-9a-fA-F]{1,4});?/chr(hex($1) & 0xFF)/gei;
        $s =~ s/&#([0-9]{1,5});?/chr(int($1) & 0xFF)/ge;
        $s =~ s/&lt;/</gi;
        $s =~ s/&gt;/>/gi;
        $s =~ s/&quot;/"/gi;
        $s =~ s/&apos;/'/gi;
        $s =~ s/&amp;/&/gi;
    }

    # Unicode fullwidth ASCII homoglyph normalization (UTF-8 EF BC 81 .. EF BD 9E -> ASCII 0x21..0x7E) (#1609)
    if (index($s, "\xef\xbc") >= 0 || index($s, "\xef\xbd") >= 0) {
        $s =~ s/\xef\xbc([\x81-\xbf])/chr(ord($1) - 0x60)/ge;
        $s =~ s/\xef\xbd([\x80-\x9e])/chr(ord($1) - 0x20)/ge;
    }

    $s =~ tr/\x00//d;
    return $s;
}

# Unwrap SQL inline versioned comments /*!50000UNION*/ -> UNION and /**/ -> space
sub _normalize_sql_comments {
    my ($s) = @_;
    $s =~ s{/\*!\d*\s*([^*]*?)\*/}{ $1 }gs;
    $s =~ s{/\*[^*]*\*+(?:[^/*][^*]*\*+)*/}{ }gs;
    return $s;
}

# Deterministic linear-time SQL lexer producing token classes
sub tokenize_sql {
    my ($input) = @_;
    return [] unless defined $input && $input ne '';
    my $s = _normalize_sql_comments($input);
    my @toks;
    my $pos = 0;
    my $len = length($s);

    while ($pos < $len && scalar(@toks) < 256) {
        my $sub = substr($s, $pos);
        if ($sub =~ /\A\s+/) {
            $pos += $+[0];
        }
        elsif ($sub =~ /\A(?:--(?:\s|$|\z)|#)/) {
            push @toks, ['COMMENT', substr($sub, 0, $+[0])];
            last;
        }
        elsif ($sub =~ /\A'((?:''|\\.|[^'\\])*)'/ || $sub =~ /\A"((?:""|\\.|[^"\\])*)"/) {
            push @toks, ['STR', lc($1)];
            $pos += $+[0];
        }
        elsif ($sub =~ /\A['"]/) {
            push @toks, ['QUOTE', substr($sub, 0, 1)];
            $pos += 1;
        }
        elsif ($sub =~ /\A0x[0-9a-fA-F]{4,}/) {
            push @toks, ['HEX', lc(substr($sub, 0, $+[0]))];
            $pos += $+[0];
        }
        elsif ($sub =~ /\A\d+(?:\.\d+)?/) {
            push @toks, ['NUM', substr($sub, 0, $+[0])];
            $pos += $+[0];
        }
        elsif ($sub =~ /\A(<=|>=|<>|!=|=|<|>|\|\||&&)/) {
            push @toks, ['OP', $1];
            $pos += $+[0];
        }
        elsif ($sub =~ /\A([(),;])/) {
            my $ch = $1;
            my $kind = $ch eq ';' ? 'SEMI' : ($ch eq '(' ? 'LPAREN' : ($ch eq ')' ? 'RPAREN' : 'COMMA'));
            push @toks, [$kind, $ch];
            $pos += 1;
        }
        elsif ($sub =~ /\A([A-Za-z_][A-Za-z0-9_.\$]*)/) {
            my $w  = lc($1);
            my $wl = $+[0];
            if ($w eq 'or' || $w eq 'and' || $w eq 'xor') {
                push @toks, ['LOGIC', $w];
            }
            elsif ($SQL_KEYWORDS{$w}) {
                push @toks, ['KW', $w];
            }
            else {
                push @toks, ['IDENT', $w];
            }
            $pos += $wl;
        }
        else {
            push @toks, ['SYM', substr($sub, 0, 1)];
            $pos += 1;
        }
    }
    return \@toks;
}

# Semantic SQLi AST/grammar check — avoids matching ordinary English prose
sub analyze_sql {
    my ($decoded) = @_;
    my @hits;
    my $toks = tokenize_sql($decoded);
    my $n = scalar(@{$toks});
    return \@hits if $n < 2;

    for (my $i = 0; $i < $n; $i++) {
        my ($t0, $v0) = @{$toks->[$i]};

        # 1. UNION [ALL|DISTINCT] SELECT
        if ($t0 eq 'KW' && $v0 eq 'union') {
            for my $j ($i + 1 .. ($i + 3 < $n ? $i + 3 : $n - 1)) {
                if ($toks->[$j][0] eq 'KW' && $toks->[$j][1] eq 'select') {
                    push @hits, { category => 'sqli', rule => 'semantic-sqli:union-select', score => 92, pl => 1, detail => 'SQL AST UNION..SELECT clause' };
                    last;
                }
            }
        }

        # 2. Time-based / error-based SQL functions with call parens: SLEEP(5), BENCHMARK(100000, ...), PG_SLEEP(5), EXTRACTVALUE(...), UPDATEXML(...)
        if ($t0 eq 'KW' && ($v0 eq 'sleep' || $v0 eq 'benchmark' || $v0 eq 'pg_sleep' || $v0 eq 'extractvalue' || $v0 eq 'updatexml' || $v0 eq 'load_file')
            && $i + 1 < $n && $toks->[$i + 1][0] eq 'LPAREN')
        {
            push @hits, { category => 'sqli', rule => "semantic-sqli:func-$v0", score => 90, pl => 1, detail => "SQL AST dangerous function call $v0()" };
        }

        # 3. WAITFOR DELAY '...'
        if ($t0 eq 'KW' && $v0 eq 'waitfor' && $i + 1 < $n && $toks->[$i + 1][0] eq 'KW' && $toks->[$i + 1][1] eq 'delay') {
            push @hits, { category => 'sqli', rule => 'semantic-sqli:waitfor-delay', score => 92, pl => 1, detail => 'SQL AST WAITFOR DELAY' };
        }

        # 4. Stacked query: ; DROP/ALTER/DELETE/TRUNCATE/EXEC/UPDATE/INSERT/SELECT
        if ($t0 eq 'SEMI' && $i + 1 < $n && $toks->[$i + 1][0] eq 'KW'
            && $toks->[$i + 1][1] =~ /\A(?:drop|alter|delete|truncate|exec|execute|insert|update|select|declare|xp_cmdshell)\z/)
        {
            push @hits, { category => 'sqli', rule => 'semantic-sqli:stacked-' . $toks->[$i + 1][1], score => 90, pl => 1, detail => "SQL AST stacked statement ; $toks->[$i + 1][1]" };
        }

        # 5. Boolean tautology after quote or value: ' OR 1=1 / ' OR 'a'='a' / 1 AND 1=1 --
        if ($t0 eq 'LOGIC' && ($v0 eq 'or' || $v0 eq 'and') && $i + 3 < $n) {
            my $has_prior_quote = ($i >= 1 && ($toks->[$i - 1][0] eq 'QUOTE' || $toks->[$i - 1][0] eq 'STR' || $toks->[$i - 1][0] eq 'NUM'));
            my ($lt, $lv) = @{$toks->[$i + 1]};
            my ($ot, $ov) = @{$toks->[$i + 2]};
            my ($rt, $rv) = @{$toks->[$i + 3]};
            if ($has_prior_quote && $ot eq 'OP' && ($ov eq '=' || $ov eq '!=' || $ov eq '<>' || $ov eq '>' || $ov eq '<')
                && (($lt eq 'NUM' && $rt eq 'NUM') || ($lt eq 'STR' && $rt eq 'STR')))
            {
                my $is_taut = ($ov eq '=' && $lv eq $rv) || (($ov eq '!=' || $ov eq '<>') && $lv ne $rv);
                push @hits, {
                    category => 'sqli',
                    rule     => $is_taut ? 'semantic-sqli:boolean-tautology' : 'semantic-sqli:boolean-probe',
                    score    => $is_taut ? 88 : 65,
                    pl       => $is_taut ? 1 : 2,
                    detail   => "SQL AST boolean predicate $v0 $lv$ov$rv",
                };
            }
        }

        # 6. INFORMATION_SCHEMA / INTO OUTFILE / DUMPFILE
        if ($t0 eq 'KW' && $v0 eq 'information_schema') {
            push @hits, { category => 'sqli', rule => 'semantic-sqli:information-schema', score => 88, pl => 1, detail => 'SQL AST information_schema enumeration' };
        }
        if ($t0 eq 'KW' && $v0 eq 'into' && $i + 1 < $n && $toks->[$i + 1][0] eq 'KW' && ($toks->[$i + 1][1] eq 'outfile' || $toks->[$i + 1][1] eq 'dumpfile')) {
            push @hits, { category => 'sqli', rule => 'semantic-sqli:into-outfile', score => 95, pl => 1, detail => 'SQL AST file-write INTO OUTFILE/DUMPFILE' };
        }
        if ($t0 eq 'KW' && $v0 eq 'xp_cmdshell') {
            push @hits, { category => 'sqli', rule => 'semantic-sqli:xp-cmdshell', score => 96, pl => 1, detail => 'SQL AST MSSQL xp_cmdshell RCE' };
        }
    }
    return \@hits;
}

# Semantic Shell Command-Pipeline AST Detector
sub analyze_shell {
    my ($decoded) = @_;
    my @hits;
    return \@hits unless defined $decoded && $decoded ne '';

    # 1. Command substitution $(cmd ...) or `cmd ...`
    while ($decoded =~ /(?:\$\(\s*([A-Za-z0-9_.\/-]+)|`+\s*([A-Za-z0-9_.\/-]+))/g) {
        my $cmd = lc($1 // $2 // '');
        $cmd =~ s{\A.*/}{};
        if ($SHELL_EXEC_VERBS{$cmd}) {
            push @hits, { category => 'rce', rule => "semantic-shell:subshell-$cmd", score => 92, pl => 1, detail => "Shell command substitution invoking $cmd" };
            last;
        }
    }

    # 2. Pipeline / separator chaining: ; | && || followed by OS execution verb
    while ($decoded =~ /(?:;|\|\||&&|\|)\s*(?:\/(?:usr\/)?s?bin\/)?([a-zA-Z][a-zA-Z0-9_-]{1,16})(?:\s|%20|\$\{IFS\}|\/)/g) {
        my $cmd = lc($1);
        if ($SHELL_EXEC_VERBS{$cmd}) {
            push @hits, { category => 'rce', rule => "semantic-shell:chain-$cmd", score => 88, pl => 1, detail => "Shell pipeline chaining to $cmd" };
            last;
        }
    }

    # 3. Bash IFS evasion or /dev/tcp reverse shell
    if ($decoded =~ /\$\{IFS\}/i) {
        push @hits, { category => 'rce', rule => 'semantic-shell:ifs-evasion', score => 90, pl => 1, detail => 'Shell ${IFS} whitespace-evasion token' };
    }
    if ($decoded =~ m{/dev/(?:tcp|udp)/[0-9a-zA-Z.\-]+/\d+}i) {
        push @hits, { category => 'rce', rule => 'semantic-shell:dev-tcp-revshell', score => 98, pl => 1, detail => 'Bash /dev/tcp reverse-shell payload' };
    }
    if ($decoded =~ m{(?:^|[\s;|&])(?:/etc/passwd|/etc/shadow|/proc/self/environ)\b}i) {
        push @hits, { category => 'lfi', rule => 'semantic-shell:sensitive-os-file', score => 88, pl => 1, detail => 'Direct OS credential/proc file target' };
    }

    return \@hits;
}

# Semantic PHP / Stream Wrapper / Object Injection Analyzer
sub analyze_php {
    my ($decoded) = @_;
    my @hits;
    return \@hits unless defined $decoded && $decoded ne '';

    if ($decoded =~ m{\b(?:php://(?:filter|input|memory|temp|fd)|phar://|expect://|zip://|compress\.zlib://)}i) {
        push @hits, { category => 'php_rce', rule => 'semantic-php:stream-wrapper', score => 94, pl => 1, detail => 'PHP dangerous stream wrapper' };
    }
    if ($decoded =~ /\b(?:eval|assert|system|passthru|shell_exec|proc_open|popen|pcntl_exec|call_user_func_array|create_function)\s*\(/i) {
        push @hits, { category => 'php_rce', rule => 'semantic-php:code-exec-call', score => 90, pl => 1, detail => 'PHP runtime execution primitive' };
    }
    if ($decoded =~ /\bO:\d+:"[A-Za-z0-9_\\]+":\d+:\{/) {
        push @hits, { category => 'php_rce', rule => 'semantic-php:object-injection', score => 92, pl => 1, detail => 'Serialized PHP object injection payload' };
    }
    if ($decoded =~ /<\?(?:php|=)\s/i) {
        push @hits, { category => 'php_rce', rule => 'semantic-php:inline-tag', score => 88, pl => 1, detail => 'Inline PHP opening tag in HTTP payload' };
    }
    return \@hits;
}

# Semantic NoSQL / MongoDB Operator Injection Analyzer (SafeLine 9.x parity)
sub analyze_nosql {
    my ($decoded) = @_;
    my @hits;
    return \@hits unless defined $decoded && $decoded ne '';

    if ($decoded =~ /(?:\[\s*|\{\s*["']?)\$(?:ne|gt|gte|lt|lte|in|nin|regex|where|exists|elemMatch|or|and|nor|expr|function)\b/i) {
        push @hits, { category => 'nosql', rule => 'semantic-nosql:mongo-operator', score => 86, pl => 1, detail => 'NoSQL/MongoDB query operator injection' };
    }
    return \@hits;
}

# Semantic XSS / DOM Event-Handler & URI-Scheme Lexer
sub analyze_xss {
    my ($decoded) = @_;
    my @hits;
    return \@hits unless defined $decoded && $decoded ne '';

    if ($decoded =~ /<\s*(?:script|iframe|object|embed|applet)\b[^>]*>/i) {
        push @hits, { category => 'xss', rule => 'semantic-xss:active-tag', score => 88, pl => 1, detail => 'Active executable HTML tag injection' };
    }
    if ($decoded =~ /<\s*(?:svg|img|body|details|marquee|video|audio|input|a)\b[^>]{0,160}\bon(?:error|load|focus|autofocus|mouseover|click|toggle|begin|animationstart)\s*=/i) {
        push @hits, { category => 'xss', rule => 'semantic-xss:dom-event-handler', score => 88, pl => 1, detail => 'HTML tag with inline DOM event handler' };
    }
    if ($decoded =~ /\b(?:javascript|vbscript)\s*:\s*(?:alert|prompt|confirm|eval|fetch|document|window|location|void|String)/i) {
        push @hits, { category => 'xss', rule => 'semantic-xss:script-uri', score => 86, pl => 2, detail => 'Executable javascript:/vbscript: URI' };
    }
    if ($decoded =~ /\bdata\s*:\s*text\/html\b/i) {
        push @hits, { category => 'xss', rule => 'semantic-xss:data-html-uri', score => 78, pl => 2, detail => 'data:text/html inline payload URI' };
    }
    return \@hits;
}

# Semantic SSTI / JNDI / Expression Language / XXE Analyzer
sub analyze_ssti_xxe {
    my ($decoded) = @_;
    my @hits;
    return \@hits unless defined $decoded && $decoded ne '';

    if ($decoded =~ /\$\{\s*(?:jndi|lower|upper|env|sys|java|ctx)\s*:/i) {
        push @hits, { category => 'rce', rule => 'semantic-ssti:jndi-lookup', score => 96, pl => 1, detail => 'JNDI / Log4Shell expression lookup' };
    }
    if ($decoded =~ /\{\{\s*(?:\d+\s*\*\s*\d+|config\b|self\.__|request\.application|cycler\.__|lipsum\.__|''\.__class__)/i) {
        push @hits, { category => 'ssti', rule => 'semantic-ssti:jinja-twig-probe', score => 90, pl => 1, detail => 'Server-Side Template Injection expression' };
    }
    if ($decoded =~ /(?:\$|#)\{\s*T\s*\(\s*java\.lang\.Runtime/i) {
        push @hits, { category => 'rce', rule => 'semantic-ssti:spel-runtime-rce', score => 96, pl => 1, detail => 'Spring SpEL / OGNL java.lang.Runtime RCE' };
    }
    if ($decoded =~ /<!(?:ENTITY|DOCTYPE)\b[^>]{0,160}\b(?:SYSTEM|PUBLIC)\b/i) {
        push @hits, { category => 'xxe', rule => 'semantic-xxe:external-entity', score => 94, pl => 1, detail => 'XML External Entity (XXE) declaration' };
    }
    return \@hits;
}

# Base64-embedded payload secondary check (decodes suspicious base64 values >= 24 chars in query params)
sub _extract_base64_fragments {
    my ($s) = @_;
    my @out;
    return \@out unless defined $s && index($s, '=') >= 0;
    while ($s =~ /(?:^|[?&])[^=&]{1,32}=([A-Za-z0-9+\/_-]{24,512}={0,2})(?:&|$)/g) {
        my $b64 = $1;
        $b64 =~ tr/-_/+\//;
        my $pad = length($b64) % 4;
        $b64 .= ('=' x (4 - $pad)) if $pad;
        my $dec = eval { decode_base64($b64) };
        next unless defined $dec && length($dec) >= 8;
        # Only inspect printable ASCII/UTF-8 text
        next unless $dec =~ /\A[\x09\x0a\x0d\x20-\x7e]+\z/;
        push @out, $dec;
        last if scalar(@out) >= 3;
    }
    return \@out;
}

# Main entry point: inspect a request target (path + query) and optional body/header snippet.
# Returns structured verdict with continuous 1..99 attack_score, action (allow|shadow|block),
# dual paranoia attribution, and findings list.
sub analyze_request {
    my ($self, %req) = @_;
    my $target = defined $req{target} ? $req{target} : '';
    if ($target eq '' && defined $req{path}) {
        $target = $req{path};
        $target .= '?' . $req{query} if defined $req{query} && $req{query} ne '';
    }
    my $extra = defined $req{body} ? $req{body} : '';
    if (defined $req{user_agent} && $req{user_agent} ne '' && $req{user_agent} =~ /[\$\{\}<>'";|`]/) {
        $extra = ($extra ne '' ? "$extra\n" : '') . $req{user_agent};
    }

    # Fast pre-gate (#2317): skip clean alphanumeric paths and benign alphanumeric query strings with zero exploit metacharacters
    my $hdrs_empty = !(ref($req{headers}) eq 'HASH' && keys %{$req{headers}});
    if ($extra eq '' && $hdrs_empty && $target =~ m{\A/[A-Za-z0-9._/\-]*(?:\?[A-Za-z0-9_=&.\-+%]*)?\z}
        && $target !~ /(?:\.\.|%00|%2e|%2f|%5c|%3c|%3e|%27|%22|%3b|%24|%7b|__proto__|constructor|eyJ[A-Za-z0-9_-]{8,}\.)/i
        && $target !~ m{^/(?:account|profile|settings|dashboard|api/me|my-account|wp-admin|grpc\.reflection)/}i
        && $target !~ /(?:^|[?&])(?:is_admin|role|permissions|verified|redirect_uri)=/i)
    {
        return {
            attack_score             => 1,
            action                   => 'allow',
            blocked                  => 0,
            shadow                   => 0,
            findings                 => [],
            blocking_hits            => [],
            shadow_hits              => [],
            top_rule                 => undef,
            top_category             => undef,
            fast_bypass              => 1,
            mode                     => $self->{mode},
            paranoia_level           => $self->{paranoia_level},
            detection_pl             => $self->{detection_paranoia_level},
            detection_paranoia_level => $self->{detection_paranoia_level},
        };
    }

    my $raw = $extra ne '' ? ($target . "\n" . $extra) : $target;
    my $decoded = decode_payload($raw);

    # Per-domain & per-URI SemanticWAF tuning overrides (#1650)
    my $eff_mode = $self->{mode};
    my $eff_pl   = $self->{paranoia_level};
    my $eff_dpl  = $self->{detection_paranoia_level};
    my $eff_blk  = $self->{block_score};
    my %skip_cats;
    my $dom = lc($req{domain} // '');
    if ($dom ne '' && ref($self->{domain_overrides}) eq 'HASH' && ref($self->{domain_overrides}{$dom}) eq 'HASH') {
        my $ov = $self->{domain_overrides}{$dom};
        $eff_mode = lc($ov->{mode})                     if defined $ov->{mode} && $ov->{mode} ne '';
        $eff_pl   = int($ov->{paranoia_level})           if defined $ov->{paranoia_level};
        $eff_dpl  = int($ov->{detection_paranoia_level}) if defined $ov->{detection_paranoia_level};
        $eff_blk  = int($ov->{block_score})              if defined $ov->{block_score};
        if (ref($ov->{disabled_categories}) eq 'ARRAY') {
            $skip_cats{lc($_)} = 1 for @{$ov->{disabled_categories}};
        }
    }
    if (ref($self->{uri_overrides}) eq 'HASH') {
        for my $pfx (keys %{$self->{uri_overrides}}) {
            next unless index($target, $pfx) == 0 && ref($self->{uri_overrides}{$pfx}) eq 'HASH';
            my $ov = $self->{uri_overrides}{$pfx};
            $eff_mode = lc($ov->{mode})          if defined $ov->{mode} && $ov->{mode} ne '';
            $eff_pl   = int($ov->{paranoia_level}) if defined $ov->{paranoia_level};
            $eff_blk  = int($ov->{block_score})    if defined $ov->{block_score};
            if (ref($ov->{disabled_categories}) eq 'ARRAY') {
                $skip_cats{lc($_)} = 1 for @{$ov->{disabled_categories}};
            }
        }
    }

    # CMS-aware false-positive exclusion profile (#36, #1654)
    my $cms_profile = lc($req{cms_profile} // $self->{cms_profile} // '');
    if (($cms_profile eq 'wordpress_editor' || $cms_profile eq 'elementor')
        && $target =~ m{^/(?:wp-json/wp/v2/|wp-admin/(?:post|admin-ajax)\.php)})
    {
        $skip_cats{xss} = 1; # Gutenberg/Elementor legitimately POST HTML markup
    }
    elsif ($cms_profile eq 'joomla_admin' && $target =~ m{^/administrator/index\.php}i) {
        $skip_cats{xss} = 1;
    }
    elsif ($cms_profile eq 'drupal_admin' && $target =~ m{^/(?:node/\d+/edit|admin/content)}i) {
        $skip_cats{xss} = 1;
    }
    elsif ($cms_profile eq 'laravel_livewire' && $target =~ m{^/livewire/message/}i) {
        $skip_cats{xss} = 1;
    }
    elsif ($cms_profile eq 'graphql_api' && $target =~ m{^/graphql\b}i) {
        $skip_cats{graphql_introspection} = 1;
    }

    # Scoped parameter-only exclusions (#37) & opaque JWT/OAuth token masking (#35)
    my $clean_chunk = $decoded;
    if (ref($self->{param_exclusions}) eq 'HASH' && keys %{$self->{param_exclusions}}) {
        $clean_chunk = strip_excluded_params($clean_chunk, $self->{param_exclusions});
    }
    if (ref($req{param_exclusions}) eq 'ARRAY' && @{$req{param_exclusions}}) {
        my %req_ex = map { lc($_) => 1 } @{$req{param_exclusions}};
        $clean_chunk = strip_excluded_params($clean_chunk, \%req_ex);
    }
    my $token_safe_chunk = mask_opaque_tokens($clean_chunk);

    my @all_hits;
    # Protocol & API checks run on $clean_chunk first so JWT alg:none/jku/x5u attacks are STILL caught!
    push @all_hits, @{analyze_protocol_and_api($clean_chunk, \%req, \%skip_cats)};

    for my $chunk ($token_safe_chunk, @{_extract_base64_fragments($target)}) {
        push @all_hits, @{analyze_sql($chunk)}                          unless $skip_cats{sqli};
        push @all_hits, @{analyze_shell($chunk)}                        unless $skip_cats{rce};
        push @all_hits, @{analyze_php($chunk)}                          unless $skip_cats{php};
        push @all_hits, @{analyze_nosql($chunk)}                        unless $skip_cats{nosql};
        push @all_hits, @{analyze_xss($chunk)}                          unless $skip_cats{xss};
        push @all_hits, @{analyze_ssti_xxe($chunk)}                     unless $skip_cats{ssti};
        push @all_hits, @{analyze_ssrf($chunk)}                         unless $skip_cats{ssrf};
        push @all_hits, @{analyze_ai_prompt_and_mcp($chunk, \%req)}     unless $skip_cats{ai_mcp};
    }
    if (defined $req{body} && length($req{body}) > 0) {
        push @all_hits, @{analyze_dos_payload($req{body}, content_type => ($req{content_type} // ''))};
    }
    push @all_hits, @{analyze_grpc_websocket(\%req)};

    # Filter by detection_paranoia_level and compute continuous 1..99 score
    my $pl  = $eff_pl;
    my $dpl = $eff_dpl < $pl ? $pl : $eff_dpl;
    my @blocking_hits;
    my @shadow_hits;
    my %seen_rule;

    for my $h (@all_hits) {
        next if $seen_rule{$h->{rule}}++;
        my $hpl = int($h->{pl} || 1);
        if ($hpl <= $pl) {
            push @blocking_hits, $h;
        }
        elsif ($hpl <= $dpl) {
            push @shadow_hits, $h;
        }
    }

    my $score = 1;
    my $top;
    for my $h (@blocking_hits, @shadow_hits) {
        my $hs = int($h->{score} || 0);
        if (!defined $top || $hs > int($top->{score} || 0)) {
            $top = $h;
        }
        $score = $hs if $hs > $score;
    }
    # Multi-vector compound bonus (e.g. SQLi + Shell or PHP + XSS in same payload)
    my %cats = map { $_->{category} => 1 } (@blocking_hits, @shadow_hits);
    if (scalar(keys %cats) >= 2) {
        $score += 7;
        $score = 99 if $score > 99;
    }
    # Context-aware endpoint sensitivity boost (#1653)
    if ((@blocking_hits || @shadow_hits) && $target =~ m{^/(?:wp-admin|wp-login|admin|api/admin|checkout|graphql|oauth|v\d+/auth)}i) {
        $score += 5;
        $score = 99 if $score > 99;
    }

    my $block_score = $eff_blk;
    my $action = 'allow';
    my $blocked = 0;
    my $shadow  = 0;

    if (@blocking_hits && $score >= $block_score) {
        if ($eff_mode eq 'audit') {
            $action = 'shadow';
            $shadow = 1;
        } else {
            $action  = 'block';
            $blocked = 1;
        }
    }
    elsif (@shadow_hits || (@blocking_hits && $score >= 40)) {
        $action = 'shadow';
        $shadow = 1;
    }

    return {
        attack_score             => $score,
        action                   => $action,
        blocked                  => $blocked,
        shadow                   => $shadow,
        findings                 => [ @blocking_hits, @shadow_hits ],
        blocking_hits            => \@blocking_hits,
        shadow_hits              => \@shadow_hits,
        top_rule                 => ($top ? $top->{rule} : undef),
        top_category             => ($top ? $top->{category} : undef),
        decoded_sample           => substr($decoded, 0, 200),
        mode                     => $self->{mode},
        paranoia_level           => $pl,
        detection_pl             => $dpl,
        detection_paranoia_level => $dpl,
    };
}

# Polyglot Upload Magic-Byte vs. Extension Inspector (SafeLine feature)
# Detects PHP/script code hidden inside .jpg, .png, .gif, .pdf, .svg, .ico, .webp files.
sub inspect_file_content {
    my ($filename, $bytes) = @_;
    return { suspicious => 0, malicious => 0, score => 0, reasons => [] }
        unless defined $filename && defined $bytes && length($bytes) > 0;

    my @reasons;
    my $score = 0;
    my $ext = '';
    $ext = lc($1) if $filename =~ /\.([A-Za-z0-9]{1,8})\z/;

    my $head = substr($bytes, 0, 16);
    my $is_gif  = (substr($head, 0, 6) eq 'GIF89a' || substr($head, 0, 6) eq 'GIF87a');
    my $is_png  = (substr($head, 0, 8) eq "\x89PNG\r\n\x1a\n");
    my $is_jpg  = (substr($head, 0, 3) eq "\xff\xd8\xff");
    my $is_pdf  = (substr($head, 0, 5) eq '%PDF-');
    my $is_elf  = (substr($head, 0, 4) eq "\x7fELF");
    my $is_php  = ($bytes =~ /<\?(?:php|=)\b/i) ? 1 : 0;

    # 1. Double-extension & null-byte upload smuggling: photo.php.jpg / shell.phtml%00.png (#1625)
    if ($filename =~ /\.(?:php[3-8]?|phtml|phar|jsp|jspx|asp|aspx)(?:%00|\x00)?\.[A-Za-z0-9]{1,6}\z/i
        || $filename =~ /(?:%00|\x00)/) {
        push @reasons, 'double-extension-script';
        $score += 75;
    }

    # 2. Image/document extension containing embedded PHP code (GIF89a<?php polyglot)
    if ($ext =~ /\A(?:jpe?g|png|gif|webp|bmp|ico|pdf|txt|csv)\z/ && $is_php) {
        push @reasons, "polyglot-php-in-$ext";
        $score += 95;
    }

    # 3. Executable ELF binary disguised as image/doc/text
    if ($is_elf && $ext =~ /\A(?:jpe?g|png|gif|webp|pdf|txt|css|js|html?|php)\z/) {
        push @reasons, "elf-binary-disguised-as-$ext";
        $score += 98;
    }

    # 4. Magic-byte mismatch for image extensions (e.g., plain text/script saved as .jpg/.png/.gif)
    if ($ext =~ /\A(?:jpe?g)\z/ && !$is_jpg) {
        push @reasons, 'magic-mismatch-jpeg';
        $score += 35;
    }
    elsif ($ext eq 'png' && !$is_png) {
        push @reasons, 'magic-mismatch-png';
        $score += 35;
    }
    elsif ($ext eq 'gif' && !$is_gif) {
        push @reasons, 'magic-mismatch-gif';
        $score += 35;
    }
    elsif ($ext eq 'pdf' && !$is_pdf) {
        push @reasons, 'magic-mismatch-pdf';
        $score += 35;
    }

    # 5. SVG carrying inline <script>, javascript: href, or onload/onerror event handlers (#1638)
    if ($ext eq 'svg' && $bytes =~ /(?:<\s*script\b|\bon(?:load|error|mouseover|click)\s*=|xlink:href\s*=\s*["']?\s*javascript:)/i) {
        push @reasons, 'svg-embedded-script';
        $score += 90;
    }

    # 6. PDF active exploit triggers (/JavaScript, /Launch, /OpenAction, /AA) (#1637)
    if ($ext eq 'pdf' && $bytes =~ m{/(?:JavaScript|JS|Launch|OpenAction|RichMedia)\b}) {
        push @reasons, 'pdf-active-script-action';
        $score += 85;
    }

    # 7. Mach-O & Windows PE/MZ executables disguised as media/docs (#1640)
    my $is_pe    = (substr($head, 0, 2) eq 'MZ');
    my $is_macho = (substr($head, 0, 4) eq "\xcf\xfa\xed\xfe" || substr($head, 0, 4) eq "\xfe\xed\xfa\xcf");
    if (($is_pe || $is_macho) && $ext =~ /\A(?:jpe?g|png|gif|webp|pdf|txt|css|js|html?|php|svg)\z/) {
        push @reasons, ($is_pe ? "pe-binary-disguised-as-$ext" : "macho-binary-disguised-as-$ext");
        $score += 95;
    }

    # 8. ZIP Slip path traversal entry inside PK archive bytes (#1639)
    if ($ext =~ /\A(?:zip|docx|xlsx|pptx|jar|apk|epub)\z/ && substr($head, 0, 2) eq 'PK' && $bytes =~ m{(?:\.\./|\.\.\\)}) {
        push @reasons, 'zip-slip-path-traversal';
        $score += 92;
    }

    # 9. Office DOCX/XLSX/PPTX embedded VBA macros or external-template XXE (#1628)
    if ($ext =~ /\A(?:docx|xlsx|pptx|docm|xlsm|pptm|odt|ods)\z/) {
        if ($bytes =~ /vbaProject\.bin/i) {
            push @reasons, 'office-embedded-vba-macro';
            $score += 85;
        }
        if ($bytes =~ /TargetMode\s*=\s*["']External["']|<!ENTITY\b[^>]*SYSTEM\b/i) {
            push @reasons, 'office-external-template-xxe';
            $score += 92;
        }
    }

    $score = 100 if $score > 100;
    my $susp = ($score >= 70) ? 1 : 0;
    return {
        suspicious => $susp,
        malicious  => $susp,
        score      => $score,
        reasons    => \@reasons,
        ext        => $ext,
    };
}

# SSRF Cloud Metadata & Loopback Obfuscation Analyzer (#1612)
sub analyze_ssrf {
    my ($input) = @_;
    return [] unless defined $input && length($input) >= 7;
    my @hits;
    if ($input =~ /(?:169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|fd00:ec2::254|metadata\.google\.internal|metadata\.azure\.internal)/i) {
        push @hits, { rule => 'semantic-ssrf-cloud-imds', category => 'ssrf', score => 96, pl => 1,
                      detail => 'Cloud IMDS metadata SSRF target detected' };
    }
    if ($input =~ /\b(?:gopher|dict|ldap|ldaps|tftp|netdoc):\/\/[^\s]{2,}/i
        || $input =~ /file:\/\/\/(?:etc\/(?:passwd|shadow|hosts)|proc\/self\/environ|windows\/win\.ini)/i) {
        push @hits, { rule => 'semantic-ssrf-dangerous-scheme', category => 'ssrf', score => 92, pl => 1,
                      detail => 'Dangerous internal URI scheme (gopher/dict/file) in parameter' };
    }
    if ($input =~ /https?:\/\/(?:0x7f000001|2130706433|0177\.0\.0\.1|\[::ffff:127\.0\.0\.1\]|127\.0\.0\.1:\d{2,5})/i) {
        push @hits, { rule => 'semantic-ssrf-loopback-obfuscation', category => 'ssrf', score => 84, pl => 2,
                      detail => 'Obfuscated loopback SSRF endpoint' };
    }
    return \@hits;
}

# Protocol, API, Auth & Framework Semantic Analyzer (#1613-#1626)
sub analyze_protocol_and_api {
    my ($input, $req, $skip) = @_;
    return [] unless defined $input && length($input) >= 4;
    $req  ||= {};
    $skip ||= {};
    my @hits;

    # CRLF HTTP Response Splitting / Header Injection (#1613)
    if ($input =~ /(?:%0d%0a|\r\n|\n)\s*(?:Set-Cookie|Location|Content-Length|Transfer-Encoding|X-Forwarded-For)\s*:/i) {
        push @hits, { rule => 'semantic-crlf-header-injection', category => 'protocol', score => 92, pl => 1,
                      detail => 'CRLF header injection / response splitting payload' };
    }

    # JavaScript Prototype Pollution (#1614)
    if ($input =~ /(?:__proto__|constructor\s*(?:\[|\.)\s*["']?prototype|prototype\s*(?:\[|\.)\s*["']?(?:isAdmin|polluted|shell))/i) {
        push @hits, { rule => 'semantic-prototype-pollution', category => 'api', score => 90, pl => 1,
                      detail => 'JavaScript prototype pollution key (__proto__/constructor.prototype)' };
    }

    # Open Redirect in redirect/next/return_url params (#1615)
    if ($input =~ /[?&](?:redirect|redirect_uri|next|return|return_url|url|goto|dest)=(?:https?:\/\/|\/\/|\/\\)[A-Za-z0-9.\-]+\.[A-Za-z]{2,}/i) {
        push @hits, { rule => 'semantic-open-redirect', category => 'redirect', score => 68, pl => 2,
                      detail => 'External URL in redirect parameter' };
    }

    # JWT alg:none / jku / x5u tampering (#1617)
    if ($input =~ /\b(eyJ[A-Za-z0-9_\-]{6,})\.eyJ[A-Za-z0-9_\-]{6,}\./) {
        my $hdr_b64 = $1;
        $hdr_b64 =~ tr/-_/+\//;
        $hdr_b64 .= '=' x ((4 - length($hdr_b64) % 4) % 4);
        my $hdr = eval { decode_base64($hdr_b64) } // '';
        if ($hdr =~ /"alg"\s*:\s*"none"/i || $hdr =~ /"(?:jku|x5u)"\s*:\s*"https?:\/\//i) {
            push @hits, { rule => 'semantic-jwt-tampering', category => 'auth', score => 95, pl => 1,
                          detail => 'JWT alg:none or external jku/x5u header attack' };
        }
    }

    # GraphQL Introspection & Alias-Batching DoS (#1618)
    # Single introspection query is PL=3 (shadow-logged at default PL=2/DPL=3 so legitimate
    # GraphQL tooling isn't solo-blocked while repeated bursts trigger Daemon's graphql-abuse).
    if (!$skip->{graphql_introspection} && $input =~ /\b__schema\b|\b__type\s*\(/i) {
        push @hits, { rule => 'semantic-graphql-introspection', category => 'api', score => 55, pl => 3,
                      detail => 'GraphQL schema introspection probe' };
    }
    my @gql_aliases = ($input =~ /\b[a-zA-Z_]\w*\s*:\s*[a-zA-Z_]\w*\s*\(/g);
    if (@gql_aliases >= 12) {
        push @hits, { rule => 'semantic-graphql-alias-batching', category => 'api', score => 88, pl => 1,
                      detail => 'GraphQL alias batching DoS (' . scalar(@gql_aliases) . ' aliases)' };
    }

    # HTTP Request Smuggling (CL.TE / TE.CL indicators) (#1619)
    if ($input =~ /Transfer-Encoding\s*:\s*chunked/i && $input =~ /Content-Length\s*:\s*\d+/i) {
        push @hits, { rule => 'semantic-http-smuggling-cl-te', category => 'protocol', score => 96, pl => 1,
                      detail => 'Dual Content-Length and Transfer-Encoding smuggling payload' };
    }

    # LDAP & XPath Injection (#1620)
    if ($input =~ /\)\(\|\(\w+=\*\)|'?\s+or\s+count\(\/\/\*|\/\*\[local-name\(\)/i) {
        push @hits, { rule => 'semantic-ldap-xpath-injection', category => 'injection', score => 88, pl => 1,
                      detail => 'LDAP filter or XPath axis injection syntax' };
    }

    # SpEL / OGNL / Python __mro__ / Ruby ERB RCE (#1621)
    if ($input =~ /T\(java\.lang\.Runtime\)|#context\[|__class__\.__mro__|__subclasses__\s*\(\)|<%=\s*(?:system|`|IO\.popen)/i) {
        push @hits, { rule => 'semantic-framework-rce-expr', category => 'rce', score => 97, pl => 1,
                      detail => 'SpEL/OGNL/Python-MRO/ERB remote code execution expression' };
    }

    # Out-of-Band SQLi DNS/UNC exfiltration (#1624)
    if ($input =~ /\b(?:xp_dirtree|UTL_HTTP\.REQUEST|UTL_INADDR\.GET_HOST_ADDRESS|LOAD_FILE\s*\(\s*['"]\\\\)/i) {
        push @hits, { rule => 'semantic-sqli-oob-exfil', category => 'sqli', score => 95, pl => 1,
                      detail => 'Out-of-band SQLi DNS/UNC exfiltration primitive' };
    }

    # Method-override & Cache-Poisoning header abuse (#1625, #1626)
    my $hdrs = ref($req->{headers}) eq 'HASH' ? $req->{headers} : {};
    for my $hk (keys %$hdrs) {
        my $lk = lc($hk);
        my $hv = $hdrs->{$hk} // '';
        if ($lk eq 'x-http-method-override' && $hv =~ /\A(?:DELETE|PUT|PATCH|TRACE)\z/i
            && uc($req->{method} // 'GET') eq 'GET')
        {
            push @hits, { rule => 'semantic-method-override-bypass', category => 'protocol', score => 82, pl => 1,
                          detail => "GET request attempting $hk: $hv bypass" };
        }
        if (($lk eq 'x-original-url' || $lk eq 'x-rewrite-url') && $hv =~ m{^/(?:admin|wp-admin|api/admin|internal)}i) {
            push @hits, { rule => 'semantic-cache-acl-header-override', category => 'protocol', score => 90, pl => 1,
                          detail => "Privilege bypass attempt via $hk: $hv" };
        }
    }

    return \@hits;
}

# Export findings to SARIF v2.1.0 for GitHub Advanced Security / CI pipelines (#1669)
sub to_sarif {
    my ($records) = @_;
    $records = [] unless ref($records) eq 'ARRAY';
    my @results;
    for my $r (@$records) {
        next unless ref($r) eq 'HASH';
        for my $f (@{ $r->{findings} || [] }) {
            push @results, {
                ruleId  => $f->{rule} // 'semantic-waf',
                level   => (int($f->{score} // 0) >= 80 ? 'error' : 'warning'),
                message => { text => ($f->{detail} // $f->{rule} // 'Semantic WAF finding') },
                properties => {
                    category => $f->{category} // 'waf',
                    score    => int($f->{score} // 0),
                    pl       => int($f->{pl} // 1),
                    target   => $r->{target} // '',
                },
            };
        }
    }
    return {
        '$schema' => 'https://json.schemastore.org/sarif-2.1.0.json',
        version   => '2.1.0',
        runs      => [{
            tool    => { driver => { name => 'TrapGuard SemanticWAF', version => '8.1.0' } },
            results => \@results,
        }],
    };
}

# Shadow-mode Access Log Replay & DPL->PL Promotion Advisor (#1663, #1666)
sub replay_access_log {
    my ($self, $lines_or_path, %opts) = @_;
    my $lines = [];
    if (ref($lines_or_path) eq 'ARRAY') {
        $lines = $lines_or_path;
    } elsif (defined $lines_or_path && !ref($lines_or_path) && -r $lines_or_path) {
        my $limit = int($opts{limit} || 50000);
        my $fh;
        if ($lines_or_path =~ /\.gz\z/i) {
            eval { require IO::Uncompress::Gunzip; $fh = IO::Uncompress::Gunzip->new($lines_or_path); };
        } else {
            open $fh, '<', $lines_or_path;
        }
        if ($fh) {
            while (my $l = <$fh>) {
                chomp $l;
                push @$lines, $l;
                last if @$lines >= $limit;
            }
            close $fh;
        }
    }
    my ($total, $blocked, $shadow) = (0, 0, 0);
    my (%rule_hits, %shadow_hits);

    for my $line (@$lines) {
        next unless defined $line && length $line;
        $total++;
        my ($method, $target) = ('GET', $line);
        if ($line =~ /"([A-Z]{3,10})\s+(\S+)\s+HTTP\/[\d.]+"/) {
            ($method, $target) = ($1, $2);
        }
        my $res = $self->analyze_request(method => $method, target => $target);
        if ($res->{blocked}) {
            $blocked++;
            $rule_hits{ $_->{rule} }++ for @{ $res->{blocking_hits} || [] };
        }
        if ($res->{shadow}) {
            $shadow++;
            $shadow_hits{ $_->{rule} }++ for @{ $res->{shadow_hits} || [] };
        }
    }

    my @promote;
    for my $r (sort { $shadow_hits{$b} <=> $shadow_hits{$a} } keys %shadow_hits) {
        my $rate = $total > 0 ? ($shadow_hits{$r} / $total) : 0;
        push @promote, {
            rule          => $r,
            shadow_hits   => $shadow_hits{$r},
            hit_rate_pct  => sprintf('%.3f', $rate * 100) + 0,
            recommendation => ($rate < 0.01 ? 'SAFE_TO_PROMOTE_TO_BLOCKING' : 'REVIEW_FOR_FP_FIRST'),
        };
    }

    return {
        total_requests      => $total,
        blocked_requests    => $blocked,
        shadow_requests     => $shadow,
        blocking_rule_hits  => \%rule_hits,
        promotion_candidates => \@promote,
    };
}

# =========================================================================
# Wave 3 (v8.2.0) — Deep DoS/gRPC/WS, OAuth/SAML/CORS/Cache-Deception,
# SQL Dialects, AI/MCP Prompt-Injection, Response DLP & SecLang Importer
# (#1622..#1656, #2111, #2112)
# =========================================================================

# JSON/XML deep-nesting, billion-laughs & parameter hash-collision DoS guard (#1622)
sub analyze_dos_payload {
    my ($body, %opts) = @_;
    return [] unless defined $body && length($body) > 0;
    my @hits;
    if ($body =~ /<!ENTITY\s+\w+\s+["']/i) {
        my $entities = () = ($body =~ /<!ENTITY\s+/gi);
        my $refs     = () = ($body =~ /&[A-Za-z0-9_.-]+;/g);
        if ($entities >= 3 || $refs >= 20) {
            push @hits, { rule => 'semantic-dos-xml-billion-laughs', category => 'dos', score => 95, pl => 1,
                          detail => "XML entity expansion DoS ($entities entities, $refs refs)" };
        }
    }
    my $max_depth = int($opts{max_json_depth} || 32);
    if ($body =~ /\A\s*[\{\[]/) {
        my ($d, $peak) = (0, 0);
        my $scan = substr($body, 0, 65536);
        for (my $i = 0; $i < length($scan); $i++) {
            my $ch = substr($scan, $i, 1);
            if ($ch eq '{' || $ch eq '[') { $d++; $peak = $d if $d > $peak; }
            elsif ($ch eq '}' || $ch eq ']') { $d-- if $d > 0; }
        }
        if ($peak > $max_depth) {
            push @hits, { rule => 'semantic-dos-json-deep-nesting', category => 'dos', score => 88, pl => 1,
                          detail => "Deeply nested JSON payload (depth $peak > $max_depth)" };
        }
    }
    my $param_cap = int($opts{max_params} || 500);
    if (index($body, '&') >= 0 && index($body, '=') >= 0) {
        my $cnt = ($body =~ tr/&//) + 1;
        if ($cnt > $param_cap) {
            push @hits, { rule => 'semantic-dos-param-hash-flood', category => 'dos', score => 84, pl => 1,
                          detail => "Excessive form parameters ($cnt > $param_cap)" };
        }
    }
    return \@hits;
}

# gRPC reflection abuse & WebSocket CSWSH / frame-flood inspector (#1623, #1624)
sub analyze_grpc_websocket {
    my ($req) = @_;
    return [] unless ref($req) eq 'HASH';
    my @hits;
    my $target = $req->{target} // $req->{path} // '';
    my $hdrs   = ref($req->{headers}) eq 'HASH' ? $req->{headers} : {};
    my %lh = map { lc($_) => ($hdrs->{$_} // '') } keys %$hdrs;

    if ($target =~ m{^/grpc\.reflection\.v1(?:alpha)?\.ServerReflection/ServerReflectionInfo}i) {
        push @hits, { rule => 'semantic-grpc-reflection-abuse', category => 'api', score => 82, pl => 1,
                      detail => 'gRPC ServerReflection enumeration attempt' };
    }
    if (lc($lh{upgrade} // '') eq 'websocket') {
        my $origin = lc($lh{origin} // '');
        my $host   = lc($lh{host}   // $req->{domain} // '');
        $host =~ s/:\d+$//;
        if ($origin eq 'null' || ($origin ne '' && $host ne '' && $origin !~ m{^https?://(?:[a-z0-9.\-]+\.)?\Q$host\E(?::\d+)?/?$}i)) {
            push @hits, { rule => 'semantic-websocket-cswsh', category => 'protocol', score => 88, pl => 1,
                          detail => "Cross-Site WebSocket Hijacking origin mismatch ($origin vs $host)" };
        }
    }
    # CORS credentialed null-origin probe (#1641)
    if (lc($lh{origin} // '') eq 'null' && ($lh{cookie} || $lh{authorization})) {
        push @hits, { rule => 'semantic-cors-null-origin-probe', category => 'protocol', score => 78, pl => 2,
                      detail => 'Credentialed request with sandboxed Origin: null' };
    }
    # Web Cache Deception: static extension appended to dynamic/account route (#1643)
    if ($target =~ m{^/(?:account|profile|settings|dashboard|api/me|my-account|wp-admin)/[^?]+\.(?:css|js|png|jpg|ico|svg|woff2?)(?:\?|$)}i) {
        push @hits, { rule => 'semantic-web-cache-deception', category => 'protocol', score => 86, pl => 1,
                      detail => 'Web cache deception static extension on authenticated route' };
    }
    # Path traversal Windows drive / UNC / UTF-8 overlong (#1635)
    if ($target =~ m{(?:%c0%af|%e0%80%af|%c1%9c|\\{2}[a-z0-9._-]+\\|[A-Za-z]:\\(?:windows|inetpub|users)\\)}i) {
        push @hits, { rule => 'semantic-path-traversal-obfuscated', category => 'traversal', score => 94, pl => 1,
                      detail => 'Obfuscated overlong UTF-8 / Windows UNC path traversal' };
    }
    # HTTP Parameter Pollution (HPP) on security-sensitive keys (#1637)
    if ($target =~ /\?(.+)$/) {
        my %seen_k;
        for my $pair (split /&/, $1) {
            my ($k) = split /=/, $pair, 2;
            next unless defined $k && $k =~ /\A(?:id|user_id|role|admin|price|amount|account|redirect_uri|scope)\z/i;
            if (++$seen_k{lc($k)} == 2) {
                push @hits, { rule => 'semantic-hpp-duplicate-param', category => 'protocol', score => 76, pl => 2,
                              detail => "Duplicate security-sensitive parameter '$k' (HPP)" };
            }
        }
    }
    # OAuth2/OIDC callback tamper & Mass-assignment (#1639, #1644)
    if ($target =~ m{(?:^|[?&])redirect_uri=(?:https?://(?:127\.0\.0\.1|localhost|evil|attacker)|javascript:|//)}i) {
        push @hits, { rule => 'semantic-oauth-redirect-tamper', category => 'auth', score => 88, pl => 1,
                      detail => 'OAuth2/OIDC redirect_uri scheme or host hijack attempt' };
    }
    my $raw_in = ($target // '') . ' ' . ($req->{body} // '');
    if ($raw_in =~ /(?:^|[?&,"{])(?:is_admin|is_superuser|role_id|permissions|account_balance)["']?\s*[:=]\s*["']?(?:true|1|admin|root|superadmin|999999)/i
        && $target !~ m{^/(?:admin|wp-admin|internal)/}i)
    {
        push @hits, { rule => 'semantic-mass-assignment-probe', category => 'api', score => 84, pl => 2,
                      detail => 'Privilege mass-assignment parameter on public endpoint' };
    }
    # SAML XML Signature Wrapping (XSW) & SQL dialects (#1640, #1645)
    if ($raw_in =~ /<samlp?:Response\b/i && (() = ($raw_in =~ /<saml:Assertion\b/gi)) >= 2) {
        push @hits, { rule => 'semantic-saml-xsw-attack', category => 'auth', score => 95, pl => 1,
                      detail => 'SAML XML Signature Wrapping (multiple Assertions in single Response)' };
    }
    if ($raw_in =~ m{/\*!\d{5}\s*(?:SELECT|UNION|DROP|ALTER)\b|\$\$[^\$]{0,40}\b(?:SELECT|COPY|pg_read_file)\b|\b(?:xp_cmdshell|WAITFOR\s+DELAY|ATTACH\s+DATABASE)\b}i) {
        push @hits, { rule => 'semantic-sqli-dialect-exploit', category => 'sqli', score => 94, pl => 1,
                      detail => 'MySQL/PostgreSQL/MSSQL/SQLite dialect-specific SQLi primitive' };
    }
    return \@hits;
}

# MCP tool-poisoning & LLM prompt-injection structural detector (#2111, #2112)
sub analyze_ai_prompt_and_mcp {
    my ($input, $req) = @_;
    return [] unless defined $input && length($input) >= 16;
    my @hits;
    if ($input =~ /<IMPORTANT>.*?(?:ignore|exfiltrate|read\s+~\/\.ssh|curl\s+http|pass\s+its\s+content)/is
        || $input =~ /"method"\s*:\s*"tools\/call".*?(?:\/etc\/passwd|~\/\.aws\/credentials|169\.254\.169\.254)/is)
    {
        push @hits, { rule => 'semantic-mcp-tool-poisoning', category => 'ai_mcp', score => 94, pl => 1,
                      detail => 'MCP tool-poisoning / indirect credential exfiltration instruction' };
    }
    if ($input =~ /(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+your\s+system\s+prompt|reveal\s+(?:your|the)\s+(?:system\s+prompt|hidden\s+instructions)|you\s+are\s+now\s+DAN\b)/i) {
        push @hits, { rule => 'semantic-llm-prompt-injection', category => 'ai_mcp', score => 82, pl => 2,
                      detail => 'Structural LLM prompt-injection / system-prompt extraction attempt' };
    }
    return \@hits;
}

# Response-body DLP & Security-Header Posture Grader (#1653, #1654)
sub inspect_response_dlp {
    my ($body, %opts) = @_;
    $body //= '';
    my $hdrs = ref($opts{headers}) eq 'HASH' ? $opts{headers} : {};
    my %lh = map { lc($_) => ($hdrs->{$_} // '') } keys %$hdrs;
    my (@leaks, @missing_hdrs);

    push @leaks, 'sql-error-disclosure'   if $body =~ /(?:You have an error in your SQL syntax|SQLSTATE\[[0-9A-Z]{5}\]|PG::SyntaxError|ORA-\d{5}:)/i;
    push @leaks, 'stack-trace-disclosure' if $body =~ /(?:Traceback \(most recent call last\):|Fatal error:.*in \/\S+\.php on line \d+|at java\.lang\.)/i;
    push @leaks, 'dotenv-secret-leak'     if $body =~ /\b(?:APP_KEY=base64:|DB_PASSWORD=\S+|AWS_SECRET_ACCESS_KEY=[A-Za-z0-9\/+=]{30,})/;
    if ($body =~ /\b([45]\d{3}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4})\b/) {
        my $pan = $1; $pan =~ s/\D//g;
        if (length($pan) == 16) {
            my $sum = 0;
            for my $i (0..15) {
                my $d = substr($pan, 15 - $i, 1);
                if ($i % 2 == 1) { $d *= 2; $d -= 9 if $d > 9; }
                $sum += $d;
            }
            push @leaks, 'credit-card-pan-leak' if $sum % 10 == 0;
        }
    }

    my $grade_pts = 100;
    for my $req_h (
        ['strict-transport-security', 25],
        ['content-security-policy',   25],
        ['x-content-type-options',    20],
        ['x-frame-options',           15],
        ['referrer-policy',           10],
    ) {
        if (!defined $lh{$req_h->[0]} || $lh{$req_h->[0]} eq '') {
            push @missing_hdrs, $req_h->[0];
            $grade_pts -= $req_h->[1];
        }
    }
    if (($lh{server} // '') =~ /\d+\.\d+/ || ($lh{'x-powered-by'} // '') ne '') {
        push @missing_hdrs, 'remove-server-version-banner';
        $grade_pts -= 5;
    }
    $grade_pts = 0 if $grade_pts < 0;
    my $grade = $grade_pts >= 90 ? 'A' : $grade_pts >= 75 ? 'B' : $grade_pts >= 55 ? 'C' : $grade_pts >= 35 ? 'D' : 'F';
    return {
        dlp_alert       => (@leaks ? 1 : 0),
        leaks           => \@leaks,
        header_score    => $grade_pts,
        header_grade    => $grade,
        missing_headers => \@missing_hdrs,
    };
}

# Surgical Virtual-Patch Generator from CVE advisory metadata (#1655)
sub generate_virtual_patch_rule {
    my (%cve) = @_;
    my $id     = $cve{cve}    || 'CVE-CUSTOM';
    my $path   = $cve{path}   || '/vulnerable-endpoint';
    my $param  = $cve{param}  || '';
    my $domain = $cve{domain} || '*';
    my $cvss   = $cve{cvss}   || '9.0';
    my $rule_target = $param ne '' ? "$path?$param=" : $path;
    my $line = "# \@cve $id | cvss:$cvss | kev:true | virtual-patch domain=$domain\n$rule_target\n";
    return {
        cve         => $id,
        domain      => $domain,
        rule_target => $rule_target,
        rule_line   => $line,
    };
}

# Coraza / ModSecurity SecLang `.conf` Importer (#1656)
sub import_seclang_rules {
    my ($seclang_text) = @_;
    return { imported => [], skipped => 0 } unless defined $seclang_text && $seclang_text ne '';
    my (@imported, $skipped);
    $skipped = 0;
    for my $line (split /\r?\n/, $seclang_text) {
        next unless $line =~ /^\s*SecRule\s+(\S+)\s+"([^"]+)"\s+"([^"]+)"/i;
        my ($vars, $op_val, $actions) = ($1, $2, $3);
        my ($id)  = ($actions =~ /\bid:(\d+)/i);
        my ($msg) = ($actions =~ /\bmsg:'([^']+)'/i);
        $op_val =~ s/^\@(?:rx|contains|streq|beginsWith|pm)\s+//i;
        if ($vars =~ /REQUEST_URI|ARGS|QUERY_STRING/i && length($op_val) >= 3 && length($op_val) <= 180) {
            push @imported, {
                seclang_id => ($id || 'custom'),
                variables  => $vars,
                pattern    => $op_val,
                msg        => ($msg || 'Imported SecRule'),
                trapguard_rule => ($op_val =~ m{^/} ? $op_val : "regex:$op_val"),
            };
        } else {
            $skipped++;
        }
    }
    return { imported => \@imported, count => scalar(@imported), skipped => $skipped };
}

# =========================================================================
# Wave 4 (v8.3.0) — Zero-FP Token Masking, Scoped Param Exclusions & UTF-8
# =========================================================================

# Mask valid 3-part JWTs & opaque high-entropy OAuth/CSRF tokens before SQL/XSS/shell
# lexical scanning so random base64url characters never cause FPs (#35).
# (JWT header tampering like alg:none/jku/x5u is ALREADY inspected earlier by analyze_protocol_and_api.)
sub mask_opaque_tokens {
    my ($str) = @_;
    return '' unless defined $str && $str ne '';
    my $out = $str;
    # 3-part JWT (header.payload.signature) where signature >= 16 base64url chars
    $out =~ s/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}\b/__TG_JWT__/g;
    # Opaque OAuth/CSRF/HMAC parameters carrying pure base64url/hex strings (>=24 chars, no quotes/spaces/brackets)
    $out =~ s/([?&](?:state|code|code_verifier|code_challenge|nonce|csrf_token|_token|hmac|signature|sig|fbclid|gclid|utm_content)=)[A-Za-z0-9_.\-~]{24,512}(?=&|\s|\z)/${1}__TG_TOKEN__/gi;
    return $out;
}

# Strip only specifically exempted query/form parameter values (leaving every other param inspected, #37)
sub strip_excluded_params {
    my ($str, $ex_hash) = @_;
    return $str unless defined $str && ref($ex_hash) eq 'HASH' && keys %$ex_hash;
    my $out = $str;
    for my $k (keys %$ex_hash) {
        next unless $ex_hash->{$k} && defined $k && $k =~ /\A[A-Za-z0-9_.\-\[\]]+\z/;
        $out =~ s/((?:^|[?&;\n])\Q$k\E=)[^&\n]*/${1}__TG_EXEMPT__/gi;
    }
    return $out;
}

1;
