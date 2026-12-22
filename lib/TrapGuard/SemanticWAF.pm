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

    # Fast pre-gate: skip plain alphanumeric/static paths with no query string and no exploit punctuation
    if ($extra eq '' && index($target, '?') < 0 && $target =~ m{\A/[A-Za-z0-9._/\-]+\z}) {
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
            mode                     => $self->{mode},
            paranoia_level           => $self->{paranoia_level},
            detection_pl             => $self->{detection_paranoia_level},
            detection_paranoia_level => $self->{detection_paranoia_level},
        };
    }

    my $raw = $extra ne '' ? ($target . "\n" . $extra) : $target;
    my $decoded = decode_payload($raw);

    my @all_hits;
    for my $chunk ($decoded, @{_extract_base64_fragments($target)}) {
        push @all_hits, @{analyze_sql($chunk)};
        push @all_hits, @{analyze_shell($chunk)};
        push @all_hits, @{analyze_php($chunk)};
        push @all_hits, @{analyze_nosql($chunk)};
        push @all_hits, @{analyze_xss($chunk)};
        push @all_hits, @{analyze_ssti_xxe($chunk)};
    }

    # Filter by detection_paranoia_level and compute continuous 1..99 score
    my $pl  = $self->{paranoia_level};
    my $dpl = $self->{detection_paranoia_level};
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

    my $block_score = $self->{block_score};
    my $action = 'allow';
    my $blocked = 0;
    my $shadow  = 0;

    if (@blocking_hits && $score >= $block_score) {
        if ($self->{mode} eq 'audit') {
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

    # 1. Double-extension webshell trick: photo.php.jpg / shell.phtml.png / payload.php%00.jpg
    if ($filename =~ /\.(?:php[3-8]?|phtml|phar|jsp|jspx|asp|aspx)\.[A-Za-z0-9]{1,6}\z/i) {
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

    # 5. SVG carrying inline <script> or onload/onerror event handlers
    if ($ext eq 'svg' && $bytes =~ /(?:<\s*script\b|\bon(?:load|error|mouseover|click)\s*=)/i) {
        push @reasons, 'svg-embedded-script';
        $score += 90;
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

1;
