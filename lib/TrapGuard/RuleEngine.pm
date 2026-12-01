package TrapGuard::RuleEngine;

use strict;
use warnings;

sub new {
    my ($class, %opts) = @_;
    my $self = bless {
        case_insensitive  => defined $opts{case_insensitive} ? $opts{case_insensitive} : 1,
        rules_text        => defined $opts{rules_text}       ? $opts{rules_text}       : '',
        exclusions_text   => defined $opts{exclusions_text}  ? $opts{exclusions_text}  : '',
        rules_file        => $opts{rules_file},
        master_rules_file => $opts{master_rules_file},
        exclusions_file   => $opts{exclusions_file},
        _basename_map    => {},
        _exact_map       => {},
        _rules           => [],
        _ua_rules        => [],
        _query_rules     => [],
        _exclusions      => [],
        _rule_count      => 0,
        _exclusion_count => 0,
        _errors          => [],
    }, $class;

    $self->reload();
    return $self;
}

sub reload {
    my ($self) = @_;
    my @rule_chunks;

    # Load synced Master Rules first (if present), then local rules.conf so
    # local custom rules always work seamlessly alongside daily Master updates.
    if (defined $self->{master_rules_file} && -f $self->{master_rules_file}) {
        if (open my $mfh, '<', $self->{master_rules_file}) {
            local $/;
            my $mtxt = <$mfh>;
            close $mfh;
            push @rule_chunks, $mtxt if defined $mtxt && $mtxt ne '';
        }
    }

    my $local_text = $self->{rules_text};
    if (defined $self->{rules_file} && -f $self->{rules_file}) {
        open my $fh, '<', $self->{rules_file} or die "Cannot read $self->{rules_file}: $!\n";
        local $/;
        $local_text = <$fh>;
        close $fh;
        $local_text = '' unless defined $local_text;
    }
    push @rule_chunks, $local_text if defined $local_text && $local_text ne '';

    my $rules_text = join("\n", @rule_chunks);

    my $excl_text = $self->{exclusions_text};
    if (defined $self->{exclusions_file} && -f $self->{exclusions_file}) {
        open my $fh, '<', $self->{exclusions_file} or die "Cannot read $self->{exclusions_file}: $!\n";
        local $/;
        $excl_text = <$fh>;
        close $fh;
        $excl_text = '' unless defined $excl_text;
    }

    my ($compiled_rules, $r_errors) = compile_rules($rules_text, $self->{case_insensitive});
    my ($compiled_excl,  $e_errors) = compile_exclusions($excl_text, $self->{case_insensitive});

    $self->{_basename_map}    = $compiled_rules->{basename_map};
    $self->{_exact_map}       = $compiled_rules->{exact_map};
    $self->{_rules}           = $compiled_rules->{pattern_rules};
    $self->{_ua_rules}        = $compiled_rules->{ua_rules};
    $self->{_query_rules}     = $compiled_rules->{query_rules};
    $self->{_rule_count}      = $compiled_rules->{count};
    $self->{_exclusions}      = $compiled_excl;
    $self->{_exclusion_count} = scalar(@{$compiled_excl});
    $self->{_errors}          = [ @{$r_errors}, @{$e_errors} ];
    return 1;
}

sub rule_count      { return $_[0]->{_rule_count}; }
sub exclusion_count { return $_[0]->{_exclusion_count}; }
sub errors          { return [ @{$_[0]->{_errors}} ]; }

my $MAX_EVAL_PATH_LEN  = 2048;
my $MAX_EVAL_QUERY_LEN = 2048;
my $MAX_EVAL_UA_LEN    = 512;

sub _percent_decode {
    my ($s) = @_;
    return '' unless defined $s && $s ne '';
    # Decode nginx-style \xHH escapes in addition to %HH percent-encoding
    $s =~ s/\\x([0-9A-Fa-f]{2})/chr(hex($1))/ge if index($s, '\\x') >= 0;
    for (1 .. 2) {
        last unless index($s, '%') >= 0;
        my $decoded = $s;
        $decoded =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge;
        last if $decoded eq $s;
        $s = $decoded;
    }
    # Remove null bytes; translate other control characters (incl. encoded
    # newlines used in header/command injection) into a single space so
    # attack payloads keep their structural word boundaries.
    $s =~ tr/\x00//d;
    $s =~ tr/\x07-\x1f\x7f/ /;
    return $s;
}

sub extract_query_string {
    my ($raw) = @_;
    return '' unless defined $raw && $raw ne '';
    my $qpos = index($raw, '?');
    return '' if $qpos < 0;
    my $qs = substr($raw, $qpos + 1);
    $qs =~ s/#.*\z//;
    $qs =~ tr/+/ /;
    return _percent_decode($qs);
}

sub normalize_url_path {
    my ($raw) = @_;
    return ('/', '') unless defined $raw && $raw ne '';

    my $path = $raw;
    $path =~ s/\A\s+//;
    $path =~ s/\s+\z//;

    # Strip full URL scheme + authority if proxy/absolute-URI request
    if ($path =~ m{\Ahttps?://[^/?#]*(.*)\z}i) {
        $path = $1;
        $path = '/' if $path eq '';
    }

    # Strip query string and fragment
    $path =~ s/[?#].*\z//;

    # Percent-decode safely (catches single, double, and triple encoding)
    $path = _percent_decode($path);
    $path = _percent_decode($path);

    # Strip NUL bytes (PHP/C null-byte truncation evasion)
    $path =~ s/\x00//g;

    # Normalize backslashes to forward slashes
    $path =~ tr{\\}{/};

    # Ensure leading slash
    $path = '/' . $path unless substr($path, 0, 1) eq '/';

    # Collapse duplicate slashes
    $path =~ s{/+}{/}g;

    # Resolve '.', '..', and Tomcat/Spring semicolon path parameters (e.g. /.env;jsessionid=1)
    my @parts;
    for my $seg (split m{/}, $path) {
        $seg =~ s/;.*\z//;
        next if $seg eq '' || $seg eq '.';
        if ($seg eq '..') {
            pop @parts if @parts;
            next;
        }
        push @parts, $seg;
    }

    my $has_trailing_slash = (length($path) > 1 && substr($path, -1) eq '/') ? 1 : 0;
    my $norm = '/' . join('/', @parts);
    $norm .= '/' if $has_trailing_slash && $norm ne '/';

    my $basename = @parts ? $parts[-1] : '';
    return ($norm, $basename);
}

sub _compile_safe_regex {
    my ($pat, $ci, $line_num, $label) = @_;
    if ($pat =~ /\(\?\??\{/) {
        return (undef, "Line $line_num: embedded Perl code blocks (?{...}) are forbidden in $label rules");
    }
    # Reject obvious catastrophic-backtracking (ReDoS) nested quantifiers such as (.+)+ or (a*)*
    # (ignoring backslash-escaped literal \+ or \* inside character groups)
    if ($pat =~ /\((?:\\.|[^()\\])*(?<!\\)[+*](?:\\.|[^()\\])*\)[+*{]/) {
        return (undef, "Line $line_num: nested quantifiers are forbidden in $label rules (ReDoS risk): '$pat'");
    }
    # Reject suicidal match-everything regexes that would ban every visitor
    if ($label eq 'regex' && $pat =~ m{\A\^?(?:/(?:\.\*|\.\+|\[\^/\]\*)?|\.\*|\.\+)\$?\z}) {
        return (undef, "Line $line_num: catch-all regex '$pat' would match all traffic and is forbidden");
    }
    my $re = eval { $ci ? qr/$pat/i : qr/$pat/ };
    if ($@ || !defined $re) {
        my $err = $@ || 'invalid regex';
        $err =~ s/\s+at\s+.*//s;
        return (undef, "Line $line_num: invalid regex '$pat' ($err)");
    }
    return ($re, undef);
}

sub _compile_single_rule {
    my ($raw, $ci, $line_num, $allow_catchall) = @_;
    my $line = $raw;
    $line =~ s/\A\s+//;
    $line =~ s/\s+\z//;

    # Prevent accidental match-all rules in rules.conf (permitted only in exclusions.conf)
    if (!$allow_catchall && ($line eq '*' || $line eq '/*' || $line eq '/' || $line eq '**' || $line eq 'exact:/')) {
        return (undef, "Line $line_num: catch-all rule '$line' would match all traffic and is forbidden");
    }

    # User-Agent rule: ua:<glob> or ua:regex:<pattern>
    if ($line =~ /\Aua:(.+)\z/i) {
        my $pat = $1;
        my $re;
        if ($pat =~ /\Aregex:(.+)\z/i) {
            my $err;
            ($re, $err) = _compile_safe_regex($1, 1, $line_num, 'ua:regex');
            return (undef, $err) if $err;
        }
        else {
            # If pattern has no wildcards, match as case-insensitive substring;
            # if it has * or ?, convert glob to anchored regex.
            if ($pat =~ /[*?]/) {
                my $re_str = _glob_to_regex_str($pat);
                $re = qr/\A$re_str\z/i;
            }
            else {
                my $quoted = quotemeta($pat);
                $re = qr/$quoted/i;
            }
        }
        return ({
            raw    => $line,
            type   => 'user_agent',
            target => 'ua',
            regex  => $re,
        }, undef);
    }

    # Query-string regex rule: query:<pattern> (optional regex: prefix allowed)
    if ($line =~ /\Aquery:(?:regex:)?(.+)\z/i) {
        my ($re, $err) = _compile_safe_regex($1, $ci, $line_num, 'query');
        return (undef, $err) if $err;
        return ({
            raw    => $line,
            type   => 'query',
            target => 'query',
            regex  => $re,
        }, undef);
    }

    # Regex rule: regex:<pattern>
    if ($line =~ /\Aregex:(.+)\z/i) {
        my ($re, $err) = _compile_safe_regex($1, $ci, $line_num, 'regex');
        return (undef, $err) if $err;
        return ({
            raw    => $line,
            type   => 'regex',
            target => 'path',
            regex  => $re,
        }, undef);
    }

    # Explicit exact rule: exact:/foo/bar
    if ($line =~ /\Aexact:(.+)\z/i) {
        my $val = $1;
        $val = '/' . $val unless substr($val, 0, 1) eq '/';
        my $key = $ci ? lc($val) : $val;
        return ({
            raw  => $line,
            type => 'exact',
            key  => $key,
        }, undef);
    }

    # Glob pattern (contains * or ?)
    if ($line =~ /[*?]/) {
        my $target = (index($line, '/') >= 0) ? 'path' : 'basename';
        my $re_str = _glob_to_regex_str($line);
        # Relative path globs without leading '/' or '*' (e.g. .docker/* or wp-content/themes/*/cache/*.php)
        # must match normalized paths starting with '/' at root or any parent directory.
        my $re;
        if ($target eq 'path' && substr($line, 0, 1) ne '/' && substr($line, 0, 1) ne '*') {
            $re = $ci ? qr{(?:\A|/)$re_str\z}i : qr{(?:\A|/)$re_str\z};
        }
        else {
            $re = $ci ? qr/\A$re_str\z/i : qr/\A$re_str\z/;
        }
        return ({
            raw    => $line,
            type   => 'glob',
            target => $target,
            regex  => $re,
        }, undef);
    }

    # Path prefix rule: starts AND ends with '/' (e.g. /.git/)
    if (length($line) >= 2 && substr($line, 0, 1) eq '/' && substr($line, -1) eq '/') {
        my $trimmed = $line;
        $trimmed =~ s{/+\z}{};
        my $quoted = quotemeta($trimmed);
        my $re = $ci ? qr/\A$quoted(?:\/|\z)/i : qr/\A$quoted(?:\/|\z)/;
        return ({
            raw    => $line,
            type   => 'prefix',
            target => 'path',
            regex  => $re,
        }, undef);
    }

    # Exact path rule: starts with '/' and no wildcards
    if (substr($line, 0, 1) eq '/') {
        my $key = $ci ? lc($line) : $line;
        return ({
            raw  => $line,
            type => 'exact',
            key  => $key,
        }, undef);
    }

    # Relative directory rule without leading '/' (e.g. __pycache__/, CVS/, _darcs/)
    # Matches that directory segment at any depth in the normalized path.
    if (substr($line, -1) eq '/') {
        my $trimmed = $line;
        $trimmed =~ s{/+\z}{};
        my $quoted = quotemeta($trimmed);
        my $re = $ci ? qr{(?:\A|/)$quoted(?:/|\z)}i : qr{(?:\A|/)$quoted(?:/|\z)};
        return ({
            raw    => $line,
            type   => 'prefix',
            target => 'path',
            regex  => $re,
        }, undef);
    }

    # Relative multi-segment path rule without leading '/' (e.g. cgi-bin/test-cgi, uploads/up.php)
    if (index($line, '/') >= 0) {
        my $quoted = quotemeta($line);
        my $re = $ci ? qr{(?:\A|/)$quoted\z}i : qr{(?:\A|/)$quoted\z};
        return ({
            raw    => $line,
            type   => 'regex',
            target => 'path',
            regex  => $re,
        }, undef);
    }

    # Bare filename: matches basename at any directory depth
    my $key = $ci ? lc($line) : $line;
    return ({
        raw  => $line,
        type => 'basename',
        key  => $key,
    }, undef);
}

sub _glob_to_regex_str {
    my ($glob) = @_;
    my $out = '';
    for my $ch (split //, $glob) {
        if ($ch eq '*') {
            $out .= '.*';
        }
        elsif ($ch eq '?') {
            $out .= '.';
        }
        else {
            $out .= quotemeta($ch);
        }
    }
    return $out;
}

sub compile_rules {
    my ($text, $ci) = @_;
    $ci = 1 unless defined $ci;
    $text = '' unless defined $text;

    my %basename_map;
    my %exact_map;
    my @pattern_rules;
    my @ua_rules;
    my @query_rules;
    my @errors;
    my $count = 0;
    my $line_num = 0;

    for my $raw (split /\r?\n/, $text) {
        $line_num++;
        my $line = $raw;
        $line =~ s/\A\s+//;
        $line =~ s/\s+\z//;
        next if $line eq '' || substr($line, 0, 1) eq '#';

        my ($rule, $err) = _compile_single_rule($line, $ci, $line_num);
        if ($err) {
            push @errors, $err;
            next;
        }

        $count++;
        if ($rule->{type} eq 'basename') {
            $basename_map{$rule->{key}} //= $rule;
        }
        elsif ($rule->{type} eq 'exact') {
            $exact_map{$rule->{key}} //= $rule;
        }
        elsif ($rule->{type} eq 'user_agent') {
            push @ua_rules, $rule;
        }
        elsif ($rule->{type} eq 'query') {
            push @query_rules, $rule;
        }
        else {
            push @pattern_rules, $rule;
        }
    }

    return ({
        basename_map  => \%basename_map,
        exact_map     => \%exact_map,
        pattern_rules => \@pattern_rules,
        ua_rules      => \@ua_rules,
        query_rules   => \@query_rules,
        count         => $count,
    }, \@errors);
}

sub compile_exclusions {
    my ($text, $ci) = @_;
    $ci = 1 unless defined $ci;
    $text = '' unless defined $text;

    my @exclusions;
    my @errors;
    my $line_num = 0;

    for my $raw (split /\r?\n/, $text) {
        $line_num++;
        my $line = $raw;
        $line =~ s/\A\s+//;
        $line =~ s/\s+\z//;
        next if $line eq '' || substr($line, 0, 1) eq '#';

        my ($domain_filter, $pattern_part) = (undef, $line);
        if ($line =~ /\Adomain:([^:\s]+):(.+)\z/i) {
            $domain_filter = lc($1);
            $pattern_part  = $2;
        }

        if ($pattern_part eq '*') {
            push @exclusions, {
                raw    => $line,
                domain => $domain_filter,
                any    => 1,
            };
            next;
        }

        my ($rule, $err) = _compile_single_rule($pattern_part, $ci, $line_num, 1);
        if ($err) {
            push @errors, "Exclusion $err";
            next;
        }

        push @exclusions, {
            raw    => $line,
            domain => $domain_filter,
            rule   => $rule,
        };
    }

    return (\@exclusions, \@errors);
}

sub _rule_matches {
    my ($rule, $norm_path, $cmp_path, $basename, $cmp_base, $user_agent, $query_str) = @_;
    my $type = $rule->{type};

    if ($type eq 'basename') {
        return ($cmp_base ne '' && $cmp_base eq $rule->{key}) ? 1 : 0;
    }
    if ($type eq 'exact') {
        return ($cmp_path eq $rule->{key}) ? 1 : 0;
    }
    if ($type eq 'user_agent') {
        return (defined $user_agent && $user_agent ne '' && $user_agent =~ $rule->{regex}) ? 1 : 0;
    }
    if ($type eq 'query') {
        return (defined $query_str && $query_str ne '' && $query_str =~ $rule->{regex}) ? 1 : 0;
    }
    if ($rule->{target} eq 'basename') {
        return ($basename ne '' && $basename =~ $rule->{regex}) ? 1 : 0;
    }
    return ($norm_path =~ $rule->{regex}) ? 1 : 0;
}

sub _check_exclusions {
    my ($self, $norm_path, $cmp_path, $basename, $cmp_base, $domain, $user_agent, $query_str) = @_;
    my $dom = defined $domain ? lc($domain) : '';

    for my $ex (@{$self->{_exclusions}}) {
        if (defined $ex->{domain}) {
            next if $dom eq '' || $dom ne $ex->{domain};
        }
        return $ex->{raw} if $ex->{any};
        if (_rule_matches($ex->{rule}, $norm_path, $cmp_path, $basename, $cmp_base, $user_agent, $query_str)) {
            return $ex->{raw};
        }
    }
    return undef;
}

sub explain {
    my ($self, $raw_target, $domain, $user_agent) = @_;
    my ($norm_path, $basename) = normalize_url_path($raw_target);
    my $query_str = extract_query_string($raw_target);
    my $ua        = defined $user_agent ? $user_agent : '';

    # Cap lengths evaluated against pattern regexes to prevent ReDoS CPU spikes
    my $eval_path  = length($norm_path) > $MAX_EVAL_PATH_LEN  ? substr($norm_path, 0, $MAX_EVAL_PATH_LEN)  : $norm_path;
    my $eval_query = length($query_str) > $MAX_EVAL_QUERY_LEN ? substr($query_str, 0, $MAX_EVAL_QUERY_LEN) : $query_str;
    my $eval_ua    = length($ua)        > $MAX_EVAL_UA_LEN    ? substr($ua,        0, $MAX_EVAL_UA_LEN)    : $ua;

    my $ci        = $self->{case_insensitive};
    my $cmp_path  = $ci ? lc($eval_path) : $eval_path;
    my $cmp_base  = $ci ? lc($basename)  : $basename;

    my $excluded_by = $self->_check_exclusions($eval_path, $cmp_path, $basename, $cmp_base, $domain, $eval_ua, $eval_query);
    if (defined $excluded_by) {
        return {
            matched         => 0,
            excluded        => 1,
            excluded_by     => $excluded_by,
            matched_rule    => undef,
            rule_type       => undef,
            normalized_path => $norm_path,
            basename        => $basename,
            query           => $query_str,
        };
    }

    # 1. Fast O(1) basename lookup
    if ($cmp_base ne '' && exists $self->{_basename_map}{$cmp_base}) {
        my $r = $self->{_basename_map}{$cmp_base};
        return {
            matched         => 1,
            excluded        => 0,
            excluded_by     => undef,
            matched_rule    => $r->{raw},
            rule_type       => $r->{type},
            normalized_path => $norm_path,
            basename        => $basename,
            query           => $query_str,
        };
    }

    # 2. Fast O(1) exact path lookup
    if (exists $self->{_exact_map}{$cmp_path}) {
        my $r = $self->{_exact_map}{$cmp_path};
        return {
            matched         => 1,
            excluded        => 0,
            excluded_by     => undef,
            matched_rule    => $r->{raw},
            rule_type       => $r->{type},
            normalized_path => $norm_path,
            basename        => $basename,
            query           => $query_str,
        };
    }

    # 3. Prefix, glob, and regex path rules
    for my $r (@{$self->{_rules}}) {
        if (_rule_matches($r, $eval_path, $cmp_path, $basename, $cmp_base, $eval_ua, $eval_query)) {
            return {
                matched         => 1,
                excluded        => 0,
                excluded_by     => undef,
                matched_rule    => $r->{raw},
                rule_type       => $r->{type},
                normalized_path => $norm_path,
                basename        => $basename,
                query           => $query_str,
            };
        }
    }

    # 4. Query-string exploit rules (only evaluated when a query string is present)
    if ($eval_query ne '' && @{$self->{_query_rules}}) {
        for my $r (@{$self->{_query_rules}}) {
            if ($eval_query =~ $r->{regex}) {
                return {
                    matched         => 1,
                    excluded        => 0,
                    excluded_by     => undef,
                    matched_rule    => $r->{raw},
                    rule_type       => $r->{type},
                    normalized_path => $norm_path,
                    basename        => $basename,
                    query           => $query_str,
                };
            }
        }
    }

    # 5. User-Agent scanner/agent rules (ARTEX, Nuclei, SQLMap, Nikto, etc.)
    if ($eval_ua ne '' && $eval_ua ne '-' && @{$self->{_ua_rules}}) {
        for my $r (@{$self->{_ua_rules}}) {
            if ($eval_ua =~ $r->{regex}) {
                return {
                    matched         => 1,
                    excluded        => 0,
                    excluded_by     => undef,
                    matched_rule    => $r->{raw},
                    rule_type       => $r->{type},
                    normalized_path => $norm_path,
                    basename        => $basename,
                    query           => $query_str,
                };
            }
        }
    }

    return {
        matched         => 0,
        excluded        => 0,
        excluded_by     => undef,
        matched_rule    => undef,
        rule_type       => undef,
        normalized_path => $norm_path,
        basename        => $basename,
        query           => $query_str,
    };
}

sub match {
    my ($self, $raw_target, $domain, $user_agent) = @_;
    my $res = $self->explain($raw_target, $domain, $user_agent);
    return undef unless $res->{matched};
    return {
        rule     => $res->{matched_rule},
        type     => $res->{rule_type},
        path     => $res->{normalized_path},
        basename => $res->{basename},
    };
}

sub validate_rules_text {
    my ($text, $ci) = @_;
    my ($compiled, $errors) = compile_rules($text, defined $ci ? $ci : 1);
    return (@{$errors} == 0 ? 1 : 0, $errors, $compiled->{count});
}

sub validate_exclusions_text {
    my ($text, $ci) = @_;
    my ($compiled, $errors) = compile_exclusions($text, defined $ci ? $ci : 1);
    return (@{$errors} == 0 ? 1 : 0, $errors, scalar(@{$compiled}));
}

# Static auditor for rules.conf: detects duplicates, overly broad patterns,
# and verifies every active rule against a built-in canary set of benign URLs.
sub audit_rules {
    my ($text, $ci) = @_;
    $ci = 1 unless defined $ci;
    my ($compiled, $errors) = compile_rules($text // '', $ci);
    my @warnings;
    my %seen;
    my $ln = 0;

    for my $raw (split /\r?\n/, ($text // '')) {
        $ln++;
        my $line = $raw;
        $line =~ s/\A\s+|\s+\z//g;
        next if $line eq '' || substr($line, 0, 1) eq '#';

        my $key = $ci ? lc($line) : $line;
        if ($seen{$key}) {
            push @warnings, "Line $ln: duplicate rule '$line' (first seen on line $seen{$key})";
        }
        else {
            $seen{$key} = $ln;
        }
        if ($line =~ /\A(?:regex:|query:|ua:regex:)/i && length($line) > 160) {
            push @warnings, "Line $ln: long regex rule (" . length($line) . " chars) — check performance";
        }
        # Flag dead path rules containing query '?' or double '//' (normalization strips both!)
        if ($line !~ /\A(?:ua:|query:|regex:)/i) {
            if ($line =~ /\/\/+/) {
                push @warnings, "Line $ln: dead path rule '$line' contains '//' (normalization collapses slashes)";
            }
            if ($line =~ /\?.*=/) {
                push @warnings, "Line $ln: dead path rule '$line' contains query string '?...' (use query:regex: instead)";
            }
        }
        # Flag dangerously short unanchored ua: substrings (< 5 chars easily collide with real browsers/SDKs!)
        if ($line =~ /\Aua:([^:*?]+)\z/i && length($1) < 5) {
            push @warnings, "Line $ln: short ua: substring '$line' (< 5 chars) has high false-positive risk (use ua:regex:\\b...\\b)";
        }
    }

    # Comprehensive false-positive canary check against legitimate visitors, browsers,
    # Smart TVs, SDKs, search crawlers, payment webhooks, and developer searches!
    my $eng = __PACKAGE__->new(case_insensitive => $ci, rules_text => ($text // ''));
    my @benign_canaries = (
        ['/',                                      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)'],
        ['/',                                      'Mozilla/5.0 (Linux; Tizen 6.0) AppleWebKit/537.36 Cobalt/23.lts.2.309559-gold'],
        ['/',                                      'python-httpx/0.27.0'],
        ['/',                                      'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'],
        ['/',                                      'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)'],
        ['/',                                      'Mozilla/5.0 (Macintosh; Intel Mac OS X) Applebot/0.1'],
        ['/',                                      'UptimeRobot/2.0'],
        ['/',                                      'Stripe/1.0 (+https://stripe.com/docs/webhooks)'],
        ['/',                                      'Slackbot-LinkExpanding 1.0'],
        ['/',                                      'WhatsApp/2.26.1'],
        ['/',                                      'curl/8.6.0'],
        ['/',                                      'Go-http-client/2.0'],
        ['/index.php',                             'Mozilla/5.0'],
        ['/about-us',                              'Mozilla/5.0'],
        ['/blog/2026/news',                        'Mozilla/5.0'],
        ['/assets/app.min.js',                     'Mozilla/5.0'],
        ['/assets/._thumb.jpg',                    'Mozilla/5.0'],
        ['/downloads/files.zip',                   'Mozilla/5.0'],
        ['/downloads/data.zip',                    'Mozilla/5.0'],
        ['/security/ca-root.pem',                  'Mozilla/5.0'],
        ['/design/tokens.json',                    'Mozilla/5.0'],
        ['/compat/colors.vim',                     'Mozilla/5.0'],
        ['/info/phpinfo.php',                      'Mozilla/5.0'],
        ['/security/release-key.gpg',              'Mozilla/5.0'],
        ['/wp-login.php',                          'Mozilla/5.0'],
        ['/wp-admin/profile.php',                  'Mozilla/5.0'],
        ['/wp-json/wp/v2/users?who=authors',       'Mozilla/5.0'],
        ['/api/v1/users?page=2&sort=asc',          'Mozilla/5.0'],
        ['/search?q=printf+format+specifier',      'Mozilla/5.0'],
        ['/search?q=python+sleep()+function',      'Mozilla/5.0'],
        ['/search?q=author+1=1+ratio',             'Mozilla/5.0'],
        ['/search?q=brand+1=2+scale',              'Mozilla/5.0'],
        ['/search?q=tutorial+wget+https+clients',  'Mozilla/5.0'],
        ['/manager-welcome',                       'Mozilla/5.0'],
        ['/user/product-colors',                   'Mozilla/5.0'],
        ['/robots.txt',                            'Mozilla/5.0 (compatible; bingbot/2.0)'],
        ['/favicon.ico',                           'Mozilla/5.0'],
        ['/sitemap.xml',                           'Mozilla/5.0'],
    );
    for my $c (@benign_canaries) {
        my $m = $eng->match($c->[0], 'example.com', $c->[1]);
        if (defined $m) {
            push @warnings, "FALSE-POSITIVE RISK: benign request '$c->[0]' (UA='$c->[1]') matched rule '$m->{rule}'";
        }
    }

    return {
        valid      => (@{$errors} == 0) ? 1 : 0,
        rule_count => $compiled->{count},
        errors     => $errors,
        warnings   => \@warnings,
    };
}

1;
