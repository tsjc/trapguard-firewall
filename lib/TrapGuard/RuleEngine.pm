package TrapGuard::RuleEngine;

use strict;
use warnings;

sub new {
    my ($class, %opts) = @_;
    my $self = bless {
        case_insensitive    => defined $opts{case_insensitive} ? $opts{case_insensitive} : 1,
        rules_text          => defined $opts{rules_text}       ? $opts{rules_text}       : '',
        exclusions_text     => defined $opts{exclusions_text}  ? $opts{exclusions_text}  : '',
        rules_file          => $opts{rules_file},
        rules_dir           => $opts{rules_dir},
        master_rules_file   => $opts{master_rules_file},
        master_shadow_file  => $opts{master_shadow_file},
        exclusions_file     => $opts{exclusions_file},
        exclusions_dir      => $opts{exclusions_dir},
        disabled_categories => ref($opts{disabled_categories}) eq 'ARRAY' ? [ @{$opts{disabled_categories}} ] : [],
        enabled_categories  => ref($opts{enabled_categories})  eq 'ARRAY' ? [ @{$opts{enabled_categories}} ]  : [],
        shadow_categories   => ref($opts{shadow_categories})   eq 'ARRAY' ? [ @{$opts{shadow_categories}} ]   : [],
        domain_categories   => ref($opts{domain_categories})   eq 'HASH'  ? { %{$opts{domain_categories}} }   : {},
        ignore_paths        => ref($opts{ignore_paths})        eq 'ARRAY' ? [ @{$opts{ignore_paths}} ]        : [],
        ignore_user_agents  => ref($opts{ignore_user_agents})  eq 'ARRAY' ? [ @{$opts{ignore_user_agents}} ]  : [],
        _basename_map       => {},
        _exact_map          => {},
        _prefix_map         => {},
        _ja3_map            => {},
        _ja4_map            => {},
        _rules              => [],
        _scoped_rules       => [],
        _path_prefilters    => [],
        _base_prefilters    => [],
        _ua_rules           => [],
        _ua_prefilters      => [],
        _query_rules        => [],
        _query_prefilters   => [],
        _categories         => [],
        _shadow_map         => {},
        _rule_shadow_until  => {},
        _exclusions         => [],
        _rule_count         => 0,
        _exclusion_count    => 0,
        _expired_count      => 0,
        _errors             => [],
    }, $class;

    $self->reload();
    return $self;
}

sub reload {
    my ($self) = @_;
    my @rule_chunks;

    # Load synced Master Rules first (if present), then local rules.conf, then rules.d/*.conf
    if (defined $self->{master_rules_file} && -f $self->{master_rules_file}) {
        if (open my $mfh, '<', $self->{master_rules_file}) {
            local $/;
            my $mtxt = <$mfh>;
            close $mfh;
            if (defined $mtxt && $mtxt ne '') {
                push @rule_chunks, "# \@source master\n" . $mtxt;
            }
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
    if (defined $local_text && $local_text ne '') {
        push @rule_chunks, "# \@source local\n" . $local_text;
    }

    # Drop-in directory /etc/trapguard/rules.d/*.conf
    if (defined $self->{rules_dir} && $self->{rules_dir} ne '' && -d $self->{rules_dir}) {
        if (opendir my $rdh, $self->{rules_dir}) {
            for my $f (sort grep { /\.conf\z/i } readdir($rdh)) {
                my $full = "$self->{rules_dir}/$f";
                next unless -f $full;
                if (open my $dfh, '<', $full) {
                    local $/;
                    my $dtxt = <$dfh>;
                    close $dfh;
                    push @rule_chunks, "# \@source local\n" . $dtxt if defined $dtxt && $dtxt ne '';
                }
            }
            closedir $rdh;
        }
    }

    my $rules_text = join("\n", @rule_chunks);

    my @excl_chunks;
    my $excl_text = $self->{exclusions_text};
    if (defined $self->{exclusions_file} && -f $self->{exclusions_file}) {
        open my $fh, '<', $self->{exclusions_file} or die "Cannot read $self->{exclusions_file}: $!\n";
        local $/;
        $excl_text = <$fh>;
        close $fh;
        $excl_text = '' unless defined $excl_text;
    }
    push @excl_chunks, $excl_text if defined $excl_text && $excl_text ne '';

    # Drop-in directory /etc/trapguard/exclusions.d/*.conf
    if (defined $self->{exclusions_dir} && $self->{exclusions_dir} ne '' && -d $self->{exclusions_dir}) {
        if (opendir my $edh, $self->{exclusions_dir}) {
            for my $f (sort grep { /\.conf\z/i } readdir($edh)) {
                my $full = "$self->{exclusions_dir}/$f";
                next unless -f $full;
                if (open my $efh, '<', $full) {
                    local $/;
                    my $etxt = <$efh>;
                    close $efh;
                    push @excl_chunks, $etxt if defined $etxt && $etxt ne '';
                }
            }
            closedir $edh;
        }
    }

    # Quick config arrays ignore_paths and ignore_user_agents
    for my $ipth (@{$self->{ignore_paths} || []}) {
        push @excl_chunks, $ipth if defined $ipth && $ipth ne '';
    }
    for my $iua (@{$self->{ignore_user_agents} || []}) {
        next unless defined $iua && $iua ne '';
        push @excl_chunks, ($iua =~ /\Aua:/i ? $iua : "ua:$iua");
    }

    my ($compiled_rules, $r_errors) = compile_rules(
        $rules_text,
        $self->{case_insensitive},
        disabled_categories => $self->{disabled_categories},
        enabled_categories  => $self->{enabled_categories},
    );
    # Merge inline "!exclude:<pattern>" directives from rules.conf into exclusions
    if (ref($compiled_rules->{inline_exclusions}) eq 'ARRAY' && @{$compiled_rules->{inline_exclusions}}) {
        push @excl_chunks, join("\n", @{$compiled_rules->{inline_exclusions}});
    }
    my ($compiled_excl, $e_errors) = compile_exclusions(join("\n", @excl_chunks), $self->{case_insensitive});

    # Load optional shadow-mode timestamps for newly downloaded Master rules
    my %shadow_rules;
    if (defined $self->{master_shadow_file} && $self->{master_shadow_file} ne '' && -f $self->{master_shadow_file}) {
        require JSON::PP;
        if (open my $sfh, '<', $self->{master_shadow_file}) {
            local $/;
            my $raw_s = <$sfh>;
            close $sfh;
            my $obj = eval { JSON::PP->new->utf8->decode($raw_s // '') };
            if (ref($obj) eq 'HASH') {
                my $now_s = CORE::time();
                for my $rk (keys %{$obj}) {
                    my $until = int($obj->{$rk} || 0);
                    $shadow_rules{lc($rk)} = $until if $until > $now_s;
                }
            }
        }
    }

    $self->{_basename_map}      = $compiled_rules->{basename_map};
    $self->{_exact_map}         = $compiled_rules->{exact_map};
    $self->{_prefix_map}        = $compiled_rules->{prefix_map};
    $self->{_ja3_map}           = $compiled_rules->{ja3_map} || {};
    $self->{_ja4_map}           = $compiled_rules->{ja4_map} || {};
    $self->{_rules}             = $compiled_rules->{pattern_rules};
    $self->{_scoped_rules}      = $compiled_rules->{scoped_rules} || [];
    $self->{_path_prefilters}   = $compiled_rules->{path_prefilters};
    $self->{_base_prefilters}   = $compiled_rules->{base_prefilters};
    $self->{_ua_rules}          = $compiled_rules->{ua_rules};
    $self->{_ua_prefilters}     = $compiled_rules->{ua_prefilters};
    $self->{_query_rules}       = $compiled_rules->{query_rules};
    $self->{_query_prefilters}  = $compiled_rules->{query_prefilters};
    $self->{_categories}        = $compiled_rules->{categories};
    $self->{_shadow_map}        = { map { lc($_) => 1 } grep { defined && length } @{$self->{shadow_categories} || []} };
    $self->{_rule_shadow_until} = \%shadow_rules;
    $self->{_rule_count}       = $compiled_rules->{count};
    $self->{_expired_count}    = $compiled_rules->{expired_count} || 0;
    $self->{_exclusions}       = $compiled_excl;
    $self->{_exclusion_count}  = scalar(@{$compiled_excl});
    $self->{_errors}           = [ @{$r_errors}, @{$e_errors} ];
    return 1;
}

sub rule_count      { return $_[0]->{_rule_count}; }
sub exclusion_count { return $_[0]->{_exclusion_count}; }
sub expired_count   { return $_[0]->{_expired_count} || 0; }
sub errors          { return [ @{$_[0]->{_errors}} ]; }
sub list_categories {
    my ($self) = @_;
    return [ map { { %{$_} } } @{$self->{_categories} || []} ];
}

my $MAX_EVAL_PATH_LEN  = 2048;
my $MAX_EVAL_QUERY_LEN = 2048;
my $MAX_EVAL_UA_LEN    = 512;

sub _percent_decode {
    my ($s) = @_;
    return '' unless defined $s && $s ne '';
    # Decode \u00XX JSON/JS Unicode escapes and nginx-style \xHH escapes
    $s =~ s/\\u00([0-9A-Fa-f]{2})/chr(hex($1))/ge if index($s, '\\u00') >= 0;
    $s =~ s/\\x([0-9A-Fa-f]{2})/chr(hex($1))/ge   if index($s, '\\x') >= 0;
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
    my $dec = _percent_decode($qs);
    # Best-effort base64 payload de-obfuscation for long encoded parameter values (#739)
    if ($dec =~ /(?:^|&)[A-Za-z0-9_\-]+=([A-Za-z0-9+\/]{16,128}={0,2})(?:&|\z)/) {
        require MIME::Base64;
        my $b64 = eval { MIME::Base64::decode_base64($1) };
        if (defined $b64 && $b64 ne '' && $b64 =~ /\A[\x20-\x7e\t\r\n]+\z/) {
            $dec .= ' ' . $b64;
        }
    }
    return $dec;
}

my %CATEGORY_MIGRATIONS = (
    'secrets'        => 'env_secrets',
    'ai_bots'        => 'ai_scrapers',
    'scanners'       => 'offensive_scanners',
    'webshells'      => 'cve_webshells',
    'sql_dumps'      => 'db_dumps',
);

sub migrate_category_slug {
    my ($slug) = @_;
    return '' unless defined $slug;
    my $s = lc($slug);
    return $CATEGORY_MIGRATIONS{$s} // $s;
}

sub normalize_url_path {
    my ($raw) = @_;
    return ('/', '') unless defined $raw && $raw ne '';

    # Ultra-fast path for clean, already-normalized ASCII relative URLs (95%+ of web traffic):
    # starts with '/', no whitespace, query/hash, encoding, backslash, double-slash, dot-seg, semicolon, or high bytes
    if (substr($raw, 0, 1) eq '/'
        && $raw !~ /[?#%\\;\x00-\x20\x7f-\xff]/
        && index($raw, '//') < 0
        && index($raw, '/.') < 0)
    {
        my $sl = rindex($raw, '/');
        my $base = ($sl >= 0 && $sl < length($raw) - 1) ? substr($raw, $sl + 1) : '';
        return ($raw, $base);
    }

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
    if (index($path, '%') >= 0 || index($path, '\\x') >= 0) {
        $path = _percent_decode($path);
        $path = _percent_decode($path) if index($path, '%') >= 0 || index($path, '\\x') >= 0;
    }

    # Unicode NFKC / homoglyph evasion normalization (fullwidth slashes/dots/backslashes & UTF-8 overlong lookalikes)
    if ($path =~ /[\x80-\xff]/ || $path =~ /[^\x00-\x7f]/) {
        # Raw UTF-8 byte sequences for U+FF0F (／), U+2215 (∕), U+2044 (⁄), U+FF3C (＼), U+FF0E (．), U+3002 (。)
        $path =~ s/\xef\xbc\x8f|\xe2\x88\x95|\xe2\x81\x84|\xef\xbc\xbc/\//g;
        $path =~ s/\xef\xbc\x8e|\xe3\x80\x82/\./g;
        # Wide Unicode codepoints if decoded string
        $path =~ s/[\x{ff0f}\x{2215}\x{2044}\x{ff3c}]/\//g;
        $path =~ s/[\x{ff0e}\x{3002}]/\./g;
        $path =~ s/([\x{ff01}-\x{ff5e}])/chr(ord($1) - 0xfee0)/ge;
        # Fullwidth ASCII letters/digits U+FF01..U+FF5E (UTF-8 EF BC 81..EF BD 9E)
        $path =~ s/\xef\xbc([\x81-\xbf])/chr(ord($1) - 0x60)/ge;
        $path =~ s/\xef\xbd([\x80-\x9e])/chr(ord($1) - 0x20)/ge;
    }

    # Strip NUL bytes (PHP/C null-byte truncation evasion)
    $path =~ tr/\x00//d;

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

    # Optional inline metadata comment: "<rule>  # cve=CVE-2025-30208 severity=critical mitre=T1190 rate=single"
    my %meta;
    if ($line =~ s/\s+#\s+((?:(?:cve|severity|mitre|ttl|rate)=[^\s]+\s*)+)\z//i) {
        my $mstr = $1;
        while ($mstr =~ /\b(cve|severity|mitre|ttl|rate)=([^\s]+)/gi) {
            $meta{lc($1)} = $2;
        }
        $line =~ s/\s+\z//;
    }

    # Optional per-rule modifiers (can be chained):
    #   ttl=<seconds>:<rule>     (e.g. ttl=3600:ua:nikto)
    #   method:<VERB>:<rule>     (e.g. method:POST:/api/legacy-upload)
    #   status:<CODE>:<rule>     (e.g. status:404:*.php)
    my $orig_raw = $line;
    my ($ttl_override, $method_scope, $status_scope);
    $ttl_override = int($meta{ttl}) if defined $meta{ttl} && $meta{ttl} =~ /\A\d+\z/;
    while (1) {
        if ($line =~ s/\Attl=(\d+)://i) {
            $ttl_override = int($1);
        }
        elsif ($line =~ s/\Amethod:([A-Z]+):(.+)\z/$2/i) {
            $method_scope = uc($1);
        }
        elsif ($line =~ s/\Astatus:([1-5]\d{2}):(.+)\z/$2/i) {
            $status_scope = int($1);
        }
        else {
            last;
        }
    }

    my $attach_meta = sub {
        my ($rule) = @_;
        return $rule unless ref($rule) eq 'HASH';
        $rule->{raw}      = $orig_raw if defined $ttl_override || defined $method_scope || defined $status_scope;
        $rule->{ttl}      = $ttl_override if defined $ttl_override && $ttl_override >= 60;
        $rule->{method}   = $method_scope if defined $method_scope;
        $rule->{status}   = $status_scope if defined $status_scope;
        $rule->{rate}     = lc($meta{rate}) if defined $meta{rate} && lc($meta{rate}) =~ /\A(?:single|burst|critical|low)\z/;
        $rule->{cve}      = $meta{cve}      if defined $meta{cve};
        $rule->{severity} = lc($meta{severity}) if defined $meta{severity};
        $rule->{mitre}    = uc($meta{mitre})    if defined $meta{mitre};
        return $rule;
    };

    # Prevent accidental match-all rules in rules.conf (permitted only in exclusions.conf)
    if (!$allow_catchall && ($line eq '*' || $line eq '/*' || $line eq '/' || $line eq '**' || $line eq 'exact:/')) {
        return (undef, "Line $line_num: catch-all rule '$line' would match all traffic and is forbidden");
    }

    # TLS JA3 / JA4 fingerprint rules: ja3:<32hex> or ja4:<fingerprint>
    if ($line =~ /\Aja3:([0-9a-f]{32})\z/i) {
        return ($attach_meta->({
            raw  => $line,
            type => 'ja3',
            key  => lc($1),
        }), undef);
    }
    if ($line =~ /\Aja4:([a-z0-9_]{10,64})\z/i) {
        return ($attach_meta->({
            raw  => $line,
            type => 'ja4',
            key  => lc($1),
        }), undef);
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
        return ($attach_meta->({
            raw    => $line,
            type   => 'user_agent',
            target => 'ua',
            regex  => $re,
        }), undef);
    }

    # Query-string regex rule: query:<pattern> (optional regex: prefix allowed)
    if ($line =~ /\Aquery:(?:regex:)?(.+)\z/i) {
        my ($re, $err) = _compile_safe_regex($1, $ci, $line_num, 'query');
        return (undef, $err) if $err;
        return ($attach_meta->({
            raw    => $line,
            type   => 'query',
            target => 'query',
            regex  => $re,
        }), undef);
    }

    # Regex rule: regex:<pattern>
    if ($line =~ /\Aregex:(.+)\z/i) {
        my ($re, $err) = _compile_safe_regex($1, $ci, $line_num, 'regex');
        return (undef, $err) if $err;
        return ($attach_meta->({
            raw    => $line,
            type   => 'regex',
            target => 'path',
            regex  => $re,
        }), undef);
    }

    # Explicit exact rule: exact:/foo/bar
    if ($line =~ /\Aexact:(.+)\z/i) {
        my $val = $1;
        $val = '/' . $val unless substr($val, 0, 1) eq '/';
        my $key = $ci ? lc($val) : $val;
        return ($attach_meta->({
            raw  => $line,
            type => 'exact',
            key  => $key,
        }), undef);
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
        return ($attach_meta->({
            raw    => $line,
            type   => 'glob',
            target => $target,
            regex  => $re,
        }), undef);
    }

    # Path prefix rule: starts AND ends with '/' (e.g. /.git/)
    if (length($line) >= 2 && substr($line, 0, 1) eq '/' && substr($line, -1) eq '/') {
        my $trimmed = $line;
        $trimmed =~ s{/+\z}{};
        my $quoted = quotemeta($trimmed);
        my $re = $ci ? qr/\A$quoted(?:\/|\z)/i : qr/\A$quoted(?:\/|\z)/;
        return ($attach_meta->({
            raw    => $line,
            type   => 'prefix',
            target => 'path',
            regex  => $re,
        }), undef);
    }

    # Exact path rule: starts with '/' and no wildcards
    if (substr($line, 0, 1) eq '/') {
        my $key = $ci ? lc($line) : $line;
        return ($attach_meta->({
            raw  => $line,
            type => 'exact',
            key  => $key,
        }), undef);
    }

    # Relative directory rule without leading '/' (e.g. __pycache__/, CVS/, _darcs/)
    # Matches that directory segment at any depth in the normalized path.
    if (substr($line, -1) eq '/') {
        my $trimmed = $line;
        $trimmed =~ s{/+\z}{};
        my $quoted = quotemeta($trimmed);
        my $re = $ci ? qr{(?:\A|/)$quoted(?:/|\z)}i : qr{(?:\A|/)$quoted(?:/|\z)};
        return ($attach_meta->({
            raw    => $line,
            type   => 'prefix',
            target => 'path',
            regex  => $re,
        }), undef);
    }

    # Relative multi-segment path rule without leading '/' (e.g. cgi-bin/test-cgi, uploads/up.php)
    if (index($line, '/') >= 0) {
        my $quoted = quotemeta($line);
        my $re = $ci ? qr{(?:\A|/)$quoted\z}i : qr{(?:\A|/)$quoted\z};
        return ($attach_meta->({
            raw    => $line,
            type   => 'regex',
            target => 'path',
            regex  => $re,
        }), undef);
    }

    # Bare filename: matches basename at any directory depth
    my $key = $ci ? lc($line) : $line;
    return ($attach_meta->({
        raw  => $line,
        type => 'basename',
        key  => $key,
    }), undef);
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

sub _unwrap_re_str {
    my ($re) = @_;
    my $s = "$re";
    # Strip Perl's outer (?^i:...) / (?^u:...) / (?^:...) wrapper so the combined
    # alternation compiles into Perl 5's native C-level TRIE optimizer!
    if ($s =~ /\A\(\?\^[a-z\-]*:(.*)\)\z/s) {
        return $1;
    }
    return $s;
}

sub _build_prefilters {
    my ($rules, $chunk_size, $ci) = @_;
    my $n = scalar(@{$rules || []});
    return [] unless $n;
    # Dynamic regex chunk auto-tuning based on compiled rule count (#1042)
    $chunk_size ||= ($n > 400 ? 96 : ($n > 150 ? 64 : 32));
    $ci = 1 unless defined $ci;
    my @chunks;

    for (my $i = 0; $i < $n; $i += $chunk_size) {
        my $end = $i + $chunk_size - 1;
        $end = $n - 1 if $end >= $n;
        my @slice = @{$rules}[$i .. $end];
        my $combined = eval {
            my $expr = join('|', map { _unwrap_re_str($_->{regex}) } @slice);
            $ci ? qr/$expr/i : qr/$expr/;
        };
        push @chunks, {
            combined => $combined,    # undef if ever failed -> falls back to direct loop
            rules    => \@slice,
        };
    }
    return \@chunks;
}

# Compiled rule-metadata cache skipping re-parse on rapid restarts when mtime matches (#1021)
sub save_rule_cache {
    my ($file, $source_mtime, $rules_text) = @_;
    return 0 unless defined $file && defined $rules_text;
    require Digest::SHA;
    my $payload = TrapGuard::Config::json_codec(0)->encode({
        version => 1,
        mtime   => int($source_mtime || 0),
        sha256  => Digest::SHA::sha256_hex($rules_text),
        lines   => scalar(grep { /\S/ && !/\A\s*#/ } split /\r?\n/, $rules_text),
    });
    TrapGuard::Config::write_file_atomic($file, $payload, 0640);
    return 1;
}

sub load_rule_cache {
    my ($file, $expected_mtime, $expected_sha256) = @_;
    return undef unless defined $file && -f $file;
    my ($obj, $err) = TrapGuard::Config::decode_json_safe(TrapGuard::Config::read_text_file($file));
    return undef unless ref($obj) eq 'HASH' && ($obj->{version} || 0) == 1;
    return undef if defined $expected_mtime  && int($obj->{mtime} || 0) != int($expected_mtime);
    return undef if defined $expected_sha256 && ($obj->{sha256} // '') ne $expected_sha256;
    return $obj;
}

sub compile_rules {
    my ($text, $ci, %opts) = @_;
    $ci = 1 unless defined $ci;
    $text = '' unless defined $text;

    my %disabled = map { lc($_) => 1 } grep { defined && length } @{$opts{disabled_categories} || []};
    my %enabled  = map { lc($_) => 1 } grep { defined && length } @{$opts{enabled_categories}  || []};

    my %basename_map;
    my %exact_map;
    my %prefix_map;
    my %ja3_map;
    my %ja4_map;
    my @inline_exclusions;
    my @pattern_rules;
    my @scoped_rules;
    my @path_rules;
    my @base_pattern_rules;
    my @ua_rules;
    my @query_rules;
    my @errors;
    my %seen_raw;
    my $count = 0;
    my $expired_count = 0;
    my $next_expires;
    my $now_epoch = CORE::time();
    my $line_num = 0;

    my $cur_source = 'local';
    my $cur_cat    = {
        slug            => 'custom',
        title           => 'Custom / Uncategorized Rules',
        description     => 'User-defined custom rules added locally',
        default_enabled => 1,
        enabled         => $disabled{custom} ? 0 : 1,
        source          => 'local',
        total_rules     => 0,
        active_rules    => 0,
    };
    my @cat_order;
    my %cat_by_slug;
    my $ensure_cat = sub {
        my ($cat) = @_;
        if (!exists $cat_by_slug{$cat->{slug}}) {
            $cat_by_slug{$cat->{slug}} = $cat;
            push @cat_order, $cat->{slug};
        }
        return $cat_by_slug{$cat->{slug}};
    };

    for my $raw (split /\r?\n/, $text) {
        $line_num++;
        my $line = $raw;
        $line =~ s/\A\s+//;
        $line =~ s/\s+\z//;
        next if $line eq '';

        # Internal source marker injected by reload()
        if ($line =~ /\A#\s*\@source\s+(master|local)\z/i) {
            $cur_source = lc($1);
            $cur_cat = {
                slug            => 'custom',
                title           => 'Custom / Local Rules',
                description     => 'Your own local rules in rules.conf (never overwritten by Master updates)',
                default_enabled => 1,
                enabled         => $disabled{custom} ? 0 : 1,
                source          => $cur_source,
                total_rules     => 0,
                active_rules    => 0,
            };
            next;
        }

        # Declarative section header:
        #   # @section <slug> | <Human Title> | <on|off> | <Short description>
        if ($line =~ /\A#\s*\@section\s+(.+)\z/i) {
            my @parts = split /\s*\|\s*/, $1, 4;
            my $slug  = lc($parts[0] // '');
            $slug =~ s/\A\s+|\s+\z//g;
            if ($slug =~ /\A[a-z0-9_\-]{1,48}\z/) {
                my $title = (defined $parts[1] && $parts[1] =~ /\S/) ? $parts[1] : ucfirst($slug);
                $title =~ s/\A\s+|\s+\z//g;
                my $def_raw = lc($parts[2] // 'on');
                $def_raw =~ s/\A\s+|\s+\z//g;
                my $def_on = ($def_raw eq 'off') ? 0 : 1;
                my $desc   = defined $parts[3] ? $parts[3] : '';
                $desc =~ s/\A\s+|\s+\z//g;
                my $is_on = $def_on ? ($disabled{$slug} ? 0 : 1) : ($enabled{$slug} ? 1 : 0);
                if (exists $cat_by_slug{$slug}) {
                    $cur_cat = $cat_by_slug{$slug};
                    $cur_cat->{source} = 'both' if $cur_cat->{source} ne $cur_source;
                }
                else {
                    $cur_cat = $ensure_cat->({
                        slug            => $slug,
                        title           => $title,
                        description     => $desc,
                        default_enabled => $def_on,
                        enabled         => $is_on,
                        source          => $cur_source,
                        total_rules     => 0,
                        active_rules    => 0,
                    });
                }
            }
            next;
        }

        # Explicit section close marker -> returns to default active custom section
        if ($line =~ /\A#\s*\@end-section\b/i) {
            $cur_cat = {
                slug            => 'custom',
                title           => 'Custom / Local Rules',
                description     => 'Your own local rules in rules.conf (never overwritten by Master updates)',
                default_enabled => 1,
                enabled         => $disabled{custom} ? 0 : 1,
                source          => $cur_source,
                total_rules     => 0,
                active_rules    => 0,
            };
            next;
        }

        # Rule expiration directive: "# @expires YYYY-MM-DD" applies to the next rule line
        if ($line =~ /\A#\s*\@expires\s+(\d{4})-(\d{2})-(\d{2})\b/i) {
            require Time::Local;
            my $ep = eval { Time::Local::timegm(59, 59, 23, $3, $2 - 1, $1) };
            $next_expires = $ep if defined $ep;
            next;
        }

        # Inline negation exclusion directive inside custom sections: "!exclude:/my-safe-path"
        if ($line =~ /\A!exclude:(.+)\z/i) {
            my $ex_pat = $1;
            $ex_pat =~ s/\A\s+|\s+\z//g;
            push @inline_exclusions, $ex_pat if $ex_pat ne '';
            next;
        }

        # Opt-in section rule line: "# @rule <pattern>" (safe comment on legacy v3 agents)
        my $is_opt_rule = 0;
        if ($line =~ /\A#\s*\@rule\s+(.+)\z/i) {
            $line = $1;
            $line =~ s/\A\s+|\s+\z//g;
            $is_opt_rule = 1;
        }
        elsif (substr($line, 0, 1) eq '#') {
            next;
        }
        elsif (!$cur_cat->{default_enabled}) {
            # A plain uncommented rule appended at the bottom of rules.conf after an
            # opt-in (off) section MUST remain active in custom/master rules!
            $cur_cat = {
                slug            => 'custom',
                title           => 'Custom / Additional Rules',
                description     => 'Additional active rules appended outside opt-in sections',
                default_enabled => 1,
                enabled         => $disabled{custom} ? 0 : 1,
                source          => $cur_source,
                total_rules     => 0,
                active_rules    => 0,
            };
        }

        # Skip expired temporary hotfix rules cleanly
        if (defined $next_expires) {
            my $exp = $next_expires;
            $next_expires = undef;
            if ($exp <= $now_epoch) {
                $expired_count++;
                next;
            }
        }

        # Register the active category once it actually contains at least one rule
        $cur_cat = $ensure_cat->($cur_cat);

        my $dedup_key = $cur_cat->{slug} . "\0" . ($ci ? lc($line) : $line);
        next if $seen_raw{$dedup_key}++;

        $cur_cat->{total_rules}++;

        # If this category is currently turned OFF, count it in metadata without compiling into active engine
        next unless $cur_cat->{enabled};

        my ($rule, $err) = _compile_single_rule($line, $ci, $line_num);
        if ($err) {
            push @errors, $err;
            next;
        }
        $rule->{category} = $cur_cat->{slug};

        # Skip global duplicates across master + local files
        my $glob_key = $ci ? lc($line) : $line;
        if (exists $seen_raw{"G\0$glob_key"}) {
            $cur_cat->{active_rules}++;
            next;
        }
        $seen_raw{"G\0$glob_key"} = 1;

        $count++;
        $cur_cat->{active_rules}++;

        if (defined $rule->{method} || defined $rule->{status}) {
            push @scoped_rules, $rule;
        }
        elsif ($rule->{type} eq 'ja3') {
            $ja3_map{$rule->{key}} //= $rule;
        }
        elsif ($rule->{type} eq 'ja4') {
            $ja4_map{$rule->{key}} //= $rule;
        }
        elsif ($rule->{type} eq 'basename') {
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
        elsif ($rule->{type} eq 'prefix' && $rule->{raw} =~ m{\A/([^/]+)/}) {
            # Leading-slash prefix rule: O(1) first-segment hash dispatch!
            my $seg1 = $ci ? lc($1) : $1;
            push @{$prefix_map{$seg1}}, $rule;
            push @pattern_rules, $rule;
        }
        else {
            push @pattern_rules, $rule;
            if ($rule->{target} eq 'basename') {
                push @base_pattern_rules, $rule;
            }
            else {
                push @path_rules, $rule;
            }
        }
    }

    my @categories = map { $cat_by_slug{$_} } @cat_order;

    return ({
        basename_map      => \%basename_map,
        exact_map         => \%exact_map,
        prefix_map        => \%prefix_map,
        ja3_map           => \%ja3_map,
        ja4_map           => \%ja4_map,
        inline_exclusions => \@inline_exclusions,
        pattern_rules     => \@pattern_rules,
        scoped_rules     => \@scoped_rules,
        path_prefilters  => _build_prefilters(\@path_rules, 80, $ci),
        base_prefilters  => _build_prefilters(\@base_pattern_rules, 80, $ci),
        ua_rules         => \@ua_rules,
        ua_prefilters    => _build_prefilters(\@ua_rules, 128, 1),
        query_rules      => \@query_rules,
        query_prefilters => _build_prefilters(\@query_rules, 64, $ci),
        categories       => \@categories,
        count            => $count,
        expired_count    => $expired_count,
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

sub _category_disabled_for_domain {
    my ($self, $cat, $domain) = @_;
    return 0 unless defined $domain && $domain ne '' && ref($self->{domain_categories}) eq 'HASH';
    my $dc = $self->{domain_categories}{lc($domain)};
    return 0 unless ref($dc) eq 'HASH' && ref($dc->{disable}) eq 'ARRAY';
    my $lc_cat = lc($cat // '');
    for my $d (@{$dc->{disable}}) {
        return 1 if defined $d && lc($d) eq $lc_cat;
    }
    return 0;
}

sub _hit_result {
    my ($self, $r, $domain, $norm_path, $basename, $query_str) = @_;
    my $cat = $r->{category} // 'custom';
    return undef if $self->_category_disabled_for_domain($cat, $domain);
    my $is_shadow = $self->{_shadow_map}{lc($cat)} ? 1 : 0;
    if (!$is_shadow && ref($self->{_rule_shadow_until}) eq 'HASH') {
        my $until = $self->{_rule_shadow_until}{lc($r->{raw} // '')};
        $is_shadow = 1 if defined $until && $until > CORE::time();
    }
    return {
        matched         => 1,
        excluded        => 0,
        excluded_by     => undef,
        matched_rule    => $r->{raw},
        rule_type       => $r->{type},
        category        => $cat,
        shadow          => $is_shadow,
        ttl             => $r->{ttl},
        cve             => $r->{cve},
        severity        => $r->{severity},
        mitre           => $r->{mitre},
        rate            => $r->{rate},
        normalized_path => $norm_path,
        basename        => $basename,
        query           => $query_str,
    };
}

# Canonical predicate for standard search-engine, browser & AI discovery files that should never trigger blocks
sub is_search_discovery_path {
    my ($path) = @_;
    return 0 unless defined $path && $path ne '';
    my $p = lc($path);
    $p =~ s/\?.*\z//;
    $p =~ s{/+}{/}g;
    $p =~ s{/\z}{} if length($p) > 1;
    return 1 if $p eq '/robots.txt'
        || $p eq '/ads.txt'
        || $p eq '/app-ads.txt'
        || $p eq '/sellers.json'
        || $p eq '/humans.txt'
        || $p eq '/security.txt'
        || $p eq '/trust.txt'
        || $p eq '/.well-known/security.txt'
        || $p eq '/.well-known/trust.txt'
        || $p eq '/.well-known/ai-plugin.json'
        || $p eq '/.well-known/traffic-advice'
        || $p eq '/.well-known/assetlinks.json'
        || $p eq '/.well-known/apple-app-site-association'
        || $p eq '/.well-known/apple-developer-merchantid-domain-association'
        || $p eq '/.well-known/change-password'
        || $p eq '/.well-known/gpc.json'
        || $p eq '/.well-known/dnt-policy.txt'
        || $p eq '/.well-known/mta-sts.txt'
        || $p eq '/.well-known/webfinger'
        || $p eq '/.well-known/host-meta'
        || $p eq '/.well-known/nodeinfo'
        || $p eq '/.well-known/openid-configuration'
        || $p eq '/.well-known/jwks.json'
        || $p eq '/llms.txt'
        || $p eq '/llms-full.txt'
        || $p eq '/ai.txt'
        || $p eq '/favicon.ico'
        || $p eq '/favicon.png'
        || $p eq '/favicon.svg'
        || $p eq '/favicon.gif'
        || $p eq '/safari-pinned-tab.svg'
        || $p eq '/browserconfig.xml'
        || $p eq '/manifest.json'
        || $p eq '/manifest.webmanifest'
        || $p eq '/site.webmanifest'
        || $p eq '/opensearch.xml'
        || $p eq '/service-worker.js'
        || $p eq '/sw.js'
        || $p eq '/crossdomain.xml'
        || $p eq '/clientaccesspolicy.xml'
        || $p eq '/bingsiteauth.xml'
        || $p eq '/feed'
        || $p eq '/feed/atom'
        || $p eq '/feed/rss'
        || $p eq '/feed/rss2'
        || $p eq '/comments/feed'
        || $p eq '/rss'
        || $p eq '/rss.xml'
        || $p eq '/rss2.xml'
        || $p eq '/atom.xml'
        || $p eq '/index.xml'
        || $p eq '/rdf.xml'
        || $p eq '/sitemap.xsl'
        || $p eq '/main-sitemap.xsl'
        || $p =~ m{\A/(?:sitemaps/)?(?:[a-z0-9._\-]*-)?(?:wp-)?sitemap[a-z0-9._\-]*\.(?:xml|xml\.gz|txt|rss|xsl)\z}
        || $p =~ m{\A/favicon-[a-z0-9._\-]+\.(?:png|ico|svg|webp)\z}
        || $p =~ m{\A/(?:apple-touch-icon|android-chrome|mstile)[a-z0-9._\-]*\.png\z}
        || $p =~ m{\A/\.well-known/(?:acme-challenge|pki-validation)/}
        || $p =~ m{\A/(?:google[0-9a-f]{8,32}|yandex_[0-9a-f]{8,32}|baidu_verify_[a-z0-9_\-]{4,40}|naver[0-9a-f]{8,32}|pinterest-[0-9a-f]{8,32})\.html\z};
    return 0;
}

sub explain {
    my ($self, $raw_target, $domain, $user_agent, $pre_norm_path, $pre_basename, $method, $status, $ja3, $ja4) = @_;
    my ($norm_path, $basename) = defined $pre_norm_path
        ? ($pre_norm_path, defined $pre_basename ? $pre_basename : '')
        : normalize_url_path($raw_target);
    my $query_str = (defined $raw_target && index($raw_target, '?') >= 0) ? extract_query_string($raw_target) : '';
    my $ua        = defined $user_agent ? $user_agent : '';

    # Cap lengths evaluated against pattern regexes to prevent ReDoS CPU spikes
    my $eval_path  = length($norm_path) > $MAX_EVAL_PATH_LEN  ? substr($norm_path, 0, $MAX_EVAL_PATH_LEN)  : $norm_path;
    my $eval_query = length($query_str) > $MAX_EVAL_QUERY_LEN ? substr($query_str, 0, $MAX_EVAL_QUERY_LEN) : $query_str;
    my $eval_ua    = length($ua)        > $MAX_EVAL_UA_LEN    ? substr($ua,        0, $MAX_EVAL_UA_LEN)    : $ua;

    my $ci        = $self->{case_insensitive};
    my $cmp_path  = $ci ? lc($eval_path) : $eval_path;
    my $cmp_base  = $ci ? lc($basename)  : $basename;

    # Built-in zero-touch ACME / AutoSSL / Sectigo / ZeroSSL challenge-path & validation-UA immunity (#537, #1079)
    if ($cmp_path =~ m{\A/\.well-known/(?:acme-challenge|pki-validation)/}
        || ($eval_ua ne '' && $eval_ua =~ /\b(?:Let's Encrypt validation server|ZeroSSL|Sectigo DCV|COMODO DCV|cPanel-HTTP-Client)\b/i))
    {
        return {
            matched         => 0,
            excluded        => 1,
            excluded_by     => 'builtin:acme-autossl-immunity',
            matched_rule    => undef,
            rule_type       => undef,
            category        => undef,
            normalized_path => $norm_path,
            basename        => $basename,
            query           => $query_str,
        };
    }

    # Built-in WordPress Jetpack / ManageWP / MainWP / VaultPress management immunity (#533)
    if ($eval_ua ne '' && $eval_ua =~ /\b(?:Jetpack by WordPress\.com|ManageWP|MainWP|VaultPress)\b/i
        && $cmp_path =~ m{\A(?:/xmlrpc\.php|/wp-json/|/wp-cron\.php)\b})
    {
        return {
            matched         => 0,
            excluded        => 1,
            excluded_by     => 'builtin:wp-management-immunity',
            matched_rule    => undef,
            rule_type       => undef,
            category        => undef,
            normalized_path => $norm_path,
            basename        => $basename,
            query           => $query_str,
        };
    }

    # Built-in standard search-engine & AI crawler discovery file immunity (robots.txt, sitemaps, llms.txt, ads.txt, favicon)
    if (is_search_discovery_path($cmp_path)
        && ($eval_query eq '' || $eval_query !~ /(?:union\s+select|<script|\.\.\/|etc\/passwd|\$\{jndi:|(?:^|&)(?:cmd|exec)=)/i))
    {
        return {
            matched         => 0,
            excluded        => 1,
            excluded_by     => 'builtin:search-ai-discovery-immunity',
            matched_rule    => undef,
            rule_type       => undef,
            category        => undef,
            normalized_path => $norm_path,
            basename        => $basename,
            query           => $query_str,
        };
    }

    if (@{$self->{_exclusions}}) {
        my $excluded_by = $self->_check_exclusions($eval_path, $cmp_path, $basename, $cmp_base, $domain, $eval_ua, $eval_query);
        if (defined $excluded_by) {
            return {
                matched         => 0,
                excluded        => 1,
                excluded_by     => $excluded_by,
                matched_rule    => undef,
                rule_type       => undef,
                category        => undef,
                normalized_path => $norm_path,
                basename        => $basename,
                query           => $query_str,
            };
        }
    }

    # 0a. Fast O(1) TLS JA3 / JA4 fingerprint rules
    if (defined $ja3 && $ja3 ne '' && exists $self->{_ja3_map}{lc($ja3)}) {
        my $res = $self->_hit_result($self->{_ja3_map}{lc($ja3)}, $domain, $norm_path, $basename, $query_str);
        return $res if $res;
    }
    if (defined $ja4 && $ja4 ne '' && exists $self->{_ja4_map}{lc($ja4)}) {
        my $res = $self->_hit_result($self->{_ja4_map}{lc($ja4)}, $domain, $norm_path, $basename, $query_str);
        return $res if $res;
    }

    # 0. Method / Status scoped rules (e.g. method:POST:/api/legacy-upload, status:404:*.php)
    if (@{$self->{_scoped_rules}}) {
        my $req_m = defined $method ? uc($method) : '';
        my $req_s = defined $status ? int($status) : 0;
        for my $r (@{$self->{_scoped_rules}}) {
            next if defined $r->{method} && $req_m ne $r->{method};
            next if defined $r->{status} && $req_s != $r->{status};
            if (_rule_matches($r, $eval_path, $cmp_path, $basename, $cmp_base, $eval_ua, $eval_query)) {
                my $res = $self->_hit_result($r, $domain, $norm_path, $basename, $query_str);
                return $res if $res;
            }
        }
    }

    # 1. Fast O(1) basename lookup
    if ($cmp_base ne '' && exists $self->{_basename_map}{$cmp_base}) {
        my $res = $self->_hit_result($self->{_basename_map}{$cmp_base}, $domain, $norm_path, $basename, $query_str);
        return $res if $res;
    }

    # 2. Fast O(1) exact path lookup
    if (exists $self->{_exact_map}{$cmp_path}) {
        my $res = $self->_hit_result($self->{_exact_map}{$cmp_path}, $domain, $norm_path, $basename, $query_str);
        return $res if $res;
    }

    # 3. Fast O(1) first-segment leading-slash prefix lookup (e.g. /.git/, /vendor/)
    if (%{$self->{_prefix_map}} && length($cmp_path) > 1) {
        my $slash2 = index($cmp_path, '/', 1);
        my $seg1 = $slash2 > 0 ? substr($cmp_path, 1, $slash2 - 1) : substr($cmp_path, 1);
        if (exists $self->{_prefix_map}{$seg1}) {
            for my $r (@{$self->{_prefix_map}{$seg1}}) {
                if ($eval_path =~ $r->{regex}) {
                    my $res = $self->_hit_result($r, $domain, $norm_path, $basename, $query_str);
                    return $res if $res;
                }
            }
        }
    }

    # 4. Combined prefilter scan for basename globs (1 regex per 80 rules!)
    if ($basename ne '' && @{$self->{_base_prefilters}}) {
        for my $ch (@{$self->{_base_prefilters}}) {
            next if defined $ch->{combined} && $basename !~ $ch->{combined};
            for my $r (@{$ch->{rules}}) {
                if ($basename =~ $r->{regex}) {
                    my $res = $self->_hit_result($r, $domain, $norm_path, $basename, $query_str);
                    return $res if $res;
                }
            }
        }
    }

    # 5. Combined prefilter scan for path globs, relative prefixes, and regexes
    if (@{$self->{_path_prefilters}}) {
        for my $ch (@{$self->{_path_prefilters}}) {
            next if defined $ch->{combined} && $eval_path !~ $ch->{combined};
            for my $r (@{$ch->{rules}}) {
                if ($eval_path =~ $r->{regex}) {
                    my $res = $self->_hit_result($r, $domain, $norm_path, $basename, $query_str);
                    return $res if $res;
                }
            }
        }
    }

    # 6. Query-string exploit rules (ONLY evaluated when a query string exists; combined prefilter)
    if ($eval_query ne '' && @{$self->{_query_prefilters}}) {
        for my $ch (@{$self->{_query_prefilters}}) {
            next if defined $ch->{combined} && $eval_query !~ $ch->{combined};
            for my $r (@{$ch->{rules}}) {
                if ($eval_query =~ $r->{regex}) {
                    my $res = $self->_hit_result($r, $domain, $norm_path, $basename, $query_str);
                    return $res if $res;
                }
            }
        }
    }

    # 7. User-Agent scanner/agent rules (combined prefilter skips 99.9% of browsers in 1 pass!)
    if ($eval_ua ne '' && $eval_ua ne '-' && @{$self->{_ua_prefilters}}) {
        for my $ch (@{$self->{_ua_prefilters}}) {
            next if defined $ch->{combined} && $eval_ua !~ $ch->{combined};
            for my $r (@{$ch->{rules}}) {
                if ($eval_ua =~ $r->{regex}) {
                    my $res = $self->_hit_result($r, $domain, $norm_path, $basename, $query_str);
                    return $res if $res;
                }
            }
        }
    }

    return {
        matched         => 0,
        excluded        => 0,
        excluded_by     => undef,
        matched_rule    => undef,
        rule_type       => undef,
        category        => undef,
        normalized_path => $norm_path,
        basename        => $basename,
        query           => $query_str,
    };
}

sub match {
    my ($self, $raw_target, $domain, $user_agent, $method, $status, $ja3, $ja4) = @_;
    my $res = $self->explain($raw_target, $domain, $user_agent, undef, undef, $method, $status, $ja3, $ja4);
    return undef unless $res->{matched};
    return {
        rule     => $res->{matched_rule},
        type     => $res->{rule_type},
        category => $res->{category},
        shadow   => $res->{shadow} ? 1 : 0,
        (defined $res->{ttl}      ? (ttl      => $res->{ttl})      : ()),
        (defined $res->{cve}      ? (cve      => $res->{cve})      : ()),
        (defined $res->{severity} ? (severity => $res->{severity}) : ()),
        (defined $res->{mitre}    ? (mitre    => $res->{mitre})    : ()),
        (defined $res->{rate}     ? (rate     => $res->{rate})     : ()),
        path     => $res->{normalized_path},
        basename => $res->{basename},
    };
}

sub match_fast {
    my ($self, $raw_target, $domain, $user_agent, $norm_path, $basename, $method, $status, $ja3, $ja4) = @_;
    my $res = $self->explain($raw_target, $domain, $user_agent, $norm_path, $basename, $method, $status, $ja3, $ja4);
    return undef unless $res->{matched};
    return {
        rule     => $res->{matched_rule},
        type     => $res->{rule_type},
        category => $res->{category},
        shadow   => $res->{shadow} ? 1 : 0,
        (defined $res->{ttl}      ? (ttl      => $res->{ttl})      : ()),
        (defined $res->{cve}      ? (cve      => $res->{cve})      : ()),
        (defined $res->{severity} ? (severity => $res->{severity}) : ()),
        (defined $res->{mitre}    ? (mitre    => $res->{mitre})    : ()),
        (defined $res->{rate}     ? (rate     => $res->{rate})     : ()),
        path     => $res->{normalized_path},
        basename => $res->{basename},
    };
}

sub profile_rules {
    my ($self, $samples, $iters) = @_;
    require Time::HiRes;
    $iters ||= 200;
    my @urls = (ref($samples) eq 'ARRAY' && @{$samples})
        ? @{$samples}
        : (
            '/index.php',
            '/blog/2026/how-to-secure-nginx-with-trapguard',
            '/api/v2/products?category=hosting&page=3&sort=price',
            '/wp-content/themes/storefront/assets/css/style.min.css',
            '/assets/images/hero-banner-2026.webp',
        );
    my $ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36';
    my @all_rules = (
        @{$self->{_rules} || []},
        @{$self->{_query_rules} || []},
        @{$self->{_ua_rules} || []},
        @{$self->{_scoped_rules} || []},
    );
    my @results;
    for my $r (@all_rules) {
        next unless defined $r->{regex};
        my $t0 = Time::HiRes::time();
        for (1 .. $iters) {
            for my $u (@urls) {
                if ($r->{type} eq 'user_agent') {
                    my $ok = ($ua =~ $r->{regex});
                }
                else {
                    my $ok = ($u =~ $r->{regex});
                }
            }
        }
        my $elapsed_us = (Time::HiRes::time() - $t0) * 1_000_000;
        my $avg_us     = $elapsed_us / ($iters * scalar(@urls));
        push @results, {
            rule     => $r->{raw},
            type     => $r->{type},
            category => ($r->{category} // 'custom'),
            avg_us   => sprintf('%.3f', $avg_us) + 0,
        };
    }
    @results = sort { $b->{avg_us} <=> $a->{avg_us} } @results;
    return \@results;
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
        my $check_line = $line;
        $check_line =~ s/\s+#\s+(?:(?:cve|severity|mitre|ttl)=[^\s]+\s*)+\z//i;
        $check_line =~ s/\A(?:ttl=\d+:|method:[A-Z]+:|status:[1-5]\d{2}:)+//gi;

        # Flag dead path rules containing query '?' or double '//' (normalization strips both!)
        if ($check_line !~ /\A(?:ua:|query:|regex:)/i) {
            if ($check_line =~ /\/\/+/) {
                push @warnings, "Line $ln: dead path rule '$line' contains '//' (normalization collapses slashes)";
            }
            if ($check_line =~ /\?.*=/) {
                push @warnings, "Line $ln: dead path rule '$line' contains query string '?...' (use query:regex: instead)";
            }
        }
        # Flag dangerously short unanchored ua: substrings (< 5 chars easily collide with real browsers/SDKs!)
        if ($check_line =~ /\Aua:([^:*?]+)\z/i && length($1) < 5) {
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
        ['/',                                      'DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)'],
        ['/',                                      'GitHub-Hookshot/a1b2c3d'],
        ['/',                                      'PayPal IPN ( https://www.paypal.com/ipn )'],
        ['/',                                      'Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)'],
        ['/',                                      'GPTBot/1.0 (+https://openai.com/gptbot)'],
        ['/',                                      'ClaudeBot/1.0; +claudebot@anthropic.com'],
        ['/_next/static/chunks/main-1234.js',      'Mozilla/5.0'],
        ['/graphql?operationName=GetProducts',     'Mozilla/5.0'],
        ['/checkout/order-received/4812/?key=wc',  'Mozilla/5.0'],
        ['/wp-admin/admin-ajax.php?action=ping',   'Mozilla/5.0'],
        ['/wp-json/wc/v3/orders?status=completed', 'Mozilla/5.0'],
        ['/.well-known/acme-challenge/token123',   'Let\'s Encrypt validation server'],
        ['/.well-known/security.txt',              'Mozilla/5.0'],
        ['/metrics',                               'Prometheus/2.50.0'],
        ['/healthz',                               'kube-probe/1.30'],
        ['/feed/rss2/',                            'Feedly/1.0'],
        ['/oauth/callback?code=abc123&state=xyz',  'Mozilla/5.0'],
        ['/auth/callback?provider=google',         'Mozilla/5.0'],
        ['/saml/acs',                              'Mozilla/5.0'],
        ['/wc-api/WC_Gateway_Stripe/',             'Stripe/1.0'],
        ['/stripe/webhook',                        'Stripe/1.0'],
        ['/webhooks/github',                       'GitHub-Hookshot/1.0'],
        ['/ipn/listener',                          'PayPal IPN'],
        ['/rest/V1/products?searchCriteria[pageSize]=20', 'Mozilla/5.0'],
        ['/sites/default/files/logo.png',          'Mozilla/5.0'],
        ['/media/templates/site/cassiopeia/css/template.min.css', 'Mozilla/5.0'],
        ['/sanctum/csrf-cookie',                   'Mozilla/5.0'],
        ['/api/v1/health',                         'Mozilla/5.0'],
    );
    for my $c (@benign_canaries) {
        my $m = $eng->match($c->[0], 'example.com', $c->[1]);
        if (defined $m) {
            push @warnings, "FALSE-POSITIVE RISK: benign request '$c->[0]' (UA='$c->[1]') matched rule '$m->{rule}'";
        }
    }

    # Verify inline rule test annotations: "# @test-match <url>" and "# @test-safe <url>"
    my $tln = 0;
    for my $raw (split /\r?\n/, ($text // '')) {
        $tln++;
        if ($raw =~ /\A\s*#\s*\@test-match\s+(\S+)(?:\s+(.*))?\z/i) {
            my ($turl, $tua) = ($1, $2 // 'Mozilla/5.0');
            my $m = $eng->match($turl, 'example.com', $tua);
            push @warnings, "Line $tln: \@test-match '$turl' did NOT match any active rule" unless defined $m;
        }
        elsif ($raw =~ /\A\s*#\s*\@test-safe\s+(\S+)(?:\s+(.*))?\z/i) {
            my ($turl, $tua) = ($1, $2 // 'Mozilla/5.0');
            my $m = $eng->match($turl, 'example.com', $tua);
            push @warnings, "Line $tln: \@test-safe '$turl' unexpectedly matched rule '$m->{rule}'" if defined $m;
        }
    }

    return {
        valid      => (@{$errors} == 0) ? 1 : 0,
        rule_count => $compiled->{count},
        errors     => $errors,
        warnings   => \@warnings,
    };
}

# Visual/CLI rule authoring helper translating a sample attacker URL into a minimal safe rule (#1132)
sub suggest_rule_from_url {
    my ($sample_url) = @_;
    return (undef, 'Empty URL') unless defined $sample_url && $sample_url ne '';
    my ($norm, $base) = normalize_url_path($sample_url);
    my $qs = extract_query_string($sample_url);
    if ($qs ne '' && $qs =~ /(union\s+select|jndi:|php:\/\/filter|<script|169\.254\.169\.254)/i) {
        return ('query:regex:' . quotemeta($1), 'Suggested query-string exploit rule');
    }
    return (undef, 'Refusing to generate catch-all rule for root path "/"') if $norm eq '/' || $norm eq '/index.php' || $norm eq '/index.html';
    if ($norm =~ m{\A/(\.[a-z0-9_\-]+)/}i) {
        return ("/$1/", "Suggested hidden-directory prefix rule for $norm");
    }
    return ($norm, "Suggested exact path rule for $norm");
}

sub audit_exclusions_conflicts {
    my ($rules_text, $exclusions_text, $ci) = @_;
    $ci = 1 unless defined $ci;
    my $eng = __PACKAGE__->new(
        case_insensitive => $ci,
        rules_text       => ($rules_text // ''),
        exclusions_text  => ($exclusions_text // ''),
    );
    my @conflicts;
    for my $raw (split /\r?\n/, ($rules_text // '')) {
        my $line = $raw;
        $line =~ s/\A\s+|\s+\z//g;
        next if $line eq '' || substr($line, 0, 1) eq '#' || $line =~ /\A!exclude:/i;
        next if $line =~ /\A(?:ua:|query:|regex:|ja3:|ja4:|ttl=|method:|status:)/i;
        next if $line =~ /[*?]/;
        my $probe = substr($line, 0, 1) eq '/' ? $line : "/$line";
        my $exp = $eng->explain($probe, 'example.com', 'Mozilla/5.0');
        if ($exp->{excluded}) {
            push @conflicts, "Rule '$line' is neutralized by exclusion '$exp->{excluded_by}'";
        }
    }
    return \@conflicts;
}

# Differentiated AI Crawler Policy Classifier (#1305, #1336, #1338)
# Guarantees Googlebot, Bingbot, and Applebot are NEVER classified as ai_scrapers.
sub classify_ai_crawler {
    my ($ua) = @_;
    return 'human_or_unknown' unless defined $ua && $ua ne '';
    return 'search_index' if $ua =~ /\b(?:Googlebot|Bingbot|Applebot|DuckDuckBot|YandexBot)\b/i;
    return 'ai_search_citation' if $ua =~ /\b(?:OAI-SearchBot|ChatGPT-User|PerplexityBot|Perplexity-User|Claude-Web|Claude-SearchBot|YouBot)\b/i;
    return 'ai_training_harvester' if $ua =~ /\b(?:GPTBot|CCBot|Bytespider|ClaudeBot|anthropic-ai|Amazonbot|Meta-ExternalAgent|Diffbot|Omgilibot|FacebookBot|DataForSeoBot|cohere-ai)\b/i;
    return 'ai_offensive_agent' if $ua =~ /\b(?:AutoGPT-Sec|CAI-Agent|Reaper-AI|Villain-C2|PentestGPT|HexStrike|BurpGPT)\b/i;
    return 'human_or_unknown';
}

sub should_block_ai_crawler {
    my ($ua, $policy) = @_;
    $policy = lc($policy // 'allow_search_block_training');
    my $cls = classify_ai_crawler($ua);
    return 0 if $cls eq 'search_index' || $cls eq 'human_or_unknown';
    return 1 if $cls eq 'ai_offensive_agent';
    return 0 if $policy eq 'allow_all';
    return 1 if $policy eq 'block_all_ai';
    return $cls eq 'ai_training_harvester' ? 1 : 0;
}

# Record empirical rule hit frequency for hot-rule observability & ordering (#1034)
sub record_rule_hit {
    my ($self, $rule) = @_;
    return unless defined $rule && $rule ne '';
    $self->{_rule_hit_freq} ||= {};
    $self->{_rule_hit_freq}{$rule}++;
    if (scalar(keys %{$self->{_rule_hit_freq}}) > 2000) {
        # Keep top 500 hottest rules bounded
        my @top = (sort { $self->{_rule_hit_freq}{$b} <=> $self->{_rule_hit_freq}{$a} } keys %{$self->{_rule_hit_freq}})[0 .. 499];
        $self->{_rule_hit_freq} = { map { $_ => $self->{_rule_hit_freq}{$_} } grep { defined } @top };
    }
}

sub top_hot_rules {
    my ($self, $limit) = @_;
    $limit ||= 20;
    my $h = $self->{_rule_hit_freq} || {};
    my @keys = sort { $h->{$b} <=> $h->{$a} || $a cmp $b } keys %{$h};
    splice(@keys, $limit) if @keys > $limit;
    return [ map { { rule => $_, hits => $h->{$_} } } @keys ];
}

# Visual Rule Coverage Matrix mapping active rules to OWASP Top 10 & MITRE ATT&CK Initial Access (#1150)
sub coverage_matrix {
    my ($self) = @_;
    my %owasp = (
        'A01:Broken Access Control'      => 0,
        'A02:Cryptographic/Secret Leaks' => 0,
        'A03:Injection (SQLi/RCE/XSS)'   => 0,
        'A05:Security Misconfiguration'  => 0,
        'A06:Vulnerable Components/CVEs' => 0,
        'A07:Auth & Credential Attacks'  => 0,
        'A10:SSRF & Cloud Metadata'      => 0,
    );
    my %mitre = (
        'T1190:Exploit Public-Facing App' => 0,
        'T1552:Unsecured Credentials'     => 0,
        'T1595:Active Scanning'           => 0,
        'T1505:Web Shell Persistence'     => 0,
        'T1110:Brute Force'               => 0,
    );
    my @all = (
        @{$self->{_rules} || []},
        @{$self->{_query_rules} || []},
        @{$self->{_ua_rules} || []},
        @{$self->{_scoped_rules} || []},
        values(%{$self->{_basename_map} || {}}),
        values(%{$self->{_exact_map} || {}}),
    );
    for my $r (@all) {
        next unless ref($r) eq 'HASH';
        my $cat = lc($r->{category} // '');
        my $raw = lc($r->{raw} // '');
        if ($cat =~ /secret|env|backup|git|config|cloud/ || $raw =~ /\.env|\.git|\.sql|\.bak|aws/) {
            $owasp{'A02:Cryptographic/Secret Leaks'}++;
            $mitre{'T1552:Unsecured Credentials'}++;
        }
        elsif ($cat =~ /sqli|xss|rce|inject|traversal|lfi|xxe/ || $raw =~ /union|select|eval|php:\/\/|etc\/passwd/) {
            $owasp{'A03:Injection (SQLi/RCE/XSS)'}++;
            $mitre{'T1190:Exploit Public-Facing App'}++;
        }
        elsif ($cat =~ /webshell|backdoor|shell/) {
            $owasp{'A01:Broken Access Control'}++;
            $mitre{'T1505:Web Shell Persistence'}++;
        }
        elsif ($cat =~ /cve|wp|wordpress|cms|framework|router|iot|ai_infra/) {
            $owasp{'A06:Vulnerable Components/CVEs'}++;
            $mitre{'T1190:Exploit Public-Facing App'}++;
        }
        elsif ($cat =~ /auth|login|admin|panel/) {
            $owasp{'A07:Auth & Credential Attacks'}++;
            $mitre{'T1110:Brute Force'}++;
        }
        elsif ($cat =~ /ssrf|metadata|proxy/) {
            $owasp{'A10:SSRF & Cloud Metadata'}++;
            $mitre{'T1190:Exploit Public-Facing App'}++;
        }
        else {
            $owasp{'A05:Security Misconfiguration'}++;
            $mitre{'T1595:Active Scanning'}++;
        }
    }
    return { owasp => \%owasp, mitre => \%mitre, total_rules => scalar(@all) };
}

# Safe-mode rule staging: hold newly added custom rules in shadow/log-only mode for N hours (#1232)
sub stage_rule {
    my ($self, $raw_rule, $hours, $now) = @_;
    return 0 unless defined $raw_rule && $raw_rule ne '';
    $hours = ($hours && $hours > 0) ? $hours : 24;
    $now ||= CORE::time();
    $self->{_rule_shadow_until} ||= {};
    $self->{_rule_shadow_until}{lc($raw_rule)} = $now + int($hours * 3600);
    return $self->{_rule_shadow_until}{lc($raw_rule)};
}

sub active_staged_rules {
    my ($self, $now) = @_;
    $now ||= CORE::time();
    my $m = $self->{_rule_shadow_until} || {};
    my @out;
    for my $k (sort keys %{$m}) {
        push @out, { rule => $k, until => $m->{$k}, remaining_sec => ($m->{$k} - $now) }
            if ($m->{$k} || 0) > $now;
    }
    return \@out;
}

# Verify SHA-256 checksum of an external community rule pack (#1123)
sub verify_rule_feed_sha256 {
    my ($content, $expected_hex) = @_;
    require Digest::SHA;
    return { ok => 0, error => 'Missing expected SHA-256 digest' }
        unless defined $expected_hex && $expected_hex =~ /\A[0-9a-fA-F]{64}\z/;
    my $actual = Digest::SHA::sha256_hex(defined $content ? $content : '');
    my $ok = (lc($actual) eq lc($expected_hex)) ? 1 : 0;
    return { ok => $ok, actual => $actual, expected => lc($expected_hex) };
}

# ReDoS worst-case latency guard verifying every compiled rule finishes under threshold (#988)
sub check_redos_latency {
    my ($self, %opts) = @_;
    require Time::HiRes;
    my $max_ms = defined $opts{max_ms} ? $opts{max_ms} : 0.5;
    my $adversarial_path  = '/' . ('a' x 120) . '/' . ('b' x 120) . '?' . ('x=1&' x 40) . ('../' x 20);
    my $adversarial_ua    = 'Mozilla/5.0 (' . ('compat/' x 40) . ') ' . ('A' x 180);
    my @all = (
        @{$self->{_rules} || []},
        @{$self->{_query_rules} || []},
        @{$self->{_ua_rules} || []},
        @{$self->{_scoped_rules} || []},
    );
    my @slow;
    my $checked = 0;
    for my $r (@all) {
        next unless defined $r->{regex};
        $checked++;
        my $t0 = Time::HiRes::time();
        if (($r->{type} // '') eq 'user_agent') {
            my $m = ($adversarial_ua =~ $r->{regex});
        } else {
            my $m = ($adversarial_path =~ $r->{regex});
        }
        my $ms = (Time::HiRes::time() - $t0) * 1000.0;
        if ($ms > $max_ms) {
            push @slow, { rule => ($r->{raw} // ''), ms => sprintf('%.3f', $ms) + 0 };
        }
    }
    return {
        ok      => (@slow ? 0 : 1),
        checked => $checked,
        max_ms  => $max_ms,
        slow    => \@slow,
    };
}

1;
