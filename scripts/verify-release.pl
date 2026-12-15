#!/usr/bin/env perl
# Release artifact hygiene & semantic-version consistency verifier (#997, #998, #999)
use strict;
use warnings;
use File::Spec ();

my $root = $ARGV[0] || '.';

open my $cfh, '<', File::Spec->catfile($root, 'lib', 'TrapGuard', 'Config.pm') or die $!;
my $cfg_src = do { local $/; <$cfh> };
close $cfh;
my ($ver) = $cfg_src =~ /our\s+\$VERSION\s*=\s*'([0-9]+\.[0-9]+\.[0-9]+)'/;
die "Could not extract \$VERSION from Config.pm\n" unless defined $ver;

open my $chfh, '<', File::Spec->catfile($root, 'CHANGELOG.md') or die $!;
my $chg = do { local $/; <$chfh> };
close $chfh;
die "CHANGELOG.md missing heading for v$ver\n" unless $chg =~ /^##\s+v\Q$ver\E\b/m;

# Verify cPanel AppConfig syntax (#999)
my $appcfg = File::Spec->catfile($root, 'whm', 'trapguard.conf');
if (-f $appcfg) {
    open my $afh, '<', $appcfg or die $!;
    my $ac = do { local $/; <$afh> };
    close $afh;
    die "whm/trapguard.conf missing name= or service=whostmgr\n"
        unless $ac =~ /^name=/m && $ac =~ /^service=whostmgr/m;
}

# Verify tarball has no macOS ._ or .DS_Store artifacts (#997)
my $tar = File::Spec->catfile($root, 'website', 'downloads', 'trapguard-latest.tar.gz');
if (-f $tar) {
    open my $tfh, '-|', 'tar', '-tzf', $tar or die $!;
    while (my $entry = <$tfh>) {
        die "Tarball contains junk macOS metadata: $entry" if $entry =~ m{(?:^|/)(?:\._|\.DS_Store)};
    }
    close $tfh;
}

print "Release hygiene OK: version=$ver, CHANGELOG matched, AppConfig valid, tarball clean\n";
exit 0;
