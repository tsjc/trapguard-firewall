#!/usr/bin/env perl
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use File::Temp qw(tempdir);
use File::Spec ();
use File::Path qw(make_path);
use Test::More;

use_ok('TrapGuard::LogWatcher');

# 1. Skip filename checks
ok( TrapGuard::LogWatcher::should_skip_filename('example.com-bytes_log'), 'skips -bytes_log');
ok( TrapGuard::LogWatcher::should_skip_filename('example.com-ftp_log'),   'skips -ftp_log');
ok( TrapGuard::LogWatcher::should_skip_filename('ftpxferlog'),            'skips ftpxferlog');
ok( TrapGuard::LogWatcher::should_skip_filename('example.com.gz'),        'skips .gz');
ok( TrapGuard::LogWatcher::should_skip_filename('example.com.bkup'),      'skips .bkup');
ok( TrapGuard::LogWatcher::should_skip_filename('example.com.1'),         'skips rotated .1');
ok(!TrapGuard::LogWatcher::should_skip_filename('example.com'),           'keeps plain domlog');
ok(!TrapGuard::LogWatcher::should_skip_filename('example.com-ssl_log'),   'keeps -ssl_log');
ok(!TrapGuard::LogWatcher::should_skip_filename('access_log'),            'keeps access_log');

my $tmp     = tempdir(CLEANUP => 1);
my $domlogs = File::Spec->catdir($tmp, 'domlogs');
my $userdir = File::Spec->catdir($domlogs, 'cpaneluser');
make_path($userdir);

my $dom1  = File::Spec->catfile($domlogs, 'example.com-ssl_log');
my $hard  = File::Spec->catfile($userdir, 'example.com-ssl_log');
my $bytes = File::Spec->catfile($domlogs, 'example.com-bytes_log');
my $gz    = File::Spec->catfile($domlogs, 'example.com.gz');

_append($dom1,  "OLD LINE BEFORE START\n");
link($dom1, $hard) or die "Cannot create hardlink: $!";
_append($bytes, "100 200\n");
_append($gz,    "archive\n");

my $watcher = TrapGuard::LogWatcher->new(
    watch_dirs => [$domlogs],
);

# Initial discover seeks to EOF and deduplicates hardlink
my $added = $watcher->discover(seek_eof => 1);
is($added, 1, 'discovered exactly 1 unique file (hardlink deduplicated, bytes_log/gz skipped)');
is($watcher->watched_count(), 1, 'watched_count is 1');

my @seen;
my $cb = sub { my ($line, $path) = @_; chomp $line; push @seen, [$line, $path]; };

is($watcher->poll($cb), 0, 'does not emit historical lines before startup');

# Partial line buffering across two writes
_append($dom1, 'PARTIAL ');
is($watcher->poll($cb), 0, 'buffers incomplete line without newline');
_append($dom1, "COMPLETE\n");
is($watcher->poll($cb), 1, 'emits completed line');
is($seen[0][0], 'PARTIAL COMPLETE', 'reassembled partial line accurately');

# copytruncate handling (file shrinks below offset)
@seen = ();
open my $tfh, '>', $dom1 or die $!;
print {$tfh} "AFTER_TRUNC\n";
close $tfh;
is($watcher->poll($cb), 1, 'detects file truncation and reads from start');
is($seen[0][0], 'AFTER_TRUNC', 'read post-truncation content');

# Log rotation (rename old file + create new file at same path)
@seen = ();
_append($dom1, "LAST_BEFORE_ROTATE\n");
my $rotated = File::Spec->catfile($domlogs, 'example.com-ssl_log.1');
rename($dom1, $rotated) or die $!;
_append($dom1, "FIRST_AFTER_ROTATE\n");

$watcher->check_rotations($cb);
$watcher->poll($cb);
is_deeply([ map { $_->[0] } @seen ], ['LAST_BEFORE_ROTATE', 'FIRST_AFTER_ROTATE'],
    'drains last line of rotated file AND reads first line of replacement file');

# Brand new domain file appearing after startup (read from offset 0!)
@seen = ();
my $dom2 = File::Spec->catfile($domlogs, 'newsite.org');
_append($dom2, "NEW_DOMAIN_HIT\n");
my $added2 = $watcher->discover(seek_eof => 0);
is($added2, 1, 'discovered newly created domain log');
$watcher->poll($cb);
is_deeply([ map { $_->[0] } @seen ], ['NEW_DOMAIN_HIT'], 'reads newly created domain log from offset 0');

$watcher->close_all();
done_testing();

sub _append {
    my ($path, $data) = @_;
    open my $fh, '>>', $path or die "Cannot append $path: $!";
    print {$fh} $data;
    close $fh;
}
