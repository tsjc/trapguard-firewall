#!/usr/bin/env perl
# Weekly HTML executive security digest & appeal confirmation mailer (#299, #379, #927)
use strict;
use warnings;
use FindBin qw($RealBin);
use lib "$RealBin/../lib";
use POSIX qw(strftime);
use TrapGuard::Config ();
use TrapGuard::CSF ();
use TrapGuard::UI ();

my $to       = $ARGV[0] || '';
my $paths    = TrapGuard::Config::default_paths();
my $rows     = TrapGuard::CSF::read_history($paths->{history_file}, limit => 5000);
my $total    = scalar(@{$rows});
my $date_str = strftime('%Y-%m-%d', gmtime());
my %by_rule;
for my $r (@{$rows}) { $by_rule{$r->{rule} || 'unknown'}++; }
my @top = (sort { $by_rule{$b} <=> $by_rule{$a} } keys %by_rule);
@top = @top[0..9] if @top > 10;

my $html = "<!DOCTYPE html><html><body style=\"font-family:system-ui,sans-serif;color:#0f172a\">\n"
         . "<h2>TrapGuard Weekly Executive Security Digest ($date_str)</h2>\n"
         . "<p>Total blocked intrusion attempts logged: <strong>$total</strong></p>\n"
         . "<h3>Top Triggered Rules</h3><ul>\n"
         . join("", map { "<li><code>" . TrapGuard::UI::html_escape($_) . "</code>: $by_rule{$_}</li>\n" } @top)
         . "</ul></body></html>\n";

if ($to eq '' || $to eq '--stdout') {
    print $html;
    exit 0;
}

if (-x '/usr/sbin/sendmail') {
    open my $sm, '|-', '/usr/sbin/sendmail', '-t' or die "sendmail failed: $!\n";
    print $sm "To: $to\nSubject: TrapGuard Weekly Security Digest ($date_str)\nMIME-Version: 1.0\nContent-Type: text/html; charset=UTF-8\n\n$html";
    close $sm;
    print "Sent weekly digest to $to ($total events)\n";
} else {
    print $html;
}
