#!/usr/bin/env perl
# TrapGuard Low-Interaction SSH/FTP/Telnet Tarpit Companion Daemon (#176, #685)
# Accepts TCP connections on an unused honeypot port and drips slow banner bytes
# to tie up credential-stuffing bots while logging the source IP for TrapGuard.
use strict;
use warnings;
use IO::Socket::INET ();
use Getopt::Long qw(GetOptions);

my ($listen, $port, $delay, $max_bytes, $log_file, $once) = ('127.0.0.1', 2222, 2, 16, '', 0);
GetOptions(
    'listen=s'    => \$listen,
    'port=i'      => \$port,
    'delay=f'     => \$delay,
    'max-bytes=i' => \$max_bytes,
    'log=s'       => \$log_file,
    'once'        => \$once,
) or die "Usage: $0 [--listen 0.0.0.0] [--port 2222] [--delay 2] [--log /var/log/trapguard/tarpit.log]\n";

my $srv = IO::Socket::INET->new(
    LocalAddr => $listen,
    LocalPort => $port,
    Proto     => 'tcp',
    Listen    => 32,
    ReuseAddr => 1,
) or die "Cannot bind tarpit on $listen:$port: $!\n";

$SIG{PIPE} = 'IGNORE';
while (my $cli = $srv->accept()) {
    my $peer = $cli->peerhost() // 'unknown';
    if ($log_file ne '' && open my $lf, '>>', $log_file) {
        printf $lf "%s TARPIT_HIT ip=%s port=%d\n", scalar(gmtime()), $peer, $port;
        close $lf;
    }
    my $banner = "SSH-2.0-OpenSSH_8.9p1-TrapGuardTarpit\r\n";
    my $n = 0;
    for my $ch (split //, $banner) {
        last if $n++ >= $max_bytes;
        last unless eval { print $cli $ch; $cli->flush(); 1 };
        select(undef, undef, undef, $delay) if $delay > 0;
    }
    close $cli;
    last if $once;
}
exit 0;
