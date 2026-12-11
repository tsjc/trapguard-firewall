#!/usr/bin/env perl
use strict;
use warnings;
use lib '/usr/local/trapguard/lib';
use TrapGuard::Config ();
use TrapGuard::UI ();

my $paths = TrapGuard::Config::default_paths();
my $st = TrapGuard::UI::handle_request(
    paths  => $paths,
    mode   => 'standalone',
    method => ($ENV{REQUEST_METHOD} || 'GET'),
    query  => ($ENV{QUERY_STRING}   || ''),
);
print "Content-type: text/html; charset=utf-8\r\n\r\n";
print TrapGuard::UI::render_standalone_page($st);
