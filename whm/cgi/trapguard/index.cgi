#!/usr/local/cpanel/3rdparty/bin/perl
#WHMADDON:trapguard:TrapGuard CSF Blocker:trapguard.png
#ACLS:all

package cgi::trapguard;

use strict;
use warnings;
use FindBin qw($RealBin);
use lib '/usr/local/cpanel', '/usr/local/trapguard/lib', "$RealBin/../../../lib";

use TrapGuard::UI ();

run() unless caller();

sub run {
    # Enforce root ('all') ACL inside WHM
    my $has_whm_acls = eval { require Whostmgr::ACLS; 1 };
    if ($has_whm_acls) {
        Whostmgr::ACLS::init_acls();
        if (!Whostmgr::ACLS::checkacl('all')) {
            print "Status: 403 Forbidden\r\n";
            print "Content-type: text/html; charset=utf-8\r\n\r\n";
            print "<h1>Access Denied</h1><p>WHM root (all) privileges are required to access TrapGuard CSF Blocker.</p>\n";
            return 0;
        }
    }
    elsif (!$ENV{TRAPGUARD_ALLOW_STANDALONE}) {
        print "Status: 403 Forbidden\r\n";
        print "Content-type: text/html; charset=utf-8\r\n\r\n";
        print "<h1>Access Denied</h1><p>TrapGuard WHM interface must be accessed via WHM.</p>\n";
        return 0;
    }

    my ($state, $body);
    my $render_ok = eval {
        $state = TrapGuard::UI::handle_request(mode => 'whm');
        $body  = TrapGuard::UI::render_body($state);
        1;
    };
    if (!$render_ok) {
        my $err = TrapGuard::UI::html_escape($@ || 'Unknown TrapGuard error');
        print "Status: 500 Internal Server Error\r\n";
        print "Content-type: text/html; charset=utf-8\r\n";
        print "X-Content-Type-Options: nosniff\r\n\r\n";
        print "<div style='max-width:760px;margin:24px auto;padding:20px;border:1px solid #fca5a5;border-radius:10px;background:#fef2f2;font-family:sans-serif;color:#7f1d1d'>"
            . "<h2 style='margin-top:0'>TrapGuard Configuration or Runtime Error</h2>"
            . "<p>TrapGuard encountered an error loading its configuration or state:</p>"
            . "<pre style='background:#0f172a;color:#f8fafc;padding:12px;border-radius:6px;white-space:pre-wrap'>$err</pre>"
            . "<p>Run <code>trapguard-ctl validate</code> or <code>trapguard-ctl doctor</code> over SSH to inspect and repair.</p>"
            . "</div>\n";
        return 0;
    }

    print "Content-type: text/html; charset=utf-8\r\n";
    print "X-Content-Type-Options: nosniff\r\n";
    print "X-Frame-Options: SAMEORIGIN\r\n";
    print "Referrer-Policy: same-origin\r\n";
    print "Cache-Control: no-store, private\r\n\r\n";

    my $has_cp_template = eval { require Cpanel::Template; 1 };
    if ($has_cp_template && !$ENV{TRAPGUARD_STANDALONE_RENDER}) {
        my $ok = eval {
            Cpanel::Template::process_template(
                'whostmgr',
                {
                    template_file  => 'trapguard/index.tmpl',
                    print          => 1,
                    trapguard_body => $body,
                }
            );
            1;
        };
        return 1 if $ok;
    }

    print TrapGuard::UI::render_standalone_page($state);
    return 1;
}

1;
