package TrapGuard::TOTP;

use strict;
use warnings;
use Digest::SHA qw(hmac_sha1);

# Pure-Perl zero-dependency RFC 6238 TOTP (6-digit, 30s period, HMAC-SHA1)
my $B32_ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

sub base32_encode {
    my ($bytes) = @_;
    return '' unless defined $bytes && length($bytes);
    my $bits = unpack('B*', $bytes);
    my $out  = '';
    for (my $i = 0; $i < length($bits); $i += 5) {
        my $chunk = substr($bits, $i, 5);
        $chunk .= '0' x (5 - length($chunk)) if length($chunk) < 5;
        $out .= substr($B32_ALPHA, oct("0b$chunk"), 1);
    }
    return $out;
}

sub base32_decode {
    my ($b32) = @_;
    return '' unless defined $b32 && $b32 ne '';
    my $s = uc($b32);
    $s =~ s/[^A-Z2-7]//g;
    my $bits = '';
    for my $ch (split //, $s) {
        my $idx = index($B32_ALPHA, $ch);
        next if $idx < 0;
        $bits .= sprintf('%05b', $idx);
    }
    my $len = int(length($bits) / 8) * 8;
    return pack('B*', substr($bits, 0, $len));
}

sub generate_secret {
    my ($byte_len) = @_;
    $byte_len ||= 20;
    my $buf = '';
    if (open my $ur, '<', '/dev/urandom') {
        binmode($ur);
        read($ur, $buf, $byte_len);
        close $ur;
    }
    while (length($buf) < $byte_len) {
        $buf .= chr(int(rand(256)));
    }
    return base32_encode(substr($buf, 0, $byte_len));
}

sub code_at {
    my ($secret_b32, $epoch, $period, $digits) = @_;
    $epoch  //= CORE::time();
    $period ||= 30;
    $digits ||= 6;
    my $key     = base32_decode($secret_b32);
    my $counter = int($epoch / $period);
    my $hi      = int($counter / 4294967296);
    my $lo      = $counter % 4294967296;
    my $msg     = pack('NN', $hi, $lo);
    my $hash    = hmac_sha1($msg, $key);
    my $offset  = ord(substr($hash, -1)) & 0x0f;
    my $bin     = unpack('N', substr($hash, $offset, 4)) & 0x7fffffff;
    my $mod     = 10 ** $digits;
    return sprintf("%0${digits}d", $bin % $mod);
}

sub verify_code {
    my ($secret_b32, $code, %opts) = @_;
    return 0 unless defined $secret_b32 && defined $code;
    my $clean = $code;
    $clean =~ s/\s+//g;
    return 0 unless $clean =~ /\A\d{6}\z/;
    my $now    = defined $opts{now}    ? $opts{now}    : CORE::time();
    my $period = defined $opts{period} ? $opts{period} : 30;
    my $window = defined $opts{window} ? $opts{window} : 1;
    for my $step (-$window .. $window) {
        my $want = code_at($secret_b32, $now + ($step * $period), $period, 6);
        # Constant-time 6-byte compare
        my $diff = 0;
        $diff |= ord(substr($clean, $_, 1)) ^ ord(substr($want, $_, 1)) for 0 .. 5;
        return 1 if $diff == 0;
    }
    return 0;
}

sub provisioning_uri {
    my ($secret_b32, $account, $issuer) = @_;
    $account ||= 'admin';
    $issuer  ||= 'TrapGuard';
    return "otpauth://totp/${issuer}:${account}?secret=${secret_b32}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30";
}

1;
