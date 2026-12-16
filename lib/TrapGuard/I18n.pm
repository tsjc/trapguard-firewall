package TrapGuard::I18n;

use strict;
use warnings;

# Lightweight zero-dependency multi-language UI translation catalog
# Supports: en, es, de, fr, pt, ar (RTL), ja
my %CATALOG = (
    en => {
        dir => 'ltr', title => 'TrapGuard Firewall', status_running => 'Daemon Running',
        status_stopped => 'Daemon Stopped', blocked_24h => 'Blocked (24h)',
        total_blocked => 'Total Blocked', active_rules => 'Active Rules',
        allowlist => 'Allowlist', settings => 'Settings', unban => 'Unban',
    },
    es => {
        dir => 'ltr', title => 'Cortafuegos TrapGuard', status_running => 'Servicio Activo',
        status_stopped => 'Servicio Detenido', blocked_24h => 'Bloqueados (24h)',
        total_blocked => 'Total Bloqueados', active_rules => 'Reglas Activas',
        allowlist => 'Lista Blanca', settings => 'Configuracion', unban => 'Desbloquear',
    },
    de => {
        dir => 'ltr', title => 'TrapGuard Firewall', status_running => 'Daemon Aktiv',
        status_stopped => 'Daemon Gestoppt', blocked_24h => 'Blockiert (24h)',
        total_blocked => 'Gesamt Blockiert', active_rules => 'Aktive Regeln',
        allowlist => 'Allowlist', settings => 'Einstellungen', unban => 'Entsperren',
    },
    fr => {
        dir => 'ltr', title => 'Pare-feu TrapGuard', status_running => 'Daemon Actif',
        status_stopped => 'Daemon Arrete', blocked_24h => 'Bloques (24h)',
        total_blocked => 'Total Bloques', active_rules => 'Regles Actives',
        allowlist => 'Liste Blanche', settings => 'Parametres', unban => 'Debloquer',
    },
    pt => {
        dir => 'ltr', title => 'Firewall TrapGuard', status_running => 'Daemon Ativo',
        status_stopped => 'Daemon Parado', blocked_24h => 'Bloqueados (24h)',
        total_blocked => 'Total Bloqueados', active_rules => 'Regras Ativas',
        allowlist => 'Lista de Permissao', settings => 'Configuracoes', unban => 'Desbloquear',
    },
    ar => {
        dir => 'rtl', title => 'جدار حماية TrapGuard', status_running => 'الخدمة تعمل',
        status_stopped => 'الخدمة متوقفة', blocked_24h => 'المحظورون (24 ساعة)',
        total_blocked => 'إجمالي المحظورين', active_rules => 'القواعد النشطة',
        allowlist => 'القائمة البيضاء', settings => 'الإعدادات', unban => 'إلغاء الحظر',
    },
    ja => {
        dir => 'ltr', title => 'TrapGuard ファイアウォール', status_running => 'デーモン稼働中',
        status_stopped => 'デーモン停止中', blocked_24h => 'ブロック数 (24時間)',
        total_blocked => '合計ブロック数', active_rules => '有効ルール数',
        allowlist => '許可リスト', settings => '設定', unban => 'ブロック解除',
    },
);

sub supported_locales {
    return [ sort keys %CATALOG ];
}

sub direction {
    my ($locale) = @_;
    my $l = lc($locale // 'en');
    $l =~ s/[-_].*\z//;
    return ($CATALOG{$l} && $CATALOG{$l}{dir}) || 'ltr';
}

sub t {
    my ($locale, $key) = @_;
    my $l = lc($locale // 'en');
    $l =~ s/[-_].*\z//;
    return $CATALOG{$l}{$key} if exists $CATALOG{$l} && defined $CATALOG{$l}{$key};
    return $CATALOG{en}{$key} if defined $CATALOG{en}{$key};
    return $key // '';
}

# Load or export WHM/DirectAdmin translation catalog JSON bundles (#599)
sub load_json_catalog {
    my ($dir, $locale) = @_;
    my $l = lc($locale // 'en');
    $l =~ s/[^a-z]//g;
    $l = 'en' if $l eq '';
    my $path = "$dir/$l.json";
    return undef unless -f $path;
    require JSON::PP;
    open my $fh, '<:raw', $path or return undef;
    local $/;
    my $raw = <$fh>;
    close $fh;
    my $obj = eval { JSON::PP->new->utf8->decode($raw) };
    return ref($obj) eq 'HASH' ? $obj : undef;
}

sub export_json_catalogs {
    my ($dir) = @_;
    require File::Path;
    require JSON::PP;
    File::Path::make_path($dir) unless -d $dir;
    my $codec = JSON::PP->new->utf8->pretty->canonical;
    my $n = 0;
    for my $l (sort keys %CATALOG) {
        open my $fh, '>:raw', "$dir/$l.json" or next;
        print $fh $codec->encode($CATALOG{$l});
        close $fh;
        $n++;
    }
    return $n;
}

1;
