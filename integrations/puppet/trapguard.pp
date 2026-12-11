# Puppet manifest for deploying TrapGuard Firewall across Linux fleets
class trapguard (
  String $preset = 'standard',
) {
  exec { 'install-trapguard':
    command => '/usr/bin/curl -fsSL https://trapguardfirewall.com/install.sh | /bin/bash -s -- --yes',
    creates => '/usr/local/trapguard/bin/trapguardd',
    path    => ['/usr/local/sbin', '/usr/local/bin', '/usr/sbin', '/usr/bin', '/sbin', '/bin'],
  }

  exec { 'apply-trapguard-preset':
    command     => "/usr/local/bin/trapguard-ctl preset ${preset}",
    refreshonly => true,
    subscribe   => Exec['install-trapguard'],
  }

  service { 'trapguard':
    ensure  => running,
    enable  => true,
    require => Exec['install-trapguard'],
  }
}
