{ config, lib, pkgs, ... }:
let
  cfg = config.services.trapguard;
in {
  options.services.trapguard = {
    enable = lib.mkEnableOption "TrapGuard Web Exploit Firewall";
    package = lib.mkOption {
      type = lib.types.path;
      default = /usr/local/trapguard;
      description = "Path to TrapGuard installation directory.";
    };
  };

  config = lib.mkIf cfg.enable {
    systemd.services.trapguard = {
      description = "TrapGuard Web Log Watcher & Instant Firewall Blocker";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "notify";
        ExecStart = "${pkgs.perl}/bin/perl ${cfg.package}/bin/trapguardd";
        ExecReload = "${pkgs.coreutils}/bin/kill -HUP $MAINPID";
        Restart = "always";
        RestartSec = 5;
        WatchdogSec = 60;
        Nice = 5;
        IOSchedulingClass = "idle";
      };
    };
  };
}
