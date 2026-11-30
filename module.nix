{
  config,
  lib,
  pkgs,
  ...
}:

let
  pkg = config.services.nac-audit.package;
  cfg = config.services.nac-audit;
  cliArgs = lib.escapeShellArgs cfg.args;
in
{
  options.services.nac-audit = {
    enable = lib.mkEnableOption "the NAC audit bridge / supplicant spoofing scripts";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.nac-audit;
      defaultText = lib.literalExpression "pkgs.nac-audit";
      description = ''
        The nac_audit package to use. When enabling this module through
        `flake.nixosModules.default`, add the flake's overlay
        (`overlays.default`) so that `pkgs.nac-audit` exists.
      '';
    };

    mode = lib.mkOption {
      type = lib.types.enum [
        "setup"
        "awareness"
      ];
      default = "awareness";
      description = ''
        `setup` runs `nac_audit_setup.sh` once; `awareness` runs
        `awareness.sh`, which re-applies the configuration whenever the
        supplicant interface goes up or down (suitable for an unattended device
        in a shared room).
      '';
    };

    switchInterface = lib.mkOption {
      type = lib.types.str;
      example = "enp2s0";
      description = "Network interface plugged into the switch (`-1`).";
    };

    clientInterface = lib.mkOption {
      type = lib.types.str;
      example = "enp1s0";
      description = "Network interface plugged into the legitimate device (`-2`).";
    };

    args = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "-a" ];
      description = ''
        Extra arguments passed to the script (see `nac_audit_setup.sh -h`).
        Defaults to autonomous mode so the service runs without a TTY.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    # The scripts flush and program iptables/ebtables/arptables directly, and
    # they intentionally use the legacy xtables binaries, so they cannot share
    # a host with nft-based firewalling (each `-F` would wipe its rules).
    networking.nftables.enable = lib.mkDefault false;
    networking.firewall.backend = lib.mkDefault "iptables";
    assertions = [
      {
        assertion = config.networking.firewall.backend == "iptables" || !config.networking.firewall.enable;
        message = "services.nac-audit requires the iptables firewall backend (or no firewall); it flushes all rules on start and every reset.";
      }
    ];

    boot.kernelModules = [ "br_netfilter" ];
    boot.kernel.sysctl."net.bridge.bridge-nf-call-iptables" = lib.mkDefault 1;

    environment.systemPackages = [ pkg ];

    systemd.services.nac-audit = {
      description = "NAC audit (${
        if cfg.mode == "awareness" then "automatic monitoring" else "one-shot setup"
      })";
      after = [ "network-pre.target" ];
      wants = [ "network.target" ];
      wantedBy = [ "multi-user.target" ];
      # Takes over the interfaces, so keep it serialised with other network units.
      before = [ "network.target" ];
      serviceConfig = {
        Type = if cfg.mode == "awareness" then "simple" else "oneshot";
        # IPv6/multicast must not leak before the bridge is dark; the script
        # depends on NetworkManager, NTP and friends being stopped, which is
        # why the audit device is a dedicated system.
        ExecStart = "${pkg}/bin/${
          if cfg.mode == "awareness" then "nac_audit_awareness.sh" else "nac_audit_setup.sh"
        } -1 ${cfg.switchInterface} -2 ${cfg.clientInterface} ${cliArgs}";
        Restart = lib.mkIf (cfg.mode == "awareness") "always";
        RestartSec = 5;
        TimeoutStartSec = lib.mkIf (cfg.mode == "awareness") "infinity";
        StandardOutput = "journal";
        StandardError = "journal";
      };
    };

    # SSH callback (`-S`) needs sshd listening on the bridge.
    services.openssh.enable = lib.mkDefault true;
  };
}
