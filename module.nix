{
  config,
  lib,
  pkgs,
  ...
}:

let
  pkg = config.services.nac-audit.package;
  cfg = config.services.nac-audit;

  # Configuration file serialization: the generated file is sourced by the
  # scripts, so every value is double-quoted with shell escaping (values
  # like CALLBACKS contain spaces); booleans become 1/0.
  confValue =
    v:
    let
      s = if lib.isBool v then (if v then "1" else "0") else toString v;
    in
    "\"" + (lib.replaceStrings [ "\\" "\"" "\$" "`" ] [ "\\\\" "\\\"" "\\\$" "\\`" ] s) + "\"";

  # Variables derived from the structured options; they merge on top of
  # `settings` because they must stay consistent with the sshd ports
  # configured below.
  callbackSpecs = map (c: "${c.protocol}:${toString c.port}:${toString c.targetPort}") cfg.callbacks;
  callbackServices = lib.unique (lib.concatMap (c: c.services) cfg.callbacks);
  callbackEndpoints = map (c: "${c.protocol}:${toString c.port}") cfg.callbacks;

  derivedSettings =
    { }
    // lib.optionalAttrs cfg.sshCallback.enable {
      DPORT_SSH = toString cfg.sshCallback.port;
      PORT_SSH = toString cfg.sshCallback.listenPort;
      # NixOS unit name (Debian calls it ssh.service; the script also has a fallback).
      SSH_SERVICE = "sshd";
    }
    // lib.optionalAttrs (cfg.callbacks != [ ]) {
      CALLBACKS = lib.concatStringsSep " " callbackSpecs;
    }
    // lib.optionalAttrs (callbackServices != [ ]) {
      CALLBACK_SERVICES = lib.concatStringsSep " " callbackServices;
    };

  confSettings = cfg.settings // derivedSettings;
  confText = lib.concatStrings (
    lib.mapAttrsToList (name: value: "${name}=${confValue value}\n") confSettings
  );

  # -S is implied by services.nac-audit.sshCallback.enable.
  cliArgs = lib.escapeShellArgs (cfg.args ++ lib.optional cfg.sshCallback.enable "-S");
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
        `-S` is added automatically by
        [](#opt-services.nac-audit.sshCallback.enable); prefer that option
        over passing it manually so sshd is configured to match.
      '';
    };

    settings = lib.mkOption {
      type =
        with lib.types;
        attrsOf (oneOf [
          str
          int
          bool
        ]);
      default = { };
      example = {
        RANDOMIZE = true;
        CAPTURE_COUNT = 64;
        THRESHOLD_UP = 5;
        TIMER = "10s";
        RESPONDER_TCP_PORTS = "80 443";
      };
      description = ''
        Extra variables written to {file}`/etc/nac-audit/nac-audit.conf`,
        which both scripts source before parsing their options (so
        command-line flags still win). See
        {file}`${pkg}/share/nac-audit/nac-audit.conf.example` for the
        complete list: interfaces, bridge addressing, `RANDOMIZE`, the NAT
        port `RANGE`, Responder redirect ports, awareness thresholds, etc.

        `PORT_SSH`, `DPORT_SSH` and `SSH_SERVICE` are managed by
        `services.nac-audit.sshCallback`, and `CALLBACKS`/
        `CALLBACK_SERVICES` by `services.nac-audit.callbacks`; both
        override anything set here.
      '';
    };

    sshCallback = {
      enable = lib.mkEnableOption "port redirection for OpenSSH and start the service (`-S`)";

      port = lib.mkOption {
        type = lib.types.port;
        default = 50222;
        description = ''
          Port on the spoofed supplicant's IP that is redirected to the
          audit device (`DPORT_SSH`). Connect to `<client-IP>:port` from the
          network to reach the audit device's SSH daemon.
        '';
      };

      listenPort = lib.mkOption {
        type = lib.types.port;
        default = 50022;
        description = ''
          Port the SSH daemon listens on (`PORT_SSH`); inbound connections
          to [](#opt-services.nac-audit.sshCallback.port) on the client's
          IP are DNAT'd here. The module adds this port to
          `services.openssh.ports`.
        '';
      };
    };

    callbacks = lib.mkOption {
      type = lib.types.listOf (
        lib.types.submodule {
          options = {
            protocol = lib.mkOption {
              type = lib.types.enum [
                "tcp"
                "udp"
              ];
              default = "tcp";
              description = "Protocol of the redirected port on the client's IP.";
            };

            port = lib.mkOption {
              type = lib.types.port;
              description = ''
                Port on the spoofed supplicant's IP that is redirected
                (`<protocol>:<port>:<targetPort>`). Reachable from the
                network as `<client-IP>:port`.
              '';
            };

            targetPort = lib.mkOption {
              type = lib.types.port;
              description = ''
                Port the service listens on, on the bridge IP. The
                service itself is not managed by this module: define it
                with `systemd.services.<name>` or point `services` at an
                existing unit.
              '';
            };

            services = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ ];
              description = ''
                systemd units started (best-effort) by the script once
                the redirection is in place. Units that must not run
                before the bridge is up should not be enabled via
                `wantedBy`; they are not stopped on reset.
              '';
            };
          };
        }
      );
      default = [ ];
      example = lib.literalExpression ''
        [
          {
            protocol = "tcp";
            port = 5080;      # reachable as <client-IP>:5080
            targetPort = 80;  # your service listens here on the bridge
            services = [ "rogue-http.service" ];
          }
        ]
      '';
      description = ''
        Custom service callbacks beyond Responder (`-R`) and the SSH
        callback (`-S`): traffic to the client's IP on
        [](#opt-services.nac-audit.callbacks._.port) is DNAT'd to the
        bridge IP on
        [](#opt-services.nac-audit.callbacks._.targetPort), where your
        own service listens (rogue HTTP/DNS, relay tooling, C2, ...),
        and the listed units are started once the setup completes. The
        service must bind the bridge address; see `/run/nac-audit/state`
        for the learned values.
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
      {
        assertion = lib.length (lib.unique callbackEndpoints) == lib.length callbackEndpoints;
        message = "services.nac-audit.callbacks: duplicate protocol/port endpoints; only the first DNAT rule would match.";
      }
      {
        assertion =
          !cfg.sshCallback.enable || !builtins.elem "tcp:${toString cfg.sshCallback.port}" callbackEndpoints;
        message = "services.nac-audit.sshCallback.port collides with a services.nac-audit.callbacks endpoint; only the first DNAT rule would match.";
      }
    ];

    boot.kernelModules = [ "br_netfilter" ];
    boot.kernel.sysctl."net.bridge.bridge-nf-call-iptables" = lib.mkDefault 1;

    environment.systemPackages = [ pkg ];

    # The scripts source /etc/nac-audit/nac-audit.conf before parsing their
    # options; hand-edits are overwritten on rebuild by design.
    environment.etc."nac-audit/nac-audit.conf" = lib.mkIf (confSettings != { }) {
      text = confText;
      mode = "0600";
    };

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

    # SSH callback (`-S`): the script DNATs client-IP:port to the bridge IP
    # at listenPort, so sshd must listen there. Port 22 is kept for local
    # and management access; the bridge only exposes the callback port to
    # the network.
    services.openssh = {
      enable = lib.mkDefault true;
      ports = lib.mkDefault (
        [ 22 ]
        ++ lib.optional (
          cfg.sshCallback.enable && cfg.sshCallback.listenPort != 22
        ) cfg.sshCallback.listenPort
      );
    };
  };
}
