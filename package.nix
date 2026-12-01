{
  lib,
  stdenv,
  makeWrapper,
  # The source of the scripts: this repository (see flake.nix, which passes a
  # filtered local source) or a path to a checkout.
  src,
  # nft-backed arptables replacement, defined in arptables.nix; supplied by the
  # flake/module because it is local to this repository.
  arptables-compat,
  # Runtime dependencies.
  bash,
  coreutils,
  kmod,
  nftables,
  ebtables,
  iptables-legacy,
  bridge-utils,
  ethtool,
  macchanger,
  net-tools,
  inetutils,
  tcpdump,
  procps,
}:

stdenv.mkDerivation (finalAttrs: {
  pname = "nac-audit";
  version = "0.6.6";

  inherit src;

  nativeBuildInputs = [ makeWrapper ];

  dontBuild = true;

  installPhase = ''
    runHook preInstall

    install -d $out/bin $out/libexec/nac-audit $out/share/nac-audit

    install -m755 nac_audit_setup.sh $out/libexec/nac-audit/nac_audit_setup.sh
    install -m755 awareness.sh $out/libexec/nac-audit/awareness.sh
    install -m644 nac_audit.service nac-audit.conf.example README.md LICENSE $out/share/nac-audit/

    patchShebangs $out/libexec/nac-audit/

    # The scripts are hard-coded to /usr/sbin/<tool>, and also call bare
    # `ifconfig`/`iptables`/... which must resolve to the same binaries.
    # Both relative lookups are handled by patching the script and adding a
    # $out/sbin directory to PATH.
    install -d $out/sbin
    ln -s ${lib.getExe' iptables-legacy "iptables-legacy"} $out/sbin/iptables
    ln -s ${lib.getExe' ebtables "ebtables-legacy"} $out/sbin/ebtables
    ln -s ${lib.getExe arptables-compat} $out/sbin/arptables

    # nac_audit_setup.sh hard-codes the tools as /usr/sbin/<tool>; drop the
    # absolute path and let the wrapper PATH ($out/sbin first) resolve them,
    # the same way the bare `iptables`/`ebtables` calls elsewhere do.
    substituteInPlace $out/libexec/nac-audit/nac_audit_setup.sh \
      --replace-fail '/usr/sbin/iptables' 'iptables' \
      --replace-fail '/usr/sbin/ebtables' 'ebtables' \
      --replace-fail '/usr/sbin/arptables' 'arptables'

    # awareness.sh launches `bash <script>` and relies on `sleep`, `cat`,
    # `dirname` and `readlink`; wrap it with its own PATH since state files
    # and the loop must stay in the user's environment.
    wrapProgram $out/libexec/nac-audit/awareness.sh \
      --prefix PATH : $out/sbin \
      --prefix PATH : ${
        lib.makeBinPath [
          bash
          coreutils
          inetutils
          nftables
          net-tools
          tcpdump
        ]
      }

    # nac_audit_setup.sh drives all the network tooling; PATH order matters:
    # $out/sbin (legacy xtables + our arptables) must win over anything else.
    wrapProgram $out/libexec/nac-audit/nac_audit_setup.sh \
      --prefix PATH : $out/sbin \
      --prefix PATH : ${
        lib.makeBinPath [
          bash
          coreutils
          nftables
          bridge-utils
          ethtool
          macchanger
          net-tools
          inetutils
          tcpdump
          procps
          kmod
        ]
      }

    ln -s $out/libexec/nac-audit/nac_audit_setup.sh $out/bin/nac_audit_setup.sh
    ln -s $out/libexec/nac-audit/awareness.sh $out/bin/nac_audit_awareness.sh
    ln -s $out/libexec/nac-audit/awareness.sh $out/bin/nac-audit

    # Fail the build if a command the scripts need is missing from the
    # wrapper PATH (catches typos in the dependency list above).
    for bin in \
      cat tr sleep dirname readlink \
      ifconfig arp route \
      brctl ethtool macchanger tcpdump sysctl modprobe \
      iptables ebtables arptables nft
    do
      PATH=$out/sbin:${
        lib.makeBinPath [
          bash
          coreutils
          kmod
          nftables
          bridge-utils
          ethtool
          macchanger
          net-tools
          inetutils
          tcpdump
          procps
        ]
      } \
        command -v "$bin" >/dev/null \
        || { echo "missing runtime command: $bin" >&2; exit 1; }
    done

    runHook postInstall
  '';

  __structuredAttrs = false;

  # fixupPhase folds $out/sbin into $out/bin; the wrappers and the patched
  # absolute paths reference $out/sbin, so put it back with relative links.
  postFixup = ''
    if [ -d $out/bin ] && [ ! -d $out/sbin ]; then
      mkdir -p $out/sbin
      for tool in iptables ebtables arptables; do
        ln -s "''${out}/bin/$tool" $out/sbin/$tool
      done
    fi
  '';

  meta = {
    description = "Script collection to audit Network Access Control (NAC, 802.1X)";
    homepage = "https://github.com/FormindGCA/nac_audit";
    license = lib.licenses.bsd3;
    platforms = lib.platforms.linux;
    mainProgram = "nac-audit";
    longDescription = ''
      A fork of scipag/nac_bypass. It places an audit device between a switch
      port and an authenticated supplicant, bridges EAPOL traffic, learns the
      supplicant's MAC/IP/gateway from sniffed traffic, and rewrites L2/L3
      addresses so the audit device can reach the network as the client.

      Everything it does requires root and live network interfaces, so the
      packaged scripts only function when run as root on the target device
      (or in the provided NixOS module). The package ships legacy xtables
      binaries and an nft-based replacement for the removed arptables tool.
      Both scripts source /etc/nac-audit/nac-audit.conf (override with -C),
      see $out/share/nac-audit/nac-audit.conf.example for all supported
      variables; a successful setup writes the learned network
      configuration to /run/nac-audit/state.
    '';
  };
})
