{
  writeShellApplication,
  nftables,
}:

# nac_audit_setup.sh calls
#   /usr/sbin/arptables -A OUTPUT -o <if> -j DROP
#   /usr/sbin/arptables -D OUTPUT -o <if> -j DROP
#   /usr/sbin/arptables -F
# to keep the device silent while the supplicant is being observed.
#
# arptables was dropped from nixpkgs (the tool can no longer program the
# legacy ARP filtering path on current kernels). This is a drop-in for exactly
# the usage above, implemented on top of nft's "arp" family.
#
# Each outgoing interface gets its own chain (out_<ifname>) inside the
# nac_audit arp table, so `-D OUTPUT -o <if>` deletes precisely the rules that
# a matching `-A` created. Anything else fails loudly instead of silently
# doing nothing.
writeShellApplication {
  name = "arptables";
  runtimeInputs = [ nftables ];
  text = ''
    usage() {
      echo "arptables-compat: only '-A|-D OUTPUT -o <if> [-d <ip>] -j DROP' and '-F' are implemented" >&2
      exit 2
    }

    is_out=0
    action=""
    iface=""
    daddr=""

    while [ $# -gt 0 ]; do
      case "$1" in
        -A|--append) action=add; shift ;;
        -D|--delete) action=delete; shift ;;
        -F|--flush)
          nft flush table arp nac_audit 2>/dev/null || true
          exit 0
          ;;
        -t|--table) shift ;;                     # "filter" is the only table
        OUTPUT) is_out=1; shift ;;
        -o|--out-interface) iface="$2"; shift 2 ;;
        -d|--destination)   daddr="$2"; shift 2 ;;
        -j|--jump)          proto="$2"; shift 2 ;;
        -p|--protocol)      shift 2 ;;           # "arp" is implied
        -s|--source|--source-ip) shift 2 ;;      # not used by nac_audit
        -h|--help) usage ;;
        *) usage ;;
      esac
    done

    [ "$is_out" -eq 1 ] || usage
    [ -n "$iface" ] || usage
    [ "''${proto:-}" = DROP ] || usage

    match="oifname \"$iface\""
    if [ -n "$daddr" ]; then
      match="$match arp daddr ip $daddr"
    fi

    # Each interface gets its own chain; -D flushes that chain.
    chain="out_$(printf '%s' "$iface" | tr -c 'A-Za-z0-9_.-' '_')"

    ensure_chain() {
      if ! nft list table arp nac_audit >/dev/null 2>&1; then
        nft add table arp nac_audit
        nft 'add chain arp nac_audit output { type filter hook output priority filter; }'
      fi
      if ! nft list chain arp nac_audit "$chain" >/dev/null 2>&1; then
        nft add chain arp nac_audit "$chain"
      fi
      # Make sure the jump from the base chain exists (idempotent).
      if ! nft list chain arp nac_audit output 2>/dev/null | grep -q "jump $chain"; then
        nft add rule arp nac_audit output jump "$chain"
      fi
    }

    case "$action" in
      add)
        ensure_chain
        nft add rule arp nac_audit "$chain" "$match" drop
        ;;
      delete)
        if nft list chain arp nac_audit "$chain" >/dev/null 2>&1; then
          nft flush chain arp nac_audit "$chain"
        else
          echo "arptables-compat: no rules for $iface to delete" >&2
          exit 1
        fi
        ;;
      *) usage ;;
    esac
  '';
}
