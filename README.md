# audit/nac_audit

## Configuration file

All values that are hard-coded in the scripts (bridge name and IP, `RANDOMIZE`, the NAT port range, the SSH callback ports, the redirected Responder ports, custom callbacks, the awareness thresholds, ...) can be set in a configuration file. Both scripts source `/etc/nac-audit/nac-audit.conf` before parsing their options; a different file can be selected with `-C <file>`. The file is shell-sourceable (variable assignments only) and is read as root. Options given on the command line always win over values from the file.

The complete list of variables, with their defaults, is documented in `nac-audit.conf.example` (also installed to `<package>/share/nac-audit/nac-audit.conf.example`). Example:

```bash
# /etc/nac-audit/nac-audit.conf
RANDOMIZE=1
SSH_SERVICE=sshd                 # NixOS unit name, Debian uses ssh
RESPONDER_TCP_PORTS="80 443 445" # only redirect these ports for -R
THRESHOLD_DOWN=10               # tolerate short unplug events
```

## Learned state

After a successful connection setup, `nac_audit_setup.sh` writes the learned and applied network configuration (client and gateway MAC/IP addresses, bridge IP, ports, ...) to `/run/nac-audit/state`. The file is shell-sourceable (`key=value` lines) so follow-up tooling does not have to scrape the script's log output; it is removed again on reset.

## NixOS

The flake packages the scripts and provides a NixOS module:

```nix
{
  inputs.nac-audit.url = "path:/path/to/nac_audit"; # or this repository

  outputs = { self, nixpkgs, nac-audit }: {
    nixosConfigurations.audit = nixpkgs.lib.nixosSystem {
      modules = [
        nac-audit.nixosModules.default
        {
          nixpkgs.overlays = [ nac-audit.overlays.default ];
          services.nac-audit = {
            enable = true;
            switchInterface = "enp2s0";  # -1
            clientInterface = "enp1s0";  # -2

            # SSH callback (-S): sshd is configured to listen on the
            # callback port, and the NixOS unit name (sshd) is passed on.
            sshCallback.enable = true;  # optional: sshCallback.port / .listenPort

            # Redirect ports on the client's IP to your own services
            # (rogue HTTP/DNS, relay tooling, C2, ...).
            callbacks = [
              {
                protocol = "tcp";
                port = 5080;      # reachable as <client-IP>:5080
                targetPort = 80;  # the service listens here on the bridge
                services = [ "rogue-http.service" ];  # defined elsewhere
              }
            ];

            # Extra variables for /etc/nac-audit/nac-audit.conf,
            # see nac-audit.conf.example for the full list.
            settings = {
              RANDOMIZE = true;
              TIMER = "10s";
            };
          };
        }
      ];
    };
  };
}
```

The module generates `/etc/nac-audit/nac-audit.conf` from `services.nac-audit.settings` (plus the `sshCallback` options), so hand-edits to that file are overwritten on rebuild by design.

Run `nix flake check path:.` from the repository root to build the package and check Bash syntax. The flake does not change network settings or install services by itself.

## Requirements
The basic requirement for an NAC audit is access to a device that has already been authenticated. This device is used to log into the network and then smuggle in network packages from a different device. This involves placing the attacker’s system between the network switch and the authenticated device. One way to do this is with a Raspberry Pi and two network adapters.

## Installation

The NACkered script and our nac_audit_setup.sh solution were written and tested on Debian-based Linux distributions, but both should be executable on other Linux distributions as well. The following software packages are required:

1. Install tools, on Debian-like distros: `bridge-utils` `ethtool` `macchanger` `arptables` `ebtables` `iptables` `net-tools` `tcpdump`
2. Load kernel module: `modprobe br_netfilter`
3. Persist kernel module: `br_netfilter`into `/etc/modules`

~~For arptables, iptables and ebtables, make sure not to use Netfilter xtable tools (nft), or the script will not work as desired.~~

The nac_audit_setup.sh script has the following parameters:

```bash
nac_audit_setup.sh v0.6.6 usage:
    -1 <eth>    network interface plugged into switch
    -2 <eth>    network interface plugged into victim machine
    -a          autonomous mode
    -c          start connection setup only
    -C <file>   load this configuration file (default: /etc/nac-audit/nac-audit.conf)
    -g <MAC>    set gateway MAC address (GWMAC) manually
    -t <MAC>    set target (printer or computer) MAC address (COMMAC) manually
    -T <IP>     set target (printer or computer) IP address (COMIP) manually
    -f <RANGE>  filter out all outbound connection except on this range (cautious mode, for Red Team)
    -s <IP>     set source IP address for communication with COMP. WARNING: IP address must exist, for supplicant ARP request to succeed
    -h          display this help
    -i          start initial setup only
    -r          reset all settings
    -R          enable port redirection for Responder.py
    -S          enable port redirection for OpenSSH and start the service
```

The parameters `-1` and `-2` define which network adapters will be used; both (and every other hard-coded value) can also be set in the configuration file described above. `-a` suppresses the output of the script’s log and debugging information and no manual interaction is required when running it. The parameters `-R` and `-S` activate port forwarding for the use of SSH and Responder. The parameters `-c`, `-i` and `-r` only initiate certain sequences within the script.

## Use

The legitimate device, client, is not initially connected to the network switch. Now the script is started on the attacker device, audit. Audit and attacker are one physical device. The attacker figure symbolizes actions carried out by the attacker on the NAC audit device. The first step is the initial configuration: To start with, unwanted services, such as NetworkManager, are stopped, IPv6 is disabled and any DNS configurations are initialized. Next, the bridge is configured and started. To ensure bridging works as desired, the kernel has to be configured to forward EAPOL frames. Without this adjustment, 802.1X authentication will not be carried out.

Once the configuration is complete, the network cables can be connected and the bridge’s switch side is now enabled as a passive forwarder. The audit device forwards all network traffic back and forth between the switch and the client but cannot send any packets itself. The client should now be authenticated with the network switch and can log into the network successfully.

All network traffic passes through the bridge and can be analyzed accordingly. This is done to capture Kerberos and SMB packets with tcpdump – as these are normally found in several places on a Windows network, making it possible to see the network configuration, such as the client’s IP and MAC address. This information is used to automatically configure the client side of the bridge. However, the audit’s connection to the network remains blocked to ensure that network packets from the attacker device find their way onto the network and are detected. If packets from the attacker are sent onto the network later, an ebtables rule will overwrite the MAC address, meaning that the packets will appear as if they originated from the client. The same procedure is implemented using iptables rules at IP level, so that outgoing TCP, UDP and ICMP packets also have the same IP address as the client. Finally, the attacker is able to connect to the network and can carry out actions from their own device.

If port forwarding has been enabled for SSH and Responder, the bridge forwards all requests for the respective ports to the attacker’s services. From there, a Responder instance can be run to carry out multicast poisoning and to perform authentication for protocols such as SMB, FTP, or HTTP. This instance can be reached from the network using the client’s IP address.

### Responder

Responder must be run on the bridge interface. To ensure that Responder uses the correct IP address for poisoning multicast, the IP address of the client should be defined with parameter `-e`. The learned client address is available in the state file (`/run/nac-audit/state`), so it does not have to be looked up by hand:

```bash
. /run/nac-audit/state
responder -I "$BRINT" -e "$COMIP" ...   # ./Responder.py -I <bridge_interface> -e <client_address> ...
```

The ports to redirect for `-R` can be customized via `RESPONDER_TCP_PORTS`/`RESPONDER_UDP_PORTS` in the configuration file. On NixOS, Responder is available as the `responder` package.

### Custom callbacks

Services other than Responder and SSH can be reached through the client's IP with custom callbacks. Each callback redirects one port on the client's IP to a port on the bridge, where your own service listens (rogue HTTP or DNS, relay tooling, a C2, ...), and can start the systemd units providing it once the redirection is in place:

```bash
# in the configuration file
CALLBACKS="tcp:5080:80 udp:5353:53"
CALLBACK_SERVICES="rogue-http.service rogue-dns.service"
```

or per invocation on the command line (repeatable):

```bash
nac_audit_setup.sh -1 eth0 -2 eth1 -X tcp:5080:80 -X udp:5353:53
```

The specs are validated before the script reconfigures anything, so a typo cannot leave the device dark. The services must bind the bridge address (`BRIP`, see `/run/nac-audit/state`); they are started best-effort after the setup completes and are not stopped on reset. On NixOS, define them with `systemd.services.<name>` and wire them up via `services.nac-audit.callbacks`.

## Auditing NAC in an infinite loop

The scenario described above is only possible if the attacker is in possession of a legitimate device. But if the attacker only has physical access to a building and its rooms and does not have their own device, additional steps are necessary. If a room has a network installation – e.g. a meeting room or shared workspace – the audit device can still be installed. However, it must be noted that the NAC audit setup is agile and can respond to changes such as switching devices. With a shared workspace, for example, User1 connects their device to the docking station in the morning. The hidden audit device installs its configuration on User1’s device. As soon as they leave the shared workspace, the audit device resets to the initial state and waits for new devices. If User2 connects their device to the docking station, the audit device is no longer allowed to run with User1’s configuration. Instead, it must use User2’s credentials to connect to the network.

The audit device therefore checks network connectivity at certain intervals and then responds to status changes and then invokes the appropriate NAC audit procedure. We created a simple implementation of this check with the awareness.sh script, which checks an adapter’s network status every five seconds and responds accordingly when the status changes.

First, the basic setup for the NAC audit is configured. Next, a loop is started to monitor the state of the network interface. The second part of the NAC audit setup is then executed as soon as the interface is activated. If the network connection is lost, the configuration is reset and initialized. Configurable cycles are also set between the status changes to avoid premature configuration changes when network connectivity is lost temporarily, for example. This script allows a audit device to respond to device switching; this can be done without any manual intervention over an extended period of time by placing the device in an appropriate room.

## Next Steps

The awareness.sh script responds to status changes and modifies the NAC audit configuration accordingly. All other actions must be carried out manually at present using the likes of SSH on the device. This SSH service is only available on the victim’s network, however. One of the next steps is the planned integration of an additional management interface using a WLAN or cellular network adapter. This adapter could then be used to establish an autonomous connection, allowing the attacker to access the device without having to be physically on the premises or network. The awareness script could also be enhanced to include modules that ensure more autonomy. For example, communication via a command and control server (C2) can be configured to receive commands or extract data.
