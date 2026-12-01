#!/bin/bash

# -----
# Name: awareness.sh
# scip AG - Michael Schneider
# -----

## Variables
VERSION="0.2.0-1795996800"

BRINT=br0 # bridge interface
SWINT=eth0 # network interface plugged into switch
COMPINT=eth1 # network interface plugged into victim machine
STATE_INTERFACE=0
STATE_COUNTER=0
THRESHOLD_UP=3
THRESHOLD_DOWN=5
TIMER="5s"

## Optional shell configuration file (see nac-audit.conf.example), loaded
## before the options are parsed; options given on the command line win.
CONFIG_FILE=/etc/nac-audit/nac-audit.conf
CONFIG_FILE_EXPLICIT=0

SCRIPT_DIR=$(dirname "$(readlink -f "$0")")

## display usage hints
Usage() {
  echo -e "$0 v$VERSION usage:"
  echo "    -h          display this help"
  echo "    -1 <eth>    network interface plugged into switch"
  echo "    -2 <eth>    network interface plugged into victim machine"
  echo "    -C <file>   load this configuration file (default: /etc/nac-audit/nac-audit.conf)"
  echo
  echo "    The options -R, -S, -X, -g, -t and -T are passed through to"
  echo "    nac_audit_setup.sh; everything else is read from the"
  echo "    configuration file."
  exit 0
}

## display version info
Version() {
  echo -e "$0 v$VERSION"
  exit 0
}

## Load the optional configuration file. Shell-sourceable, so it must only
## contain variable assignments (it is read as root). Values it sets are
## overridden by the options on the command line.
LoadConfig() {
  if [ -r "$CONFIG_FILE" ]; then
    # shellcheck source=/dev/null
    . "$CONFIG_FILE"
  elif [ "$CONFIG_FILE_EXPLICIT" -eq 1 ]; then
    echo "[!] Configuration file $CONFIG_FILE not found or not readable, using built-in defaults."
  fi
}

## Check if we got all needed parameters
CheckParams() {
  while getopts ":1:2:C:g:t:T:X:hRS" opts
    do
      case "$opts" in
        "1")
          SWINT=$OPTARG
          # --- use both this argument for current and subsequent script ---
          passthrough_args+=("-${opts}" "${OPTARG}")
          ;;
        "2")
          COMPINT=$OPTARG
          # --- use both this argument for current and subsequent script ---
          passthrough_args+=("-${opts}" "${OPTARG}")
          ;;
        # --- Options to be passed through without parameter ---
        R|S)
          passthrough_args+=("-${opts}")
          ;;
        # --- Options to be passed through with a parameter ---
        g|t|T|X)
          passthrough_args+=("-${opts}" "${OPTARG}")
          ;;
        "C")
          CONFIG_FILE=$OPTARG
          CONFIG_FILE_EXPLICIT=1
          # --- make sure the nac_audit_setup.sh calls read the same file ---
          passthrough_args+=("-${opts}" "${OPTARG}")
          ;;
        "h")
          Usage
          ;;
        *)
          Usage
          ;;
      esac
  done
}

## Main
# First pass over the options: pick up -C so the configuration file is
# loaded before the regular parsing; that way every option given on the
# command line overrides the value it may have set.
while getopts ":C:" PREOPTS
do
  case "$PREOPTS" in
    C)
      CONFIG_FILE=$OPTARG
      CONFIG_FILE_EXPLICIT=1
      ;;
    *) ;;
  esac
done
OPTIND=1
LoadConfig
CheckParams $@

## Run Initial Configuration
bash "${SCRIPT_DIR}/nac_audit_setup.sh" -a -i "${passthrough_args[@]}"

## Loop
while true
do
    NETWORK_STATE_INTERFACE=`cat "/sys/class/net/$COMPINT/carrier"`
 
    if [ "$NETWORK_STATE_INTERFACE" -ne "$STATE_INTERFACE" ]; then

        STATE_COUNTER=0

        if [ "$NETWORK_STATE_INTERFACE" -eq 1 ]; then
            echo "[!] $COMPINT \(Target supplicant interface\) is now up!"
        else
            echo "[!] $COMPINT \(Target supplicant interface\) is now down!"
        fi
    else

        if [ "$STATE_COUNTER" -eq "$THRESHOLD_UP" ] && [ "$NETWORK_STATE_INTERFACE" -eq 1 ]; then
            echo "[!!] Set new config"
            bash "${SCRIPT_DIR}/nac_audit_setup.sh" -a -c "${passthrough_args[@]}"
 
        elif [ "$STATE_COUNTER" -eq "$THRESHOLD_DOWN" ] && [ "$NETWORK_STATE_INTERFACE" -eq 0 ]; then
            echo "[!!] Reset config"
            bash "${SCRIPT_DIR}/nac_audit_setup.sh" -a -r
            bash "${SCRIPT_DIR}/nac_audit_setup.sh" -a -i "${passthrough_args[@]}"
        fi

        echo "[*] Waiting"
        ((STATE_COUNTER++))
    fi

    STATE_INTERFACE=$NETWORK_STATE_INTERFACE
    sleep $TIMER
done