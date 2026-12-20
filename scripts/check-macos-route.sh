#!/usr/bin/env bash
# Detect a known macOS routing bug that silently breaks full-tunnel javs
# connections: the control channel comes up fine (session ESTABLISHED on the
# server, "Initialization Sequence Completed" on the client) but zero traffic
# actually flows, because the two redirect-gateway split-default routes
# (0.0.0.0/1 and 128.0.0.0/1, gateway = the server's tun_ip) get bound to the
# physical interface (en0/en1) instead of the tun/utun device.
#
# Root cause: a stale host route to the server's tun_ip (e.g. "10.8.0.1 via
# 192.168.x.1 on en0") already sits in the routing table — usually left over
# from a previous VPN session that didn't tear down cleanly, or an old ICMP
# redirect. It's a /32, so it's more specific than the tunnel's /24 subnet
# route, and macOS resolves the split-default gateway through it instead of
# through the tunnel. See README.md > Troubleshooting for the full writeup.
#
# Usage:
#
#   ./scripts/check-macos-route.sh                 # checks gateway 10.8.0.1
#   ./scripts/check-macos-route.sh 10.8.0.1         # explicit gateway
#   ./scripts/check-macos-route.sh --fix            # also offers to remove it
#
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "This check is macOS-specific (BSD routing table quirk); nothing to do on $(uname -s)." >&2
    exit 0
fi

FIX=0
GATEWAY="10.8.0.1"
for arg in "$@"; do
    case "$arg" in
        --fix) FIX=1 ;;
        *) GATEWAY="$arg" ;;
    esac
done

echo ">>> checking routing table for a stale host route to tun gateway $GATEWAY"

# netstat's "Netif" column for the matching host route (destination == $GATEWAY).
MATCH=$(netstat -rn -f inet | awk -v gw="$GATEWAY" '$1 == gw {print}')

if [[ -z "$MATCH" ]]; then
    echo "OK: no host route to $GATEWAY in the table (nothing to poison the next connection)."
    exit 0
fi

echo "Found:"
echo "  $MATCH"

IFACE=$(awk '{print $NF}' <<< "$MATCH")
if [[ "$IFACE" == utun* || "$IFACE" == tun* ]]; then
    echo "OK: already bound to $IFACE (a tunnel interface) — this is a live VPN session's own route, not stale."
    exit 0
fi

cat >&2 <<EOF

STALE ROUTE DETECTED: $GATEWAY is routed via physical interface '$IFACE',
not a tunnel. The next time you connect, OpenVPN's redirect-gateway
split-default routes (0.0.0.0/1, 128.0.0.0/1) will resolve through this
stale entry instead of the tunnel, and no traffic will actually flow even
though the session shows as connected.

Fix:
    sudo route delete -host $GATEWAY

EOF

if [[ $FIX -eq 1 ]]; then
    echo ">>> removing it now (will prompt for sudo password)"
    sudo route delete -host "$GATEWAY"
    echo "done — reconnect and re-run this script to confirm."
fi

exit 1
