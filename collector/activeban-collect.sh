#!/bin/sh
# activeban read-only collector (runs on the daemon host, e.g. nemesis).
#
# Fetches the gateway's neighbor table and DHCP leases through SSH
# forced commands and drops them atomically where the daemon's
# collector reads them. File mtime is the fetch-success time; a failed
# fetch leaves the previous file (and its old mtime) in place, so the
# daemon sees staleness instead of silently extended freshness.
#
# Gateway side (maia), authorized_keys forced commands, one key per
# feed, separate from kick/nft keys:
#   command="/usr/sbin/ip neigh show",no-pty,no-port-forwarding,... <neigh key>
#   command="cat /tmp/dhcp.leases",no-pty,no-port-forwarding,... <lease key>
# (OpenWrt: ip may be /sbin/ip; check on the bench.)
#
# Configuration via environment (systemd EnvironmentFile or cron):
#   COLLECT_HOST        gateway host/IP (required)
#   COLLECT_USER        ssh user on the gateway (required)
#   COLLECT_NEIGH_KEY   key for the neighbor feed
#   COLLECT_LEASE_KEY   key for the lease feed
#   COLLECT_STATE_DIR   output directory (default /var/lib/activeban)
# Run every 5 minutes (systemd timer / cron). This script only reads;
# enforcement never goes through it.
set -eu
HOST="${COLLECT_HOST:?COLLECT_HOST required}"
USER_="${COLLECT_USER:?COLLECT_USER required}"
DIR="${COLLECT_STATE_DIR:-/var/lib/activeban}"
mkdir -p "$DIR"

fetch() { # key outfile
  tmp="$2.tmp.$$"
  if ssh -i "$1" -o BatchMode=yes -o StrictHostKeyChecking=yes \
       -o ConnectTimeout=5 "$USER_@$HOST" -- true > "$tmp" 2>/dev/null \
     && [ -s "$tmp" ]; then
    mv "$tmp" "$2"
  else
    rm -f "$tmp"
    echo "activeban-collect: fetch failed for $2 (keeping old file)" >&2
    return 1
  fi
}

rc=0
[ -n "${COLLECT_NEIGH_KEY:-}" ] && \
  fetch "$COLLECT_NEIGH_KEY" "$DIR/router_neigh.txt" || rc=1
[ -n "${COLLECT_LEASE_KEY:-}" ] && \
  fetch "$COLLECT_LEASE_KEY" "$DIR/dhcp.leases" || rc=1
exit $rc
