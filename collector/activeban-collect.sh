#!/bin/sh
# activeban read-only collector (runs on the daemon host, e.g. nemesis).
#
# Fetches the gateway's neighbor table and DHCP leases through SSH
# forced commands and drops them atomically where the daemon's
# collector reads them. File mtime is the fetch-success time.
#
# Success vs failure is decided by the ssh exit status alone, never
# by output size: a successful fetch with empty output is a valid
# empty neighbor table / empty lease file, so it is installed like
# any other result and its mtime advances. A failed fetch leaves the
# previous file (and its old mtime) in place, so the daemon sees
# staleness instead of silently extended freshness. The two feeds
# are independent: one failing does not stop the other from being
# installed; the script exits non-zero if any configured feed failed.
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
#   COLLECT_NEIGH_KEY   key for the neighbor feed (at least one of
#   COLLECT_LEASE_KEY   key for the lease feed    the two keys required;
#                       an unset key skips that feed)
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
  ssh_rc=0
  ssh -i "$1" -o BatchMode=yes -o StrictHostKeyChecking=yes \
      -o ConnectTimeout=5 "$USER_@$HOST" -- true > "$tmp" 2>/dev/null \
    || ssh_rc=$?
  if [ "$ssh_rc" -ne 0 ]; then
    rm -f "$tmp"
    echo "activeban-collect: fetch failed for $2 (ssh exit $ssh_rc; keeping old file)" >&2
    return 1
  fi
  # ssh succeeded: the output is authoritative even when empty.
  # Stamp the fetch-success time, then rename into place atomically
  # (tmp is in the same directory as the destination).
  if ! touch "$tmp" || ! mv "$tmp" "$2"; then
    rm -f "$tmp"
    echo "activeban-collect: could not install $2 (keeping old file)" >&2
    return 1
  fi
}

rc=0
configured=0
if [ -n "${COLLECT_NEIGH_KEY:-}" ]; then
  configured=1
  fetch "$COLLECT_NEIGH_KEY" "$DIR/router_neigh.txt" || rc=1
fi
if [ -n "${COLLECT_LEASE_KEY:-}" ]; then
  configured=1
  fetch "$COLLECT_LEASE_KEY" "$DIR/dhcp.leases" || rc=1
fi
if [ "$configured" -eq 0 ]; then
  echo "activeban-collect: neither COLLECT_NEIGH_KEY nor COLLECT_LEASE_KEY set; nothing collected" >&2
  rc=1
fi
exit $rc
