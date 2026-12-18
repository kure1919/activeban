#!/usr/bin/env python3
"""Collector fresh construction via Resolver.resolve_current().

The collector used to build its ``fresh`` ip->MAC table with
``Resolver.resolve(ip, now())`` (event-time attribution).  It now uses
``resolve_current(ip, ts)`` (current attribution: STALE and old /
far-future neighbor observations never count as current identity),
so the current-identification rule lives in the shared resolver
instead of being approximated by the collector's fresh_ips gate.

Equivalence claim under test: for every input the collector can
actually admit (router neighbor / DHCP lease / static map, each
already gated by the per-source freshness contract), the fresh
winner is unchanged -- priority router_neighbor > dhcp_lease >
static, stale never wins over a valid fresh candidate, expired
leases and stale/future sources behave as before.  The neighbor
age window is widened to the collector's freshness contract so a
freshness_seconds longer than the resolver's 25h default does not
silently drop identifications the source contract still admits.

One intentional difference, pinned below: when every fresh
candidate is invalid (all-zero / broadcast MAC from a lease or the
static map) and only a STALE observation remains, the old code
promoted the STALE MAC into ``fresh``.  resolve_current() does not;
the STALE entry stays in the protection set (``stale`` /
``mac_ips_all``) and is not treated as current attribution.
"""
import itertools
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import activeban
import everytrust_resolver as resolver

BASE = 1_800_000_000
IP = "192.168.200.50"
MAC_R = "AA:BB:CC:DD:EE:10"     # router neighbor
MAC_L = "AA:BB:CC:DD:EE:11"     # DHCP lease
MAC_S = "AA:BB:CC:DD:EE:12"     # static map
MAC_STALE = "AA:BB:CC:DD:EE:99"
ZERO = "00:00:00:00:00:00"
BCAST = "FF:FF:FF:FF:FF:FF"

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)


def neigh_line(mac, state="REACHABLE", ip=IP):
    return "%s dev br-lan.200 lladdr %s %s\n" % (ip, mac.lower(), state)


def lease_line(mac, expiry=BASE + 3600, ip=IP):
    return "%d %s %s host *\n" % (expiry, mac.lower(), ip)


STALE_LINE = neigh_line(MAC_STALE, "STALE")


def snap(neigh=None, lease=None, static=None, freshness=900,
         neigh_age=0, lease_age=0):
    """Collector.snapshot() at fixed BASE with the given feeds."""
    orig_now = activeban.now
    activeban.now = lambda: BASE
    try:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = {"freshness_seconds": freshness,
                   "interfaces": {"br-lan.200": ["192.168.200.0/24"]}}
            if neigh is not None:
                path = os.path.join(tmp, "router_neigh.txt")
                with open(path, "w") as f:
                    f.write(neigh)
                os.utime(path, (BASE - neigh_age, BASE - neigh_age))
                cfg["neigh_path"] = path
            if lease is not None:
                path = os.path.join(tmp, "dhcp.leases")
                with open(path, "w") as f:
                    f.write(lease)
                os.utime(path, (BASE - lease_age, BASE - lease_age))
                cfg["lease_path"] = path
            if static:
                cfg["static_map"] = static
            return activeban.Collector({"collector": cfg}).snapshot()
    finally:
        activeban.now = orig_now


# --- priority equivalence: valid fresh candidates -------------------------
s = snap(neigh=neigh_line(MAC_R) + STALE_LINE,
         lease=lease_line(MAC_L), static={IP: MAC_S})
# Note: a fresh router entry suppresses the same-IP STALE entry in the
# parser, so stale is empty here; the winner is what matters.
check("router > lease > static", s["fresh"] == {IP: MAC_R})
check("mac_ips holds winner only", s["mac_ips"] == {MAC_R: {IP}})

s = snap(neigh=STALE_LINE, lease=lease_line(MAC_L),
         static={IP: MAC_S})
check("lease > static > stale", s["fresh"] == {IP: MAC_L})
check("stale retained for protection", s["stale"] == {IP: MAC_STALE})
check("mac_ips_all includes stale",
      s["mac_ips_all"] == {MAC_L: {IP}, MAC_STALE: {IP}})

s = snap(neigh=STALE_LINE, static={IP: MAC_S})
check("static > stale", s["fresh"] == {IP: MAC_S})
check("stale retained beside static", s["stale"] == {IP: MAC_STALE})

s = snap(static={IP: MAC_S})
check("static only resolves", s["fresh"] == {IP: MAC_S})

# --- stale-only / expired lease: never current attribution ----------------
s = snap(neigh=STALE_LINE)
check("stale only: not fresh", s["fresh"] == {})
check("stale only: protection set keeps it",
      s["stale"] == {IP: MAC_STALE}
      and s["mac_ips"] == {}
      and s["mac_ips_all"] == {MAC_STALE: {IP}})
check("stale only: source still valid/ready",
      s["sources"]["neigh"]["valid"] and s["protection_ready"])

for expiry in (BASE - 1, BASE):
    s = snap(neigh=STALE_LINE, lease=lease_line(MAC_L, expiry=expiry))
    check("expired lease (expiry=%d) + stale: not fresh" % expiry,
          s["fresh"] == {} and s["stale"] == {IP: MAC_STALE})

s = snap(neigh=STALE_LINE, lease=lease_line(MAC_L, expiry=BASE + 1))
check("lease expiring next second still wins",
      s["fresh"] == {IP: MAC_L})

s = snap(lease=lease_line(MAC_L, expiry=BASE - 1),
         static={IP: MAC_S})
check("expired lease falls back to static",
      s["fresh"] == {IP: MAC_S})

# --- source freshness / future mtime boundaries (unchanged) ---------------
s = snap(neigh=neigh_line(MAC_R), neigh_age=900)
check("neighbor age == freshness: valid", s["fresh"] == {IP: MAC_R})
s = snap(neigh=neigh_line(MAC_R), neigh_age=901)
check("neighbor age > freshness: source dropped",
      s["fresh"] == {} and not s["sources"]["neigh"]["valid"]
      and not s["protection_ready"])
s = snap(neigh=neigh_line(MAC_R), neigh_age=-300)
check("future mtime +300 absorbed", s["fresh"] == {IP: MAC_R})
s = snap(neigh=neigh_line(MAC_R), neigh_age=-301)
check("future mtime +301 invalid",
      s["fresh"] == {} and not s["sources"]["neigh"]["valid"])

# freshness longer than the resolver's 25h neighbor window: the
# collector contract admits the source, so identification must not
# drop it (old resolve() behaviour preserved via the widened window).
s = snap(neigh=neigh_line(MAC_R), freshness=48 * 3600,
         neigh_age=26 * 3600)
check("freshness 48h, age 26h: still identified",
      s["fresh"] == {IP: MAC_R} and s["protection_ready"])
s = snap(neigh=neigh_line(MAC_R), freshness=48 * 3600,
         neigh_age=48 * 3600)
check("freshness 48h, age == freshness: identified",
      s["fresh"] == {IP: MAC_R})
s = snap(neigh=neigh_line(MAC_R), freshness=48 * 3600,
         neigh_age=48 * 3600 + 1)
check("freshness 48h, age beyond: source dropped",
      s["fresh"] == {} and not s["protection_ready"])

# --- intentional difference: invalid fresh candidate + STALE --------------
# Old resolve() promoted the STALE MAC into fresh here.  Now STALE
# stays protection-only and fresh stays empty.
s = snap(neigh=STALE_LINE, lease=lease_line(ZERO))
check("zero-MAC lease + stale: stale not promoted",
      s["fresh"] == {} and s["stale"] == {IP: MAC_STALE}
      and s["mac_ips"] == {}
      and s["mac_ips_all"] == {MAC_STALE: {IP}})

s = snap(neigh=STALE_LINE, static={IP: BCAST})
check("broadcast static + stale: stale not promoted",
      s["fresh"] == {} and s["stale"] == {IP: MAC_STALE})

# Invalid candidate beside a valid one: fallback unchanged.
s = snap(neigh=STALE_LINE, lease=lease_line(ZERO),
         static={IP: MAC_S})
check("zero-MAC lease falls back to static",
      s["fresh"] == {IP: MAC_S} and s["stale"] == {IP: MAC_STALE})
s = snap(neigh=STALE_LINE, lease=lease_line(MAC_L),
         static={IP: ZERO})
check("zero-MAC static does not block lease",
      s["fresh"] == {IP: MAC_L})
s = snap(lease=lease_line(ZERO) + lease_line(MAC_L))
check("duplicate lease, one invalid: valid wins",
      s["fresh"] == {IP: MAC_L})

# Invalid router-neighbor MAC: parser suppresses the same-IP STALE
# entry before observations are built (pre-existing behaviour,
# unchanged by the resolve_current switch).
s = snap(neigh=neigh_line(ZERO) + STALE_LINE)
check("zero-MAC router entry: no fresh, stale suppressed by parser",
      s["fresh"] == {} and s["stale"] == {})

# --- snapshot uses a single timestamp --------------------------------------
# now() jumps far ahead after the first call; admission, lease
# expiry, and current identification must all use the snapshot
# start time, not whichever boundary the clock crosses mid-build.
orig_now = activeban.now
calls = []


def jumping_now():
    calls.append(1)
    return BASE if len(calls) == 1 else BASE + 100000


activeban.now = jumping_now
try:
    with tempfile.TemporaryDirectory() as tmp:
        npath = os.path.join(tmp, "router_neigh.txt")
        with open(npath, "w") as f:
            f.write(STALE_LINE)
        os.utime(npath, (BASE, BASE))
        lpath = os.path.join(tmp, "dhcp.leases")
        with open(lpath, "w") as f:
            f.write(lease_line(MAC_L, expiry=BASE + 1))
        os.utime(lpath, (BASE, BASE))
        cfg = {"freshness_seconds": 900,
               "interfaces": {"br-lan.200": ["192.168.200.0/24"]},
               "neigh_path": npath, "lease_path": lpath}
        s = activeban.Collector({"collector": cfg}).snapshot()
finally:
    activeban.now = orig_now
check("snapshot single-ts: lease at expiry boundary still wins",
      s["fresh"] == {IP: MAC_L})

# --- direct oracle: resolve() vs resolve_current() -------------------------
# Every subset of valid candidates containing at least one non-STALE
# source resolves identically; STALE-only is the documented split
# (collector never queries it: stale-only IPs are not in fresh_ips).
def obs(source, mac):
    return resolver.AddressBindingObservation(
        "", IP, mac.lower(), source, BASE, None, "test")


SOURCES = [("router_neighbor", MAC_R), ("dhcp_lease", MAC_L),
           ("router_neighbor_stale", MAC_STALE)]
for r in range(1, len(SOURCES) + 1):
    for combo in itertools.combinations(SOURCES, r):
        for use_static in (False, True):
            res = resolver.Resolver(
                observations=[obs(src, mac) for src, mac in combo],
                static_map={IP: MAC_S.lower()} if use_static else None)
            old = res.resolve(IP, BASE)
            new = res.resolve_current(IP, BASE)
            has_fresh = use_static or any(
                src != "router_neighbor_stale" for src, _ in combo)
            label = "+".join(src for src, _ in combo) + \
                ("+static" if use_static else "")
            if has_fresh:
                check("oracle equivalent: " + label, old == new)
            else:
                check("oracle stale-only split: " + label,
                      old == MAC_STALE.lower() and new is None)

print("%d/%d passed" % (passed, passed + failed))
sys.exit(1 if failed else 0)
