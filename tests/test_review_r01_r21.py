#!/usr/bin/env python3
"""Implementation-review R01-R21 regression tests (daemon side).

Covers: per-source freshness (R01/R03), vendored resolver use with
IFxCIDR fail-closed (R02), provisional revocation (R04), unknown not
applied (R06), small TTL change reflected (R09), commit-unknown halt
(R11), provisional human merge ordering (R12), explicit executor in
provisional path (R13), IP-release attribution conflict (R14),
verdict gen/executors required (R15), allowed-CIDR on reverse lookup
(R17), human takeover keeps observed-missing targets (R18), and
reconcile budget removed (R19/R29).
"""
import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import activeban

FAKE_EXECUTOR = r'''#!/usr/bin/env python3
import json, os, sys, time
state_path = os.environ["FAKE_EXEC_STATE"]
def load():
    try:
        return json.load(open(state_path))
    except Exception:
        return {}
def save(d):
    json.dump(d, open(state_path, "w"))
op = sys.argv[1]
if op == "check":
    if os.path.exists(state_path + ".unknown"):
        print(json.dumps({"status": "unknown"}))
        sys.exit(4)
    targets = [{"type": k.split(":")[0], "value": k.split(":", 1)[1],
                "expires_at": v} for k, v in load().items()]
    print(json.dumps({"status": "ok", "op": "check", "units": [
        {"unit": "unit-1", "success": True, "targets": targets}]}))
    sys.exit(0)
ttype, target = sys.argv[2], sys.argv[3]
d = load()
key = ttype + ":" + target
if op == "ban":
    d[key] = int(time.time()) + int(sys.argv[4])
elif op == "release":
    d.pop(key, None)
save(d)
units = json.loads(sys.argv[sys.argv.index("--units") + 1])
print(json.dumps({"status": "ok", "op": op, "target_type": ttype,
                  "target": target,
                  "results": [{"unit": u, "success": True}
                              for u in units]}))
'''

MAC = "AA:BB:CC:DD:EE:10"
MAC2 = "AA:BB:CC:DD:EE:11"
PROTECTED = "AA:BB:CC:DD:EE:99"
passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)



def drive(d):
    """R29 harness: IPC/Tick only accept and persist; physical
    enforcement belongs to the Reconcile thread. These
    assertions expect enforcement to have converged, so drive one
    reconcile pass after each handle/tick, simulating the reconcile
    thread waking promptly on the save notification. Real-thread
    behaviour (slow executor, concurrent IPC) is covered separately
    in test_r29_r30.py. Machine reports carry the registered test
    detector id, as SO_PEERCRED would supply in production."""
    orig_handle, orig_tick = d.handle, d.tick

    def handle(role, msg, detector_id=None):
        if role == "machine" and detector_id is None:
            detector_id = "test-detector"
        res = orig_handle(role, msg, detector_id=detector_id)
        d.reconcile_once()
        return res

    def tick(**kw):
        orig_tick(**kw)
        d.reconcile_once()

    d.handle, d.tick = handle, tick
    d.reconcile_once()  # startup overall reconciliation
    return d


def make_daemon(tmp, neigh=None, lease=None, extra_collector=None,
                executors=None, extra_policy=None):
    activeban.STATE_PATH = os.path.join(tmp, "state.json")
    activeban.LOG_PATH = os.path.join(tmp, "activeban.log")
    activeban.SPOOL_PATH = os.path.join(tmp, "spool.jsonl")
    activeban.NC_CONF = os.path.join(tmp, "no-nc.json")
    activeban.NOTE_PATH = os.path.join(tmp, "no-note.txt")
    scripts = {}
    for eid in ("pihole", "nft-wan"):
        path = os.path.join(tmp, "exec-" + eid)
        with open(path, "w") as f:
            f.write(FAKE_EXECUTOR)
        os.chmod(path, 0o755)
        shim = path + ".sh"
        with open(shim, "w") as f:
            f.write('#!/bin/sh\nFAKE_EXEC_STATE="%s" exec python3 "%s" '
                    '"$@"\n' % (os.path.join(tmp, "fake-%s.json" % eid),
                                path))
        os.chmod(shim, 0o755)
        scripts[eid] = shim
    if executors is None:
        executors = {
            "pihole": {"enabled": True, "command": scripts["pihole"]},
            "nft-wan": {"enabled": True, "target_type": "ip",
                        "command": scripts["nft-wan"]},
        }
    collector = {
        "neigh_path": os.path.join(tmp, "router_neigh.txt"),
        "interfaces": {"br-lan.200": ["192.168.200.0/24"],
                       "br-lan.100": ["192.168.100.0/24"]},
        "freshness_seconds": 900,
        "allowed_cidrs": ["192.168.200.0/24", "192.168.100.0/24"],
        "static_protected_ips": ["192.168.200.1"],
    }
    if lease is not None:
        collector["lease_path"] = os.path.join(tmp, "dhcp.leases")
    if extra_collector:
        collector.update(extra_collector)
    policy = {
        "lang": "en", "cooldown_hours": 24, "flap_threshold": 2,
        "default_ttl_seconds": 21600, "min_ttl_seconds": 60,
        "max_ttl_seconds": 604800, "do_not_block": [PROTECTED],
        "detectors": {"qdetect": "test-detector"},
        "trigger_classes": {"canary": "test", "behavior": "normal",
                            "intel": "high", "manual": "manual"},
        "executors": executors, "collector": collector,
    }
    if extra_policy:
        policy.update(extra_policy)
    if neigh is not None:
        with open(collector["neigh_path"], "w") as f:
            f.write(neigh)
    if lease is not None:
        with open(collector["lease_path"], "w") as f:
            f.write(lease)
    return drive(activeban.Daemon(policy)), scripts


def fake_targets(tmp, eid):
    try:
        return json.load(open(os.path.join(tmp, "fake-%s.json" % eid)))
    except Exception:
        return {}


def age_file(path, seconds):
    t = time.time() - seconds
    os.utime(path, (t, t))


NEIGH = ("192.168.200.50 dev br-lan.200 lladdr aa:bb:cc:dd:ee:10 "
         "REACHABLE\n")

# --- R02: IFxCIDR unconfigured disables neighbor source ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH,
                       extra_collector={"interfaces": {}})
    snap = d.collector.snapshot()
    check("R02 no interfaces: neighbor source invalid",
          not snap["sources"]["neigh"]["valid"]
          and not snap["protection_ready"] and snap["fresh"] == {})
    res = d.handle("machine", {"cmd": "report", "ip": "192.168.200.100",
                               "trigger": "behavior", "ttl": 3600})
    check("R02 no interfaces: provisional refused", not res["ok"])

# --- R02: JSON neighbor + wrong-interface exclusion ---
with tempfile.TemporaryDirectory() as tmp:
    neigh_json = json.dumps([
        {"dst": "192.168.200.50", "dev": "br-lan.200",
         "lladdr": "aa:bb:cc:dd:ee:10", "state": ["REACHABLE"]},
        {"dst": "192.168.200.60", "dev": "eth9",
         "lladdr": "aa:bb:cc:dd:ee:11", "state": ["REACHABLE"]},
        {"dst": "fe80::1", "dev": "br-lan.200",
         "lladdr": "aa:bb:cc:dd:ee:12", "state": ["REACHABLE"]},
    ])
    d, _ = make_daemon(tmp, neigh=neigh_json)
    snap = d.collector.snapshot()
    check("R02 JSON neighbor parsed via vendored resolver",
          snap["fresh"].get("192.168.200.50") == MAC)
    check("R02 wrong interface excluded",
          "192.168.200.60" not in snap["fresh"])
    check("R02 link-local excluded", "fe80::1" not in snap["fresh"])

# --- R01/R03: one required feed stale/missing/future ---
with tempfile.TemporaryDirectory() as tmp:
    lease = "%d aa:bb:cc:dd:ee:10 192.168.200.50 host *\n" % (
        int(time.time()) + 3600)
    d, _ = make_daemon(tmp, neigh=NEIGH, lease=lease)
    check("R03 both feeds fresh: protection ready",
          d.collector.snapshot()["protection_ready"])
    age_file(os.path.join(tmp, "dhcp.leases"), 3600)
    snap = d.collector.snapshot()
    check("R03 stale lease feed: protection incomplete",
          not snap["protection_ready"]
          and not snap["sources"]["lease"]["valid"])
    check("R01 stale lease observations excluded, neigh still used",
          snap["fresh"].get("192.168.200.50") == MAC)
    res = d.handle("machine", {"cmd": "report", "ip": "192.168.200.100",
                               "trigger": "behavior", "ttl": 3600})
    check("R03 stale feed stops provisional ban", not res["ok"])
    # future mtime
    future = time.time() + 3600
    os.utime(os.path.join(tmp, "dhcp.leases"), (future, future))
    snap = d.collector.snapshot()
    check("R03 future mtime invalid per-source",
          not snap["sources"]["lease"]["valid"]
          and snap["sources"]["neigh"]["valid"])

# --- R01: stale neighbor not used for new targets / merge ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    res = d.handle("machine", {"cmd": "report", "ip": "192.168.200.100",
                               "trigger": "behavior", "ttl": 3600})
    check("provisional accepted while fresh", res["ok"])
    # neighbor file goes stale and now claims the IP belongs to MAC
    with open(os.path.join(tmp, "router_neigh.txt"), "w") as f:
        f.write(NEIGH + "192.168.200.100 dev br-lan.200 lladdr "
                "aa:bb:cc:dd:ee:10 REACHABLE\n")
    age_file(os.path.join(tmp, "router_neigh.txt"), 3600)
    d.tick()
    check("R01 stale observation does not merge provisional",
          bool(d.state.data["provisional"]))

# --- R04: provisional revoked on disable / protection, no revival ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", {"cmd": "report", "ip": "192.168.200.100",
                         "trigger": "behavior", "ttl": 3600})
    check("provisional present", bool(d.state.data["provisional"]))
    d.registry["nft-wan"]["enabled"] = False
    d.tick()
    check("R04 provisional revoked when nft-wan disabled",
          not d.state.data["provisional"])
    check("R04 physical target released",
          "ip:192.168.200.100" not in fake_targets(tmp, "nft-wan"))
    d.registry["nft-wan"]["enabled"] = True
    d.tick()
    check("R04 re-enable does not revive provisional",
          not d.state.data["provisional"])

# --- R06: unknown check is not applied ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    # make pihole check unknown
    open(os.path.join(tmp, "fake-pihole.json.unknown"), "w").write("x")
    res = d.handle("machine", {"cmd": "report", "mac": MAC,
                               "trigger": "behavior", "ttl": 3600,
                               "executors": ["pihole"]})
    check("R06 acceptance is pending, not confirmed/applied (R29)",
          res["ok"] and not res["confirmed"] and not res["applied"]
          and res["enforcement"] == "pending")
    check("R06 unknown check: unknown, not applied",
          d.handle("human", {"cmd": "status"})["reconcile"]
          ["pihole"]["status"] == "unknown")

# --- R09: small TTL shortening reflected physically ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 3600,
                       "executors": ["pihole"]})
    exp1 = fake_targets(tmp, "pihole")["mac:" + MAC]
    d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 3540,
                       "executors": ["pihole"]})
    exp2 = fake_targets(tmp, "pihole")["mac:" + MAC]
    check("R09 60s shortening reflected in physical timeout",
          exp2 < exp1 and exp1 - exp2 >= 30)

# --- R11: commit-unknown halts enforcement until reload ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    orig = activeban.State.save_data

    def boom(data):
        raise activeban.CommitUnknownError("fsync failed")

    activeban.State.save_data = staticmethod(boom)
    try:
        res = d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 3600,
                                 "executors": ["pihole"]})
    finally:
        activeban.State.save_data = orig
    check("R11 commit-unknown: command not accepted", not res["ok"])
    # R29: the reconcile pass driven after acceptance reloads the
    # committed state and clears the halt (shared stop/reload contract).
    check("R11 halt cleared by reconcile reload", not d._halted)
    check("R11 no physical ban while halted",
          fake_targets(tmp, "pihole") == {})
    recon = d.reconcile_once()  # reloads committed state, resumes
    check("R11 reload clears halt", not d._halted)
    check("R11 uncommitted ban not enforced after reload",
          MAC not in d.state.data["bans"]
          and fake_targets(tmp, "pihole") == {})

# --- R12: old provisional human does not overwrite newer MAC human ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    # provisional human ban for unknown IP (24h)
    res = d.handle("human", {"cmd": "ban", "ip": "192.168.200.100",
                             "ttl": 86400, "reason": "old prov"})
    check("provisional human accepted", res["ok"])
    # newer MAC human ban (1h) after device identified as MAC
    d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 3600,
                       "executors": ["nft-wan"], "reason": "newer"})
    exp_new = d.state.data["bans"][MAC]["nft-wan"]["expires_at"]
    # neighbor now attributes the provisional IP to MAC
    with open(os.path.join(tmp, "router_neigh.txt"), "w") as f:
        f.write(NEIGH + "192.168.200.100 dev br-lan.200 lladdr "
                "aa:bb:cc:dd:ee:10 REACHABLE\n")
    d.tick()
    rec = d.state.data["bans"][MAC]["nft-wan"]
    check("R12 newer human command survives provisional merge",
          rec["expires_at"] == exp_new and rec["reason"] == "newer"
          and not d.state.data["provisional"])

# --- R13: explicit executor respected in provisional path ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    res = d.handle("machine", {"cmd": "report", "ip": "192.168.200.100",
                               "trigger": "behavior", "ttl": 3600,
                               "executors": ["pihole"]})
    check("R13 DNS-only request does not fire nft-wan",
          not res["ok"] and not d.state.data["provisional"]
          and fake_targets(tmp, "nft-wan") == {})

# --- R14: IP release attribution conflict ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", {"cmd": "report", "mac": MAC,
                         "ip": "192.168.200.50", "trigger": "behavior",
                         "ttl": 3600})
    # IP now belongs to MAC2
    with open(os.path.join(tmp, "router_neigh.txt"), "w") as f:
        f.write("192.168.200.50 dev br-lan.200 lladdr "
                "aa:bb:cc:dd:ee:11 REACHABLE\n")
    res = d.handle("human", {"cmd": "release", "ip": "192.168.200.50"})
    check("R14 ip release refused when attribution moved",
          not res["ok"] and MAC in d.state.data["bans"])
    res = d.handle("human", {"cmd": "release", "mac": MAC})
    check("R14 mac-specified release still works",
          res["ok"] and MAC not in d.state.data["bans"])

# --- R15: verdict requires executors + req + gen ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", {"cmd": "report", "mac": MAC,
                         "trigger": "behavior", "ttl": 3600})
    pend = d.handle("llm", {"cmd": "pending"})["pending"]
    req, gen = pend[0]["req"], pend[0]["gen"]
    check("R15 verdict without gen refused",
          not d.handle("llm", {"cmd": "verdict", "mac": MAC,
                               "req": req, "executors": ["pihole"],
                               "verdict": "release"})["ok"])
    check("R15 verdict without executors refused",
          not d.handle("llm", {"cmd": "verdict", "mac": MAC,
                               "req": req, "gen": gen,
                               "verdict": "release"})["ok"])
    check("R15 full verdict accepted",
          d.handle("llm", {"cmd": "verdict", "mac": MAC, "req": req,
                           "gen": gen,
                           "executors": ["pihole", "nft-wan"],
                           "verdict": "keep", "reason": "bad"})["ok"])

# --- R17: reverse lookup filtered by allowed CIDRs ---
with tempfile.TemporaryDirectory() as tmp:
    neigh = (NEIGH + "192.168.99.50 dev br-lan.200 lladdr "
             "aa:bb:cc:dd:ee:10 REACHABLE\n")
    # 192.168.99.50 is outside interface CIDRs, so resolver drops it;
    # also test allowed_cidrs narrower than interface CIDRs:
    d, _ = make_daemon(tmp, neigh=neigh,
                       extra_collector={
                           "allowed_cidrs": ["192.168.100.0/24"]})
    d.handle("machine", {"cmd": "report", "mac": MAC,
                         "trigger": "behavior", "ttl": 3600,
                         "executors": ["nft-wan"]})
    targets = d.state.data["bans"][MAC]["nft-wan"]["targets"]
    check("R17 reverse-lookup target outside allowed CIDR excluded",
          targets == [])

# --- R18: human takeover keeps observation-missing IP target ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", {"cmd": "report", "mac": MAC,
                         "ip": "192.168.200.50", "trigger": "behavior",
                         "ttl": 86400, "executors": ["nft-wan"]})
    # device vanishes from neighbor table
    with open(os.path.join(tmp, "router_neigh.txt"), "w") as f:
        f.write("")
    d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 3600,
                       "executors": ["nft-wan"]})
    targets = d.state.data["bans"][MAC]["nft-wan"]["targets"]
    check("R18 human takeover keeps missing-observation target",
          {"type": "ip", "value": "192.168.200.50"} in targets)

# --- R19 superseded by R29: no budget / cursor / op limit ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    check("R29 reconcile budget/cursor/op-limit removed",
          not hasattr(d, "reconcile_budget")
          and not hasattr(d, "reconcile_max_ops")
          and not hasattr(d, "_recon_cursor")
          and not hasattr(d, "_last_reconcile"))
    res = d.reconcile_once()
    check("R29 full reconciliation covers all executors",
          set(res) == {"pihole", "nft-wan"})

print("%d/%d passed" % (passed, passed + failed))
sys.exit(1 if failed else 0)
