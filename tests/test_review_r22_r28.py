#!/usr/bin/env python3
"""Implementation-review R22-R28 regression tests.

R22 IP-specified ban resolves MAC before provisional gating.
R23 old provisional does not revive after human takeover/release.
R24 malformed check response is unknown, never an empty set.
R25 non-effective state keeps the applied record.
R26 actual timeout drift is repaired even if command expiry is same.
R27 protection-set content validation (typo IF, bad CIDR, garbage
    neighbor content, all-bad lease lines) vs legitimately empty.
R28 while commit outcome is unconfirmed (_halted), state-changing
    commands and tick are refused until reload succeeds.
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
with open(state_path + ".ops", "a") as f:
    f.write(op + "\n")
if op == "check":
    mode_path = state_path + ".malformed"
    if os.path.exists(mode_path):
        mode = open(mode_path).read().strip()
        if mode == "nojson":
            print("not json at all")
        elif mode == "notargets":
            print(json.dumps({"status": "ok", "op": "check", "units": [
                {"unit": "unit-1", "success": True}]}))
        elif mode == "badstatus":
            print(json.dumps({"status": "fine", "op": "check",
                              "units": []}))
        elif mode == "badtarget":
            print(json.dumps({"status": "ok", "op": "check", "units": [
                {"unit": "unit-1", "success": True, "targets": [
                    {"type": "ip", "value": "not-an-ip"}]}]}))
        elif mode == "notlist":
            print(json.dumps({"status": "ok", "op": "check",
                              "units": {}}))
        elif mode == "badpartial":
            print(json.dumps({"status": "ok", "op": "check", "units": [
                {"unit": "unit-1", "success": True, "targets": [
                    {"type": "mac", "value": "AA:BB:CC:DD:EE:10",
                     "effective": "bogus"}]}]}))
        sys.exit(0)
    if os.path.exists(state_path + ".unknown"):
        print(json.dumps({"status": "unknown", "op": "check",
                          "units": [{"unit": "unit-1",
                                     "success": False}]}))
        sys.exit(4)
    partial_keys = set()
    if os.path.exists(state_path + ".partial"):
        partial_keys = set(open(state_path + ".partial").read().split())
    targets = []
    for k, v in load().items():
        rec = {"type": k.split(":")[0], "value": k.split(":", 1)[1],
               "expires_at": v, "effective": k not in partial_keys}
        targets.append(rec)
    print(json.dumps({"status": "ok", "op": "check", "units": [
        {"unit": "unit-1", "success": True, "targets": targets}]}))
    sys.exit(0)
ttype, target = sys.argv[2], sys.argv[3]
if op == "ban" and os.path.exists(state_path + ".ban_fail"):
    print(json.dumps({"status": "failed", "error": "injected"}))
    sys.exit(1)
if op == "release" and os.path.exists(state_path + ".release_fail"):
    print(json.dumps({"status": "failed", "error": "injected"}))
    sys.exit(1)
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
                executors=None):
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
    base_executors = {
        "pihole": {"enabled": True, "command": scripts["pihole"]},
        "nft-wan": {"enabled": True, "target_type": "ip",
                        "command": scripts["nft-wan"]},
    }
    if executors is None:
        executors = base_executors
    else:
        for eid, override in executors.items():
            base_executors[eid].update(override)
        executors = base_executors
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


def fake_ops(tmp, eid):
    try:
        return open(os.path.join(tmp, "fake-%s.json.ops" % eid)).read() \
            .split()
    except Exception:
        return []


NEIGH = ("192.168.200.50 dev br-lan.200 lladdr aa:bb:cc:dd:ee:10 "
         "REACHABLE\n")

# --- R22: nft-wan disabled, pihole enabled, IP identified ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH, executors={
        "nft-wan": {"enabled": False}})
    res = d.handle("human", {"cmd": "ban", "ip": "192.168.200.50",
                             "ttl": 3600})
    check("R22 nft-wan disabled: identified IP ban via pihole",
          res["ok"] and "mac:" + MAC in fake_targets(tmp, "pihole"))

# --- R22: pihole-only explicit request, IP identified ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    res = d.handle("human", {"cmd": "ban", "ip": "192.168.200.50",
                             "ttl": 3600, "executors": ["pihole"]})
    check("R22 pihole-only request not refused before identification",
          res["ok"] and res["accepted"] == ["pihole"]
          and "mac:" + MAC in fake_targets(tmp, "pihole")
          and not fake_targets(tmp, "nft-wan"))

# --- R22: WAN-protected IP, DNS-only still allowed ---
with tempfile.TemporaryDirectory() as tmp:
    neigh = ("192.168.200.1 dev br-lan.200 lladdr aa:bb:cc:dd:ee:10 "
             "REACHABLE\n")
    d, _ = make_daemon(tmp, neigh=neigh)
    res = d.handle("human", {"cmd": "ban", "ip": "192.168.200.1",
                             "ttl": 3600, "executors": ["pihole"]})
    check("R22 WAN-protected IP: DNS-only ban allowed",
          res["ok"] and "mac:" + MAC in fake_targets(tmp, "pihole"))

# --- R22: unidentified IP still goes through provisional gating ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    res = d.handle("machine", {"cmd": "report", "ip": "192.168.200.1",
                               "trigger": "behavior", "ttl": 3600})
    check("R22 unidentified protected IP: provisional refused",
          not res["ok"] and not d.state.data["provisional"])

# --- R23: human provisional -> human MAC ban -> release -> no revival ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    res = d.handle("human", {"cmd": "ban", "ip": "192.168.200.100",
                             "ttl": 86400})
    check("R23 setup: human provisional accepted",
          res["ok"] and bool(d.state.data["provisional"]))
    # device becomes identifiable
    with open(os.path.join(tmp, "router_neigh.txt"), "w") as f:
        f.write(NEIGH + "192.168.200.100 dev br-lan.200 lladdr "
                "aa:bb:cc:dd:ee:10 REACHABLE\n")
    res = d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 3600})
    check("R23 setup: human MAC ban accepted", res["ok"])
    res = d.handle("human", {"cmd": "release", "mac": MAC})
    check("R23 setup: human release accepted", res["ok"])
    d.tick()
    check("R23 old provisional does not revive after human release",
          not d.state.data["bans"]
          and not d.state.data["provisional"]
          and "ip:192.168.200.100" not in fake_targets(tmp, "nft-wan"))

# --- R23: machine provisional superseded by human takeover ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", {"cmd": "report", "ip": "192.168.200.100",
                         "trigger": "behavior", "ttl": 86400})
    with open(os.path.join(tmp, "router_neigh.txt"), "w") as f:
        f.write(NEIGH + "192.168.200.100 dev br-lan.200 lladdr "
                "aa:bb:cc:dd:ee:10 REACHABLE\n")
    d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 3600})
    d.handle("human", {"cmd": "release", "mac": MAC})
    d.tick()
    check("R23 machine provisional does not revive after human release",
          not d.state.data["bans"]
          and not d.state.data["provisional"])

# --- R23: provisional newer than human mark still merges ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 3600})
    d.handle("human", {"cmd": "release", "mac": MAC})
    # new human IP ban while unidentified (newer seq than the mark)
    res = d.handle("human", {"cmd": "ban", "ip": "192.168.200.100",
                             "ttl": 3600})
    check("R23 setup: newer provisional accepted", res["ok"])
    with open(os.path.join(tmp, "router_neigh.txt"), "w") as f:
        f.write(NEIGH + "192.168.200.100 dev br-lan.200 lladdr "
                "aa:bb:cc:dd:ee:10 REACHABLE\n")
    d.tick()
    check("R23 newer provisional still merges",
          "nft-wan" in d.state.data["bans"].get(MAC, {}))

# --- R24: malformed check responses are unknown, never empty ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    check("R24 valid empty check is ok",
          d.runner.check("pihole")["status"] == "ok")
    for mode in ("nojson", "notargets", "badstatus", "badtarget",
                 "notlist", "badpartial"):
        with open(os.path.join(tmp, "fake-pihole.json.malformed"),
                  "w") as f:
            f.write(mode)
        res = d.runner.check("pihole")
        check("R24 malformed check (%s) is unknown" % mode,
              res["status"] == "unknown")
    os.unlink(os.path.join(tmp, "fake-pihole.json.malformed"))
    check("R24 check recovers after malformed cleared",
          d.runner.check("pihole")["status"] == "ok")

# --- R25: partial state stays in applied cache ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 3600,
                       "executors": ["pihole"]})
    key = "mac:" + MAC
    check("R25 setup: applied record has target",
          key in d.state.data["applied"]["pihole"]["units"]
          ["unit-1"]["targets"])
    # executor now reports partial; repair ban fails
    with open(os.path.join(tmp, "fake-pihole.json.partial"), "w") as f:
        f.write(key)
    open(os.path.join(tmp, "fake-pihole.json.ban_fail"), "w").close()
    d.reconcile_once()
    entry = d.state.data["applied"]["pihole"]["units"]["unit-1"]\
        ["targets"].get(key)
    check("R25 non-effective target keeps applied record",
          entry is not None)
    # release while check unknown and release fails: still tracked
    open(os.path.join(tmp, "fake-pihole.json.unknown"), "w").close()
    open(os.path.join(tmp, "fake-pihole.json.release_fail"),
         "w").close()
    d.handle("human", {"cmd": "release", "mac": MAC})
    entry = d.state.data["applied"]["pihole"]["units"]["unit-1"]\
        ["targets"].get(key)
    check("R25 record survives unknown check (no blind release)",
          entry is not None
          and key in fake_targets(tmp, "pihole"))
    # check recovers: release now succeeds and record is removed
    os.unlink(os.path.join(tmp, "fake-pihole.json.release_fail"))
    os.unlink(os.path.join(tmp, "fake-pihole.json.unknown"))
    d.reconcile_once()
    check("R25 target eventually released after check recovery",
          key not in fake_targets(tmp, "pihole")
          and "pihole" not in d.state.data["applied"])

# --- R26: actual timeout drift repaired ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 3600,
                       "executors": ["nft-wan"]})
    key = "ip:192.168.200.50"
    want = d.state.data["bans"][MAC]["nft-wan"]["expires_at"]
    check("R26 setup: nft target applied",
          abs(fake_targets(tmp, "nft-wan")[key] - want) <= 5)
    # external change: actual timeout shortened by 30 min
    state = fake_targets(tmp, "nft-wan")
    state[key] = want - 1800
    json.dump(state, open(os.path.join(tmp, "fake-nft-wan.json"), "w"))
    d.reconcile_once()
    check("R26 drifted actual timeout repaired",
          abs(fake_targets(tmp, "nft-wan")[key] - want) <= 5)
    # within readback tolerance: no re-apply
    state = fake_targets(tmp, "nft-wan")
    state[key] = want - 3
    json.dump(state, open(os.path.join(tmp, "fake-nft-wan.json"), "w"))
    ops_before = fake_ops(tmp, "nft-wan").count("ban")
    d.reconcile_once()
    check("R26 within-tolerance drift not re-applied",
          fake_ops(tmp, "nft-wan").count("ban") == ops_before)

# --- R27: protection-set content validation ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH, extra_collector={
        "interfaces": {"br-lan.99": ["192.168.200.0/24"]}})
    snap = d.collector.snapshot()
    check("R27 interface name typo: source invalid",
          not snap["sources"]["neigh"]["valid"]
          and not snap["protection_ready"])
    res = d.handle("machine", {"cmd": "report", "ip": "192.168.200.100",
                               "trigger": "behavior", "ttl": 3600})
    check("R27 interface typo stops provisional ban", not res["ok"])

with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH, extra_collector={
        "interfaces": {"br-lan.200": ["not-a-cidr"]}})
    snap = d.collector.snapshot()
    check("R27 no valid CIDR: source invalid",
          not snap["sources"]["neigh"]["valid"]
          and not snap["protection_ready"])

with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh="garbage content here\nmore junk\n")
    snap = d.collector.snapshot()
    check("R27 garbage neighbor content: source invalid",
          not snap["sources"]["neigh"]["valid"]
          and not snap["protection_ready"])

with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH,
                       lease="junk line\nanother bad one\n")
    snap = d.collector.snapshot()
    check("R27 all-bad lease lines: source invalid",
          not snap["sources"]["lease"]["valid"]
          and snap["sources"]["lease"]["bad_lines"] == 2
          and not snap["protection_ready"])
    check("R27 known-MAC identification still works from neigh",
          snap["fresh"].get("192.168.200.50") == MAC)

with tempfile.TemporaryDirectory() as tmp:
    # legitimately empty tables: no devices, still valid
    d, _ = make_daemon(tmp, neigh="", lease="")
    snap = d.collector.snapshot()
    check("R27 empty tables are valid (no devices)",
          snap["protection_ready"]
          and snap["sources"]["neigh"]["valid"]
          and snap["sources"]["lease"]["valid"])

with tempfile.TemporaryDirectory() as tmp:
    # some bad lease lines among good ones: valid, bad counted
    lease = ("%d aa:bb:cc:dd:ee:10 192.168.200.50 host *\n"
             "junk\n" % (int(time.time()) + 3600))
    d, _ = make_daemon(tmp, neigh=NEIGH, lease=lease)
    snap = d.collector.snapshot()
    check("R27 partial bad lease lines: valid with count",
          snap["protection_ready"]
          and snap["sources"]["lease"]["bad_lines"] == 1)

# --- R28: halted state refuses state changes until reload ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=NEIGH)
    d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 3600,
                       "executors": ["pihole"]})
    saved = json.dumps(d.state.data)
    # commit outcome unknown + state file unreadable
    with open(activeban.STATE_PATH, "w") as f:
        f.write("{corrupt")
    d._halted = True
    res = d.handle("human", {"cmd": "release", "mac": MAC})
    check("R28 halted: release refused", not res["ok"])
    res = d.handle("machine", {"cmd": "report", "mac": MAC,
                               "trigger": "behavior", "ttl": 3600})
    check("R28 halted: report refused", not res["ok"])
    # R99-1: the refusal is transient -- senders must retry with
    # the same report_id, not record a definitive refusal.
    check("R99-1 halted: report refusal is retryable",
          res.get("retryable") is True and res.get("accepted") == [])
    check("R28 halted: in-memory command unchanged",
          "pihole" in d.state.data["bans"].get(MAC, {}))
    res = d.handle("human", {"cmd": "status"})
    check("R28 halted: status still readable and flagged",
          res["ok"] and res["halted"])
    d.tick()
    check("R28 halted: tick makes no state change",
          "pihole" in d.state.data["bans"].get(MAC, {}))
    # state file readable again: reload and commands flow
    with open(activeban.STATE_PATH, "w") as f:
        f.write(saved)
    res = d.handle("human", {"cmd": "release", "mac": MAC})
    check("R28 reload succeeds: commands accepted again",
          res["ok"] and not d._halted
          and MAC not in d.state.data["bans"])

print("%d/%d passed" % (passed, passed + failed))
sys.exit(0 if failed == 0 else 1)
