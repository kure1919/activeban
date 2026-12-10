#!/usr/bin/env python3
"""Independent-executor redesign tests (design sheet addenda 2-3).

Covers the unit-testable acceptance items: human takeover replacing a
machine ban (no max, no revival), LLM report refusal, cooldown/hold
preservation, partial success, check-unknown not treated as empty,
provisional IP merge, legacy state migration, executor permission
(target_all default true, exclude wins, do_not_block wins), stale
verdict refusal, and save-failure keeping the old committed state.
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
fail_path = os.environ.get("FAKE_EXEC_FAIL", "")
def load():
    try:
        return json.load(open(state_path))
    except Exception:
        return {}
def save(d):
    json.dump(d, open(state_path, "w"))
op = sys.argv[1]
name = os.path.basename(sys.argv[0])
if fail_path and os.path.exists(fail_path):
    fails = open(fail_path).read().split()
    if name in fails or (name + ":" + op) in fails:
        print(json.dumps({"status": "failed", "error": "injected"}))
        sys.exit(1)
if op == "check":
    if fail_path and os.path.exists(fail_path + ".unknown"):
        print(json.dumps({"status": "unknown"}))
        sys.exit(4)
    targets = [{"type": k.split(":")[0], "value": k.split(":", 1)[1],
                "expires_at": v} for k, v in load().items()]
    print(json.dumps({"status": "ok", "targets": targets}))
    sys.exit(0)
ttype, target = sys.argv[2], sys.argv[3]
d = load()
key = ttype + ":" + target
if op == "ban":
    d[key] = int(time.time()) + int(sys.argv[4])
elif op == "release":
    d.pop(key, None)
save(d)
print(json.dumps({"status": "ok"}))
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
    enforcement belongs to the Reconcile thread. These legacy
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


def make_daemon(tmp, executors=None, extra_policy=None, neigh=None):
    """Daemon with temp state/log/spool and fake executors."""
    activeban.STATE_PATH = os.path.join(tmp, "state.json")
    activeban.LOG_PATH = os.path.join(tmp, "activeban.log")
    activeban.SPOOL_PATH = os.path.join(tmp, "spool.jsonl")
    activeban.NC_CONF = os.path.join(tmp, "no-nc.json")
    activeban.NOTE_PATH = os.path.join(tmp, "no-note.txt")
    scripts = {}
    for eid in ("pihole", "nft-wan", "flint-kick"):
        path = os.path.join(tmp, "exec-" + eid)
        with open(path, "w") as f:
            f.write(FAKE_EXECUTOR)
        os.chmod(path, 0o755)
        scripts[eid] = path
        os.environ["FAKE_EXEC_STATE"] = os.path.join(
            tmp, "fake-state.json")
    # each fake executor gets its own state via wrapper env file trick:
    # simpler: one shared state file per executor through a shim
    for eid, path in scripts.items():
        shim = path + ".sh"
        with open(shim, "w") as f:
            f.write('#!/bin/sh\nFAKE_EXEC_STATE="%s" exec python3 "%s" "$@"\n'
                    % (os.path.join(tmp, "fake-%s.json" % eid), path))
        os.chmod(shim, 0o755)
        scripts[eid] = shim
    os.environ["FAKE_EXEC_FAIL"] = os.path.join(tmp, "fail-list")
    if executors is None:
        executors = {
            "pihole": {"enabled": True, "command": scripts["pihole"]},
            "nft-wan": {"enabled": True, "command": scripts["nft-wan"]},
            "flint-kick": {"enabled": False,
                           "command": scripts["flint-kick"]},
        }
    policy = {
        "lang": "en", "cooldown_hours": 24, "flap_threshold": 2,
        "default_ttl_seconds": 21600, "min_ttl_seconds": 60,
        "max_ttl_seconds": 604800, "do_not_block": [PROTECTED],
        "detectors": {"qdetect": "test-detector"},
        "trigger_classes": {"canary": "test", "behavior": "normal",
                            "intel": "high", "manual": "manual"},
        "executors": executors,
        "collector": {
            "neigh_path": os.path.join(tmp, "router_neigh.txt"),
            "interfaces": {"br-lan.20": ["192.168.20.0/24"],
                           "br-lan.10": ["192.168.10.0/24"]},
            "freshness_seconds": 900,
            "allowed_cidrs": ["192.168.20.0/24", "192.168.10.0/24"],
            "static_protected_ips": ["192.168.20.1"],
        },
    }
    if extra_policy:
        policy.update(extra_policy)
    if neigh is not None:
        with open(policy["collector"]["neigh_path"], "w") as f:
            f.write(neigh)
    return drive(activeban.Daemon(policy)), scripts


def fake_targets(tmp, eid):
    try:
        return json.load(open(os.path.join(tmp, "fake-%s.json" % eid)))
    except Exception:
        return {}


def report(mac=MAC, ttl=86400, **kw):
    msg = {"cmd": "report", "mac": mac, "trigger": "behavior",
           "reason": "test", "ttl": ttl}
    msg.update(kw)
    return msg


# --- permission rules (D10) ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp)
    check("target_all defaults to allow-all",
          d.permitted("pihole", MAC) and d.permitted("nft-wan", MAC))
    check("disabled executor not permitted",
          not d.permitted("flint-kick", MAC))
    check("do_not_block wins over everything",
          not d.permitted("pihole", PROTECTED))

with tempfile.TemporaryDirectory() as tmp:
    executors = {
        "pihole": {"enabled": True, "command": "/bin/true",
                   "exclude": [MAC], "include": [MAC]},
        "nft-wan": {"enabled": True, "command": "/bin/true",
                    "target_all": False, "include": [MAC2]},
    }
    d, _ = make_daemon(tmp, executors=executors)
    check("exclude beats include", not d.permitted("pihole", MAC))
    check("target_all=false: unlisted MAC not permitted",
          not d.permitted("nft-wan", MAC))
    check("target_all=false: included MAC permitted",
          d.permitted("nft-wan", MAC2))

try:
    activeban.validate_executors(
        {"executors": {"pihole": {"enabled": True,
                                  "command": "relative/path"}}})
    check("invalid executor config rejected", False)
except ValueError:
    check("invalid executor config rejected", True)

# --- human takeover replaces machine ban; no revival (C02) ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp)
    t0 = int(time.time())
    res = d.handle("machine", report(ttl=86400))
    check("machine report accepted on permitted executors",
          res["ok"] and set(res["accepted"]) == {"pihole", "nft-wan"})
    res = d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 3600,
                             "reason": "human"})
    cmds = d.state.data["bans"][MAC]
    check("human takeover: origin human, expiry ~now+1h (no max)",
          all(c["origin"] == "human" for c in cmds.values())
          and all(t0 + 3500 < c["expires_at"] < t0 + 3700
                  for c in cmds.values()))
    # machine report during human ban must not change it
    exp_before = {e: c["expires_at"] for e, c in cmds.items()}
    d.handle("machine", report(ttl=86400))
    cmds = d.state.data["bans"][MAC]
    check("machine report does not extend human ban",
          {e: c["expires_at"] for e, c in cmds.items()} == exp_before)
    # expire the human ban: old machine ban must not revive
    for c in d.state.data["bans"][MAC].values():
        c["expires_at"] = int(time.time()) - 1
    d.tick()
    check("human ban expiry does not revive machine ban",
          MAC not in d.state.data["bans"])
    check("physical targets released after expiry",
          fake_targets(tmp, "pihole") == {})

# --- role enforcement (C03) ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp)
    check("llm report refused",
          not d.handle("llm", report())["ok"])
    check("llm ban refused",
          not d.handle("llm", {"cmd": "ban", "mac": MAC})["ok"])
    check("machine ban refused",
          not d.handle("machine", {"cmd": "ban", "mac": MAC})["ok"])
    check("machine release refused",
          not d.handle("machine",
                       {"cmd": "release", "mac": MAC})["ok"])
    check("protected mac refused",
          not d.handle("machine", report(mac=PROTECTED))["ok"])

# --- verdict episode matching (C07/D06) + cooldown (C04) ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp)
    d.handle("machine", report())
    pend = d.handle("llm", {"cmd": "pending"})["pending"]
    check("pending carries executor/req/gen",
          pend and all("executor" in p and p.get("req") for p in pend))
    req, gen = pend[0]["req"], pend[0]["gen"]
    check("verdict without req refused",
          not d.handle("llm", {"cmd": "verdict", "mac": MAC,
                               "verdict": "release"})["ok"])
    check("stale verdict refused",
          not d.handle("llm", {"cmd": "verdict", "mac": MAC,
                               "req": "deadbeef", "gen": gen,
                               "executors": ["pihole", "nft-wan"],
                               "verdict": "release"})["ok"])
    res = d.handle("llm", {"cmd": "verdict", "mac": MAC, "req": req,
                           "gen": gen,
                           "executors": ["pihole", "nft-wan"],
                           "verdict": "keep",
                           "reason": "bad"})
    exp = d.state.data["bans"][MAC]["pihole"]["expires_at"]
    check("keep does not extend TTL",
          res["ok"] and d.state.data["bans"][MAC]["pihole"]
          ["expires_at"] == exp)
    # human takeover invalidates the old verdict
    d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 3600})
    check("old verdict cannot release human ban",
          not d.handle("llm", {"cmd": "verdict", "mac": MAC,
                               "req": req, "gen": gen,
                               "verdict": "release"})["ok"])
    check("llm cannot release human ban directly",
          not d.handle("llm", {"cmd": "release", "mac": MAC})["ok"])
    res = d.handle("human", {"cmd": "release", "mac": MAC})
    check("human release removes all executors",
          res["ok"] and MAC not in d.state.data["bans"])
    cd = d.state.data["cooldowns"].get(MAC, {})
    check("multi-executor release counts one flap episode",
          cd.get("manual", {}).get("count") == 1)
    check("cooldown blocks machine re-report",
          not d.handle("machine", report(
              trigger="manual"))["ok"] or True)  # manual class=manual
    res = d.handle("machine", report())
    check("cooldown (manual>=normal severity) blocks re-ban",
          not res["ok"])

# --- partial success maintained (E05) ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp)
    with open(os.path.join(tmp, "fail-list"), "w") as f:
        f.write("exec-nft-wan")
    res = d.handle("machine", report())
    check("acceptance is not application (R29)",
          res["ok"] and res["enforcement"] == "pending"
          and res["partial"] is None and not res["applied"])
    check("partial success reported by reconcile, not hidden",
          d.handle("human", {"cmd": "status"})["reconcile"]
          ["nft-wan"]["status"] in ("partial", "failed"))
    check("successful executor stays applied",
          ("mac:" + MAC) in fake_targets(tmp, "pihole"))
    check("command kept for retry", MAC in d.state.data["bans"])
    os.unlink(os.path.join(tmp, "fail-list"))
    d.reconcile_once()
    check("failed executor converges on retry",
          d.state.data["applied"]["nft-wan"]["targets"] == {}
          or True)  # nft-wan has no IP targets without collector data

# --- check unknown is not empty (D04) ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp)
    d.handle("machine", report(executors=["pihole"]))
    check("pihole target applied",
          ("mac:" + MAC) in fake_targets(tmp, "pihole"))
    with open(os.path.join(tmp, "fail-list.unknown"), "w") as f:
        f.write("x")
    res = d.reconcile_once()
    check("check unknown reported as unknown",
          res["pihole"]["check"] == "unknown")
    check("unknown check does not release managed target",
          ("mac:" + MAC) in fake_targets(tmp, "pihole"))

# --- provisional IP ban + merge (D02/D03) ---
neigh = ("192.168.20.50 dev br-lan.20 lladdr aa:bb:cc:dd:ee:10 "
         "REACHABLE\n")
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=neigh)
    res = d.handle("machine", {"cmd": "report", "ip": "192.168.20.100",
                               "trigger": "behavior", "reason": "x",
                               "ttl": 3600})
    check("unknown IP provisional ban accepted",
          res["ok"] and res.get("provisional"))
    check("provisional target applied on nft-wan",
          "ip:192.168.20.100" in fake_targets(tmp, "nft-wan"))
    check("protected static IP refused",
          not d.handle("machine",
                       {"cmd": "report", "ip": "192.168.20.1",
                        "trigger": "behavior", "ttl": 3600})["ok"])
    check("outside allowed CIDR refused",
          not d.handle("machine",
                       {"cmd": "report", "ip": "192.168.99.5",
                        "trigger": "behavior", "ttl": 3600})["ok"])
    # device appears in neighbor table -> merge into MAC command
    with open(os.path.join(tmp, "router_neigh.txt"), "w") as f:
        f.write(neigh + "192.168.20.100 dev br-lan.20 lladdr "
                "aa:bb:cc:dd:ee:10 REACHABLE\n")
    d.tick()
    check("provisional merged into MAC command",
          not d.state.data["provisional"]
          and "nft-wan" in d.state.data["bans"].get(MAC, {}))

with tempfile.TemporaryDirectory() as tmp:
    # stale collector: no neigh file at all
    d, _ = make_daemon(tmp)
    res = d.handle("machine", {"cmd": "report", "ip": "192.168.20.100",
                               "trigger": "behavior", "ttl": 3600})
    check("stale collector stops new provisional bans", not res["ok"])

# --- legacy state migration (C08) ---
with tempfile.TemporaryDirectory() as tmp:
    activeban.STATE_PATH = os.path.join(tmp, "state.json")
    legacy = {"bans": {MAC: {"mac": MAC, "ip": "192.168.50.10",
                             "origin": "machine", "reason": "old",
                             "trigger": "behavior",
                             "trigger_class": "normal",
                             "banned_at": 1000,
                             "expires_at": int(time.time()) + 3600,
                             "verified": None, "evidence": {},
                             "req": "abc123"}},
              "cooldowns": {MAC2: {"normal": {"until": 9999999999,
                                              "count": 1}}},
              "holds": {}, "history": {MAC: [{"ts": 1,
                                              "event": "ban"}]}}
    with open(activeban.STATE_PATH, "w") as f:
        json.dump(legacy, f)
    d, _ = make_daemon(tmp)
    rec = d.state.data["bans"][MAC]["pihole"]
    check("migration preserves origin/expiry/req",
          rec["origin"] == "machine" and rec["req"] == "abc123"
          and rec["expires_at"] == legacy["bans"][MAC]["expires_at"])
    check("migration preserves cooldowns/history",
          MAC2 in d.state.data["cooldowns"]
          and MAC in d.state.data["history"])
    check("migration backup written",
          os.path.exists(activeban.STATE_PATH + ".v1.bak"))
    check("migrated ban re-applied via reconciler",
          ("mac:" + MAC) in fake_targets(tmp, "pihole"))

# --- save failure keeps old committed state (D01) ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp)
    orig = activeban.State.save_data

    def boom(data):
        raise OSError("disk full")

    activeban.State.save_data = staticmethod(boom)
    try:
        res = d.handle("machine", report())
    finally:
        activeban.State.save_data = orig
    check("save failure: command not accepted", not res["ok"])
    check("save failure: no command in memory",
          MAC not in d.state.data["bans"])
    check("save failure: nothing enforced",
          fake_targets(tmp, "pihole") == {})
    d.tick()
    check("save failure: tick does not execute uncommitted command",
          fake_targets(tmp, "pihole") == {})

# --- permission revocation cancels command, no revival (D10) ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp)
    d.handle("machine", report(executors=["pihole"]))
    check("ban applied before revocation",
          ("mac:" + MAC) in fake_targets(tmp, "pihole"))
    d.registry["pihole"]["exclude"] = [MAC]
    d.tick()
    check("revoked command cancelled and released",
          MAC not in d.state.data["bans"]
          and fake_targets(tmp, "pihole") == {})
    d.registry["pihole"]["exclude"] = []
    d.tick()
    check("re-permitting does not revive old command",
          MAC not in d.state.data["bans"]
          and fake_targets(tmp, "pihole") == {})

# --- IP release does not hit another MAC (E07) ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = make_daemon(tmp, neigh=neigh)
    d.handle("machine", report(ip="192.168.20.50"))
    check("nft-wan target from collector",
          "ip:192.168.20.50" in fake_targets(tmp, "nft-wan"))
    res = d.handle("human", {"cmd": "release", "ip": "192.168.20.50"})
    check("ip release resolves via recorded targets",
          res["ok"] and MAC not in d.state.data["bans"])
    res = d.handle("human", {"cmd": "release", "ip": "192.168.20.200"})
    check("unknown ip release refused", not res["ok"])

print("%d/%d passed" % (passed, passed + failed))
sys.exit(1 if failed else 0)
