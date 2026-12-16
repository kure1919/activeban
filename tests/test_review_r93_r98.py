#!/usr/bin/env python3
"""R93-R98: trigger_classes warnings, MAC-unit flap, provisional verdict.
(R93 is documentation; R94 lives in the Pi-hole executor tests.)"""
import copy
import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import activeban

MAC = "AA:BB:CC:DD:EE:10"
passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)


def make_daemon(tmp, extra=None):
    activeban.STATE_PATH = os.path.join(tmp, "state.json")
    activeban.LOG_PATH = os.path.join(tmp, "activeban.log")
    activeban.SPOOL_PATH = os.path.join(tmp, "spool.jsonl")
    activeban.NC_CONF = os.path.join(tmp, "no-nc.json")
    activeban.NOTE_PATH = os.path.join(tmp, "no-note.txt")
    neigh = os.path.join(tmp, "neigh.txt")
    with open(neigh, "w") as f:
        f.write("192.168.200.50 dev br-lan.200 lladdr "
                "aa:bb:cc:dd:ee:50 REACHABLE\n")
    policy = {
        "lang": "en", "cooldown_hours": 24, "flap_threshold": 2,
        "default_ttl_seconds": 21600, "min_ttl_seconds": 60,
        "max_ttl_seconds": 604800, "do_not_block": [],
        "detectors": {"qdetect": "test-detector"},
        "trigger_classes": {"canary": "test", "behavior": "normal",
                            "intel": "high", "manual": "manual"},
        "executors": {
            "pihole": {"enabled": True, "command": "/bin/true",
                       "release_unowned": True},
            "nft-wan": {"enabled": True, "target_type": "ip",
                        "command": "/bin/true",
                        "release_unowned": True},
        },
        "collector": {
            "neigh_path": neigh,
            "interfaces": {"br-lan.200": ["192.168.200.0/24"]},
            "freshness_seconds": 900,
            "allowed_cidrs": ["192.168.200.0/24"],
            "static_protected_ips": ["192.168.200.1"],
        },
    }
    if extra:
        policy.update(extra)
    return activeban.Daemon(policy)


def log_text(tmp):
    try:
        return open(os.path.join(tmp, "activeban.log")).read()
    except OSError:
        return ""


def report_ip(d, ip="192.168.200.100", **kw):
    msg = {"cmd": "report", "ip": ip, "trigger": "behavior",
           "reason": "x", "ttl": 3600}
    msg.update(kw)
    return d.handle("machine", msg, detector_id="test-detector")


def prov_rec(d):
    return next(iter(d.state.data["provisional"].values()))


def verdict_msg(rec, verdict="release", **kw):
    msg = {"cmd": "verdict", "provisional_id": rec["id"],
           "req": rec["req"], "gen": rec["gen"],
           "executors": [rec["executor"]], "verdict": verdict,
           "reason": "llm"}
    msg.update(kw)
    return msg


# --- R97 ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, {"trigger_classes": {
        "intel": "hihg", "behavior": "normal", "canary": "test"}})
    check("R97 bad class normalized to normal",
          d.trigger_classes["intel"] == "normal")
    check("R97 startup warning logged",
          "trigger_classes_config_warning" in log_text(tmp))
    check("R97 valid class preserved",
          d.trigger_classes["canary"] == "test")
    res = d.handle("machine", {"cmd": "report", "mac": MAC,
                               "trigger": "intel", "ttl": 3600},
                   detector_id="test-detector")
    check("R97 bad class ban uses normal",
          res["ok"] and all(
              r["trigger_class"] == "normal"
              for r in d.state.data["bans"][MAC].values()))
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, {"trigger_classes": ["high"]})
    check("R97 non-dict config does not stop daemon",
          d.trigger_classes == {}
          and "trigger_classes_config_warning" in log_text(tmp))
    res = report_ip(d, trigger="mystery")
    check("R97 unregistered trigger normal + provisional accepted",
          res["ok"] and prov_rec(d)["trigger_class"] == "normal")
    check("R97 unregistered warning logged",
          "trigger_unregistered_warning" in log_text(tmp))
    for bad in (["x"], {"x": 1}, 42, None):
        res = d.handle("machine", {"cmd": "report", "mac": MAC,
                                   "trigger": bad, "ttl": 3600},
                       detector_id="test-detector")
        check("R97 bad trigger type rejected %r" % (bad,),
              not res["ok"])
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    res = d.handle("machine", {"cmd": "report", "mac": MAC,
                               "trigger": "intel", "ttl": 3600},
                   detector_id="test-detector")
    check("R97 high preserved",
          res["ok"] and all(
              r["trigger_class"] == "high"
              for r in d.state.data["bans"][MAC].values()))

# --- R96 ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)

    def cooldown_data():
        return {"bans": {}, "provisional": {}, "cooldowns": {},
                "holds": {}}

    def rec(tclass, req):
        return {"trigger_class": tclass, "req": req, "device": {}}

    data = cooldown_data()
    d._apply_cooldown(data, MAC, {"pihole": rec("normal", "r1")}, "llm")
    check("R96 one normal release no hold", MAC not in data["holds"])
    d._apply_cooldown(data, MAC, {"pihole": rec("high", "r2")}, "llm")
    check("R96 normal+high reaches MAC threshold",
          MAC in data["holds"])
    data = cooldown_data()
    data["bans"][MAC] = {"nft-wan": rec("normal", "r1")}
    d._apply_cooldown(data, MAC, {"pihole": rec("normal", "r1")}, "llm")
    d._apply_cooldown(data, MAC, {"nft-wan": rec("normal", "r1")}, "llm")
    check("R96 same req multi-executor counted once",
          MAC not in data["holds"]
          and data["cooldowns"][MAC]["normal"]["count"] == 1)
    data = cooldown_data()
    data["bans"][MAC] = {"nft-wan": rec("high", "r1")}
    d._apply_cooldown(data, MAC, {"pihole": rec("normal", "r1")}, "llm")
    d._apply_cooldown(data, MAC, {"nft-wan": rec("high", "r1")}, "llm")
    check("R96 same req across classes counted once",
          MAC not in data["holds"])
    data = cooldown_data()
    d._apply_cooldown(data, MAC, {"pihole": rec("test", "r1")}, "llm")
    d._apply_cooldown(data, MAC, {"pihole": rec("normal", "r2")}, "llm")
    check("R96 test not counted", MAC not in data["holds"])

# --- R98 keep / release / strict matching ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    res = report_ip(d)
    check("R98 provisional accepted", res["ok"] and res["provisional"])
    rec = prov_rec(d)
    pend = d.handle("llm", {"cmd": "pending"})["pending"]
    check("R98 provisional in pending distinguished",
          len(pend) == 1 and pend[0]["provisional_id"] == rec["id"]
          and pend[0]["identity_unresolved"] and pend[0]["mac"] is None
          and pend[0]["history"] == [] and pend[0]["observations"] == [])
    exp = rec["expires_at"]
    res = d.handle("llm", verdict_msg(rec, "keep"))
    check("R98 keep ok, TTL not extended",
          res["ok"] and prov_rec(d)["expires_at"] == exp
          and prov_rec(d)["verified"] is not None)
    check("R98 kept provisional leaves pending",
          d.handle("llm", {"cmd": "pending"})["pending"] == [])
    # new material re-queues with new gen; old verdict rejected
    old = copy.deepcopy(prov_rec(d))
    report_ip(d, reason="new material")
    rec = prov_rec(d)
    check("R98 new material bumps gen and clears verified",
          rec["gen"] == old["gen"] + 1 and rec["verified"] is None)
    check("R98 old gen verdict rejected",
          not d.handle("llm", verdict_msg(old))["ok"]
          and d.state.data["provisional"])
    for name, kw in (("bad id", {"provisional_id": "nope"}),
                     ("bad req", {"req": "nope"}),
                     ("bad gen", {"gen": rec["gen"] + 9}),
                     ("bad executor", {"executors": ["pihole"]}),
                     ("mac fallback", {"mac": MAC})):
        check("R98 %s rejected" % name,
              not d.handle("llm", verdict_msg(rec, **kw))["ok"]
              and d.state.data["provisional"])
    check("R98 direct llm release still refused (R34)",
          not d.handle("llm", {"cmd": "release",
                               "ip": "192.168.200.100"})["ok"])
    res = d.handle("llm", verdict_msg(rec))
    check("R98 release removes provisional only",
          res["ok"] and not d.state.data["provisional"])
    check("R98 no cooldown/flap/hold created",
          not d.state.data["cooldowns"] and not d.state.data["holds"])
    check("R98 re-report after release accepted",
          report_ip(d)["ok"] and d.state.data["provisional"])

# --- R98 human / expired / holds ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    res = d.handle("human", {"cmd": "ban", "ip": "192.168.200.100",
                             "ttl": 3600, "reason": "h"})
    check("R98 human provisional setup", res["ok"])
    rec = prov_rec(d)
    check("R98 human provisional verdict rejected",
          not d.handle("llm", verdict_msg(rec))["ok"]
          and d.state.data["provisional"])
    check("R98 human provisional not in pending",
          d.handle("llm", {"cmd": "pending"})["pending"] == [])
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    report_ip(d)
    rec = prov_rec(d)
    data = d._candidate()
    data["provisional"][rec["id"]]["expires_at"] = int(time.time()) - 1
    d._commit(data)
    check("R98 expired verdict rejected",
          not d.handle("llm", verdict_msg(rec))["ok"])
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    report_ip(d)
    rec = prov_rec(d)
    data = d._candidate()
    data["provisional"][rec["id"]]["reports_truncated"] = True
    d._commit(data)
    res = d.handle("llm", verdict_msg(prov_rec(d)))
    check("R98 truncated reports held",
          not res["ok"] and res.get("verification_hold")
          == "reports_truncated" and d.state.data["provisional"])
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", {"cmd": "report", "ip": "192.168.200.100",
                         "trigger": "behavior", "ttl": 3600},
             detector_id="unregistered-detector")
    rec = prov_rec(d)
    res = d.handle("llm", verdict_msg(rec))
    check("R98 unknown detector held",
          not res["ok"] and res.get("verification_hold")
          == "unknown_detector" and d.state.data["provisional"])

# --- R98 other Desired same IP survives; save failure ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    report_ip(d)
    rec = prov_rec(d)
    data = d._candidate()
    data["bans"][MAC] = {"nft-wan": {
        "mac": MAC, "executor": "nft-wan", "ip": "192.168.200.100",
        "origin": "machine", "reason": "x", "trigger": "behavior",
        "trigger_class": "normal", "banned_at": int(time.time()),
        "expires_at": int(time.time()) + 3600, "verified": None,
        "evidence": {}, "reports": [], "reports_truncated": False,
        "req": "otherreq", "gen": 1,
        "targets": [{"type": "ip", "value": "192.168.200.100"}]}}
    d._commit(data)
    res = d.handle("llm", verdict_msg(rec))
    check("R98 release leaves other Desired for same IP",
          res["ok"] and not d.state.data["provisional"]
          and MAC in d.state.data["bans"])
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    report_ip(d)
    rec = prov_rec(d)
    orig = activeban.State.save_data

    def boom(candidate):
        raise OSError("injected")

    activeban.State.save_data = staticmethod(boom)
    try:
        res = d.handle("llm", verdict_msg(rec))
    finally:
        activeban.State.save_data = orig
    check("R98 save failure not accepted, provisional kept",
          not res["ok"] and d.state.data["provisional"])

# --- R98 merge: old verdict dead, normal verdict works ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    report_ip(d)
    rec = copy.deepcopy(prov_rec(d))
    with open(os.path.join(tmp, "neigh.txt"), "w") as f:
        f.write("192.168.200.100 dev br-lan.200 lladdr "
                "aa:bb:cc:dd:ee:10 REACHABLE\n")
    d.tick()
    check("R98 merge setup", not d.state.data["provisional"]
          and "nft-wan" in d.state.data["bans"].get(MAC, {}))
    check("R98 pre-merge verdict rejected after merge",
          not d.handle("llm", verdict_msg(rec))["ok"]
          and MAC in d.state.data["bans"])
    merged = d.state.data["bans"][MAC]["nft-wan"]
    res = d.handle("llm", {"cmd": "verdict", "mac": MAC,
                           "req": merged["req"], "gen": merged["gen"],
                           "executors": ["nft-wan"],
                           "verdict": "keep", "reason": "ok"})
    check("R98 merged ban verifiable as normal", res["ok"])

# --- R97 followup: non-string class values must not stop startup ---
for bad in ([], {}, None, 42, True, "hihg"):
    with tempfile.TemporaryDirectory() as tmp:
        d = make_daemon(tmp, {"trigger_classes": {
            "intel": bad, "canary": "test"}})
        check("R97 bad class type %r -> warning + normal" % (bad,),
              d.trigger_classes["intel"] == "normal"
              and d.trigger_classes["canary"] == "test"
              and "trigger_classes_config_warning" in log_text(tmp))

# --- R98 followup: gen must be a strict positive int (both paths) ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    report_ip(d)
    rec = prov_rec(d)
    for bad in (True, 1.9, float(rec["gen"]), str(rec["gen"]), None,
                [rec["gen"]], {"gen": rec["gen"]}, 0, -1,
                rec["gen"] + 1):
        check("R98 provisional bad gen %r rejected" % (bad,),
              not d.handle("llm", verdict_msg(rec, gen=bad))["ok"]
              and d.state.data["provisional"]
              and prov_rec(d)["verified"] is None)
    check("R98 provisional exact int gen accepted",
          d.handle("llm", verdict_msg(rec, "keep"))["ok"])
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", {"cmd": "report", "mac": MAC,
                         "trigger": "behavior", "ttl": 3600},
             detector_id="test-detector")
    rec = d.state.data["bans"][MAC]["pihole"]
    base = {"cmd": "verdict", "mac": MAC, "req": rec["req"],
            "executors": ["pihole"], "verdict": "release",
            "reason": "llm"}
    for bad in (True, 1.9, float(rec["gen"]), str(rec["gen"]), None,
                [rec["gen"]], {"gen": rec["gen"]}, 0, -1,
                rec["gen"] + 1):
        check("R98 normal bad gen %r rejected" % (bad,),
              not d.handle("llm", dict(base, gen=bad))["ok"]
              and MAC in d.state.data["bans"])
    check("R98 normal exact int gen accepted",
          d.handle("llm", dict(base, gen=rec["gen"],
                                verdict="keep"))["ok"])

print("passed %d failed %d" % (passed, failed))
sys.exit(1 if failed else 0)
