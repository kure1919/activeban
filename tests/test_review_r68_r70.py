#!/usr/bin/env python3
"""Review R68-R69 regression tests (daemon side; R70 is install.sh,
covered in drift2alert tests).

R68: after the incomplete flag moves onto an existing command, a
newly added executor command must keep the LLM-release hold, and
the hold must survive disappearance of the original flag holder.
R69: a duplicate observation must not revive past correlation /
forced KEEP into a new episode, nor break through cooldown.
"""
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import activeban

MAC = "AA:BB:CC:DD:EE:40"
passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)


def make_daemon(tmp, extra_policy=None):
    activeban.STATE_PATH = os.path.join(tmp, "state.json")
    activeban.LOG_PATH = os.path.join(tmp, "activeban.log")
    activeban.SPOOL_PATH = os.path.join(tmp, "spool.jsonl")
    activeban.NC_CONF = os.path.join(tmp, "no-nc.json")
    activeban.NOTE_PATH = os.path.join(tmp, "no-note.txt")
    policy = {
        "lang": "en", "cooldown_hours": 24, "flap_threshold": 99,
        "default_ttl_seconds": 21600, "min_ttl_seconds": 60,
        "max_ttl_seconds": 604800, "do_not_block": [],
        "detectors": {"qdetect": "drift2alert", "qsensor": "decoy"},
        "trigger_classes": {"canary": "test", "behavior": "normal",
                            "decoy": "normal", "intel": "high",
                            "manual": "manual"},
        "executors": {
            "pihole": {"enabled": True, "command": "/bin/true"},
            "nft-wan": {"enabled": True, "target_type": "ip",
                        "command": "/bin/true"},
        },
    }
    if extra_policy:
        policy.update(extra_policy)
    return activeban.Daemon(policy)


def report(mac=MAC, trigger="behavior", evidence=None, **kw):
    msg = {"cmd": "report", "mac": mac, "trigger": trigger,
           "reason": "x", "ttl": 3600, "executors": ["pihole"],
           "evidence": evidence or {"n": 1}}
    msg.update(kw)
    return msg


def rec(d, mac=MAC, eid="pihole"):
    return d.state.data["bans"][mac][eid]


def verdict(d, mac, eid):
    r = rec(d, mac, eid)
    return d.handle("llm", {"cmd": "verdict", "mac": mac,
                            "req": r["req"], "gen": r["gen"],
                            "executors": [eid], "verdict": "release",
                            "reason": "test"})


# --- R68: new executor inherits incomplete hold; holder loss safe ---
with tempfile.TemporaryDirectory() as tmp:
    caps = {"observation_total_max": 1,
            "observation_incomplete_max": 1}
    d = make_daemon(tmp, caps)
    macs = [MAC, "AA:BB:CC:DD:EE:41", "AA:BB:CC:DD:EE:42"]
    for i, m in enumerate(macs):
        d.handle("machine", report(mac=m, evidence={"n": i}),
                 detector_id="drift2alert")
    check("R68 incomplete effective for first MAC",
          d._incomplete_effective(d.state.data, MAC))
    check("R68 existing command held",
          d._verification_hold_reason(rec(d))
          == "observations_incomplete")
    # Add a second executor command for the same MAC.
    d.handle("machine", report(evidence={"n": 99},
                               executors=["nft-wan"]),
             detector_id="drift2alert")
    check("R68 new executor command held",
          d._verification_hold_reason(rec(d, eid="nft-wan"))
          == "observations_incomplete")
    res = verdict(d, MAC, "nft-wan")
    check("R68 LLM release of new executor refused",
          not res["ok"] and "nft-wan" in d.state.data["bans"][MAC])
    # Original flag holder disappears (human partial release);
    # remaining command keeps the hold. Human release itself works.
    res = d.handle("human", {"cmd": "release", "mac": MAC,
                             "executors": ["pihole"]})
    check("R68 human release not blocked", res["ok"])
    check("R68 hold survives holder disappearance",
          d._verification_hold_reason(rec(d, eid="nft-wan"))
          == "observations_incomplete")
    # Restart: same result.
    d2 = make_daemon(tmp, caps)
    check("R68 hold survives restart",
          d2._verification_hold_reason(rec(d2, eid="nft-wan"))
          == "observations_incomplete")

# --- R69: duplicate observation does not revive correlation ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(trigger="decoy", evidence={"p": 22}),
             detector_id="decoy")
    d.handle("machine", report(evidence={"n": 1}),
             detector_id="drift2alert")
    check("R69 correlation forced keep in first episode",
          bool(rec(d).get("forced_keep")))
    # Expire the episode.
    for r in d.state.data["bans"][MAC].values():
        r["expires_at"] = int(time.time()) - 1
    d.tick()
    check("R69 episode expired", MAC not in d.state.data["bans"])
    # Review reproduction: observations still eligible at re-report.
    for o in d.state.data["observations"][MAC]:
        o["eligible"] = True
    # Same material again: duplicate observation, new ban, but no
    # revived forced KEEP.
    res = d.handle("machine", report(evidence={"n": 1}),
                   detector_id="drift2alert")
    check("R69 duplicate report still bans", res["ok"])
    check("R69 no revived forced keep",
          not rec(d).get("forced_keep"))
    check("R69 observation count unchanged",
          len(d.state.data["observations"][MAC]) == 2)

# --- R69: duplicate does not break through LLM cooldown ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(evidence={"n": 1}),
             detector_id="drift2alert")
    res = verdict(d, MAC, "pihole")
    check("R69 setup LLM release ok", res["ok"])
    # Eligible observations from both detectors already on record
    # (e.g. recorded via warn-only path) under the LLM cooldown.
    now = int(time.time())
    d.state.data["observations"][MAC] = [
        {"id": "obs-a", "ts": now, "detector_id": "decoy",
         "trigger": "decoy", "trigger_class": "normal",
         "reason": "x", "evidence": {"p": 22}, "eligible": True},
        {"id": "obs-b", "ts": now, "detector_id": "drift2alert",
         "trigger": "behavior", "trigger_class": "normal",
         "reason": "x", "evidence": {"n": 2}, "eligible": True}]
    # Duplicate decoy material: stale correlation must not break
    # the LLM cooldown.
    res = d.handle("machine",
                   report(trigger="decoy", evidence={"p": 22}),
                   detector_id="decoy")
    check("R69 duplicate does not break cooldown",
          not res["ok"] and MAC not in d.state.data["bans"])

print("passed=%d failed=%d" % (passed, failed))
sys.exit(1 if failed else 0)
