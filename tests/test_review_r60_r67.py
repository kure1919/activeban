#!/usr/bin/env python3
"""Review R60-R67 regression tests (daemon side).

R60 empty-executor path must not bypass human suppression/HOLD;
R61 cross-MAC prune advances gen; R62 observation save failure does
not record report_id; R65 observation_incomplete is finite without
dropping the LLM-release hold; R66 duplicate/retryable semantics.
"""
import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import activeban

MAC = "AA:BB:CC:DD:EE:20"
MAC2 = "AA:BB:CC:DD:EE:21"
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


# --- R60: empty executor + human cooldown -> alert only, no KEEP ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(executors=["pihole", "nft-wan"]),
             detector_id="drift2alert")
    d.handle("human", {"cmd": "release", "mac": MAC,
                       "executors": ["pihole"]})
    gen_before = rec(d, eid="nft-wan")["gen"]
    expires_before = rec(d, eid="nft-wan")["expires_at"]
    # Decoy report whose permitted executor set is empty: pihole is
    # the only requested executor but policy no longer permits it.
    d.policy["executors"]["pihole"]["enabled"] = False
    d.registry["pihole"]["enabled"] = False
    res = d.handle("machine",
                   report(trigger="decoy", evidence={"p": 22}),
                   detector_id="decoy")
    check("R60 empty executor is warn_only",
          res.get("result") == "warn_only")
    check("R60 no forced KEEP against human suppression",
          not rec(d, eid="nft-wan").get("forced_keep"))
    check("R60 remaining command TTL/gen untouched by correlation",
          rec(d, eid="nft-wan")["expires_at"] == expires_before)
    check("R60 dangerous correlation alerted only",
          MAC in d.state.data.get("correlation_alerts", {}))

# --- R60: HOLD variant ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(executors=["pihole", "nft-wan"]),
             detector_id="drift2alert")
    with d.state.lock:
        cand = d._candidate()
        cand["holds"][MAC] = {"since": int(time.time()),
                              "reason": "test"}
        d._commit(cand)
    d.policy["executors"]["pihole"]["enabled"] = False
    d.registry["pihole"]["enabled"] = False
    res = d.handle("machine",
                   report(trigger="decoy", evidence={"p": 22}),
                   detector_id="decoy")
    check("R60 HOLD: no forced KEEP via empty executor",
          not rec(d, eid="nft-wan").get("forced_keep"))
    check("R60 HOLD: alert recorded",
          MAC in d.state.data.get("correlation_alerts", {}))

# --- R61: other MAC's report prunes this MAC's observation ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, {"observation_total_max": 1})
    d.handle("machine", report(), detector_id="drift2alert")
    gen_before = rec(d)["gen"]
    check("R61 setup observation present",
          len(d.state.data["observations"].get(MAC, [])) == 1)
    d.handle("machine", report(mac=MAC2, evidence={"n": 2}),
             detector_id="drift2alert")
    check("R61 other-MAC prune removed observation",
          not d.state.data["observations"].get(MAC))
    check("R61 incomplete flagged", d._incomplete_effective(
        d.state.data, MAC))
    check("R61 gen advanced for pruned MAC",
          rec(d)["gen"] > gen_before)
    # Old verdict (pre-prune gen) must be refused.
    res = d.handle("llm", {"cmd": "verdict", "mac": MAC,
                           "req": rec(d)["req"], "gen": gen_before,
                           "executors": ["pihole"],
                           "verdict": "release", "reason": "t"})
    check("R61 stale verdict refused", not res["ok"]
          and MAC in d.state.data["bans"])
    # Unchanged MAC: a duplicate report must not churn gen.
    gen_now = rec(d, mac=MAC2)["gen"]
    d.handle("machine", report(mac=MAC2, evidence={"n": 2}),
             detector_id="drift2alert")
    check("R61 duplicate report keeps gen",
          rec(d, mac=MAC2)["gen"] == gen_now)

# --- R62: save failure in observation-only path keeps report_id free
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(executors=["pihole", "nft-wan"]),
             detector_id="drift2alert")
    d.handle("human", {"cmd": "release", "mac": MAC,
                       "executors": ["pihole"]})
    real_save = activeban.State.save_data
    calls = [0]

    def flaky(data):
        calls[0] += 1
        if calls[0] == 1:
            raise OSError("injected save failure")
        return real_save(data)

    activeban.State.save_data = staticmethod(flaky)
    try:
        res = d.handle("machine",
                       report(evidence={"n": 2}, report_id="r62-1"),
                       detector_id="drift2alert")
    finally:
        activeban.State.save_data = real_save
    check("R62 save failure is retryable", not res["ok"]
          and res.get("retryable") is True)
    check("R62 report_id not recorded on save failure",
          d._find_report_id(d.state.data, "drift2alert",
                            "r62-1") is None)
    obs_before = len(d.state.data["observations"].get(MAC, []))
    res = d.handle("machine",
                   report(evidence={"n": 2}, report_id="r62-1"),
                   detector_id="drift2alert")
    check("R62 resend after recovery records observation",
          len(d.state.data["observations"].get(MAC, []))
          == obs_before + 1)
    check("R62 resend is not treated as duplicate",
          not res.get("duplicate"))
    # And a further resend IS a duplicate with original outcome.
    res = d.handle("machine",
                   report(evidence={"n": 2}, report_id="r62-1"),
                   detector_id="drift2alert")
    check("R66 duplicate of refused report keeps original outcome",
          res.get("duplicate") and res.get("original_ok") is False
          and res.get("retryable") is False and not res["ok"])

# --- R65: incomplete dict finite, hold preserved via command flag ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, {"observation_total_max": 1,
                          "observation_incomplete_max": 2})
    macs = ["AA:BB:CC:DD:EE:%02X" % i for i in range(0x30, 0x3A)]
    for i, m in enumerate(macs):
        d.handle("machine", report(mac=m, evidence={"n": i}),
                 detector_id="drift2alert")
    check("R65 incomplete dict within cap",
          len(d.state.data.get("observation_incomplete", {})) <= 2)
    held = [m for m in macs
            if d._verification_hold_reason(rec(d, mac=m))
            == "observations_incomplete"]
    check("R65 pruned MACs keep LLM-release hold", len(held) >= 8)
    # Restart: hold survives via persisted command flags / dict.
    d2 = make_daemon(tmp, {"observation_total_max": 1,
                           "observation_incomplete_max": 2})
    held2 = [m for m in macs
             if d2._verification_hold_reason(rec(d2, mac=m))
             == "observations_incomplete"]
    check("R65 hold survives restart", held2 == held)

print("passed=%d failed=%d" % (passed, failed))
sys.exit(1 if failed else 0)
