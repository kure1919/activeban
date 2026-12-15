#!/usr/bin/env python3
"""Multi-sensor correlation: observations, forced KEEP, human priority.

Covers the code-verifiable parts of acceptance T01-T18 from the decoy
sensor design sheet (2026-12-12): correlation at REPORT time, monotonic
forced KEEP per machine ban episode, human judgement never overridden,
correlation breakthrough only over LLM-release cooldown, released
observations losing correlation eligibility, duplicate resend handling,
observation caps, and restart persistence.
"""
import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import activeban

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


def make_daemon(tmp, extra_policy=None):
    activeban.STATE_PATH = os.path.join(tmp, "state.json")
    activeban.LOG_PATH = os.path.join(tmp, "activeban.log")
    activeban.SPOOL_PATH = os.path.join(tmp, "spool.jsonl")
    activeban.NC_CONF = os.path.join(tmp, "no-nc.json")
    activeban.NOTE_PATH = os.path.join(tmp, "no-note.txt")
    policy = {
        "lang": "en", "cooldown_hours": 24, "flap_threshold": 99,
        "default_ttl_seconds": 21600, "min_ttl_seconds": 60,
        "max_ttl_seconds": 604800, "do_not_block": [PROTECTED],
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


def report(mac=MAC, trigger="behavior", reason="dns anomaly",
           evidence=None, **kw):
    msg = {"cmd": "report", "mac": mac, "trigger": trigger,
           "reason": reason, "ttl": 3600, "executors": ["pihole"],
           "evidence": evidence or {"n": 1}}
    msg.update(kw)
    return msg


def decoy(mac=MAC, **kw):
    return report(mac=mac, trigger="decoy", reason="decoy contact",
                  evidence={"destination_ports": [22]}, **kw)


def rec(d, mac=MAC, eid="pihole"):
    return d.state.data["bans"][mac][eid]


def obs(d, mac=MAC):
    return d.state.data.get("observations", {}).get(mac, [])


def verdict(d, mac, verdict, eid="pihole"):
    r = rec(d, mac, eid)
    return d.handle("llm", {"cmd": "verdict", "mac": mac,
                            "req": r["req"], "gen": r["gen"],
                            "executors": [eid], "verdict": verdict,
                            "reason": "test"})


# --- correlation both orders + forced KEEP blocks LLM release ---
for first, second in (("drift2alert", "decoy"), ("decoy", "drift2alert")):
    with tempfile.TemporaryDirectory() as tmp:
        d = make_daemon(tmp)
        m1 = report() if first == "drift2alert" else decoy()
        m2 = decoy() if second == "decoy" else report()
        r1 = d.handle("machine", m1, detector_id=first)
        check("single detector: no forced keep",
              r1["ok"] and not rec(d).get("forced_keep"))
        r2 = d.handle("machine", m2, detector_id=second)
        check("correlation %s->%s forced keep" % (first, second),
              r2["ok"] and r2.get("forced_keep")
              and rec(d).get("forced_keep", {}).get("detectors")
              == ["decoy", "drift2alert"])
        res = verdict(d, MAC, "release")
        check("LLM release refused under forced keep",
              not res["ok"] and MAC in d.state.data["bans"])
        res = verdict(d, MAC, "keep")
        check("LLM keep still accepted", res["ok"])
        # T04: human release works under forced keep
        res = d.handle("human", {"cmd": "release", "mac": MAC})
        check("T04 human release under forced keep",
              res["ok"] and MAC not in d.state.data["bans"])
        check("released observations ineligible",
              obs(d) and all(not o["eligible"] for o in obs(d)))
        # T01/T05: old observations alone do not revive correlation;
        # a fresh single-detector report during human cooldown is refused
        res = d.handle("machine", decoy(), detector_id="decoy")
        check("T01/T02 human cooldown not broken by old correlation",
              not res["ok"] and MAC not in d.state.data["bans"])

# --- same detector repeats do not correlate; test class excluded ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(evidence={"n": 1}),
             detector_id="drift2alert")
    d.handle("machine", report(evidence={"n": 2}),
             detector_id="drift2alert")
    check("same detector twice: no correlation",
          not rec(d).get("forced_keep"))
    d.handle("machine", report(trigger="canary", evidence={"n": 3}),
             detector_id="decoy")
    check("canary/test excluded from correlation",
          not rec(d).get("forced_keep"))
    check("observations recorded per MAC, not per executor",
          len(obs(d)) == 3)

# --- cooldown breakthrough only over LLM-release cooldown (T06) ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(), detector_id="drift2alert")
    res = verdict(d, MAC, "release")
    check("LLM release sets cooldown", res["ok"])
    # single detector during LLM cooldown: refused, observation kept
    res = d.handle("machine", report(evidence={"n": 2}),
                   detector_id="drift2alert")
    check("single detector refused by LLM cooldown",
          not res["ok"] and MAC not in d.state.data["bans"])
    check("refused observation recorded",
          any(o["accepted"] == "refuse_cooldown" for o in obs(d)))
    # second detector within window: correlation breaks through
    res = d.handle("machine", decoy(), detector_id="decoy")
    check("T06 correlation breaks LLM cooldown",
          res["ok"] and MAC in d.state.data["bans"]
          and rec(d).get("forced_keep"))

# --- human cooldown: correlation alert only, no ban (T02) ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(), detector_id="drift2alert")
    d.handle("human", {"cmd": "release", "mac": MAC})
    d.handle("machine", report(evidence={"n": 2}),
             detector_id="drift2alert")
    res = d.handle("machine", decoy(), detector_id="decoy")
    check("T02 human cooldown: correlation does not ban",
          not res["ok"] and MAC not in d.state.data["bans"])
    check("T02 alert recorded",
          MAC in d.state.data.get("correlation_alerts", {}))

# --- human ban unchanged by correlation (T03) ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 7200,
                       "executors": ["pihole"]})
    expires = rec(d)["expires_at"]
    d.handle("machine", report(), detector_id="drift2alert")
    res = d.handle("machine", decoy(), detector_id="decoy")
    check("T03 human ban content/TTL unchanged, no forced keep",
          rec(d)["origin"] == "human"
          and rec(d)["expires_at"] == expires
          and not rec(d).get("forced_keep"))

# --- HOLD: alert only (T08) ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, {"flap_threshold": 1})
    d.handle("machine", report(), detector_id="drift2alert")
    verdict(d, MAC, "release")  # count 1 -> hold
    check("hold set", MAC in d.state.data["holds"])
    d.handle("machine", report(evidence={"n": 2}),
             detector_id="drift2alert")
    res = d.handle("machine", decoy(), detector_id="decoy")
    check("T08 hold not broken by correlation",
          not res["ok"] and MAC not in d.state.data["bans"])

# --- protected: observation recorded, never banned ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    res = d.handle("machine", report(mac=PROTECTED),
                   detector_id="drift2alert")
    check("protected refused", not res["ok"])
    check("protected observation recorded",
          len(obs(d, PROTECTED)) == 1
          and obs(d, PROTECTED)[0]["accepted"] == "refuse_protected")

# --- partial executor release keeps other forced keep (T10) ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(executors=["pihole", "nft-wan"]),
             detector_id="drift2alert")
    d.handle("machine", decoy(executors=["pihole", "nft-wan"]),
             detector_id="decoy")
    check("both executors forced keep",
          rec(d, MAC, "pihole").get("forced_keep")
          and rec(d, MAC, "nft-wan").get("forced_keep"))
    d.handle("human", {"cmd": "release", "mac": MAC,
                       "executors": ["pihole"]})
    check("T10 other executor forced keep survives partial release",
          rec(d, MAC, "nft-wan").get("forced_keep"))
    check("T10 shared observations stay eligible while referenced",
          any(o["eligible"] for o in obs(d)))

# --- window boundary: old observation outside window no correlation ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(), detector_id="drift2alert")
    # age the observation beyond the 60min window
    for o in d.state.data["observations"][MAC]:
        o["ts"] -= 3601
    d.handle("machine", decoy(), detector_id="decoy")
    check("window boundary: no correlation from stale observation",
          not rec(d).get("forced_keep"))
    # T09: forced keep survives window passage once established
    d.handle("machine", report(evidence={"n": 5}),
             detector_id="drift2alert")
    check("correlation established again", rec(d).get("forced_keep"))
    for o in d.state.data["observations"][MAC]:
        o["ts"] -= 7200
    d.tick()
    check("T09 forced keep survives window passage",
          rec(d).get("forced_keep"))

# --- duplicate report_id resend: no TTL/gen/observation update (T13) ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", decoy(report_id="evt-1"), detector_id="decoy")
    expires, gen, nobs = rec(d)["expires_at"], rec(d)["gen"], len(obs(d))
    res = d.handle("machine", decoy(report_id="evt-1", ttl=21600),
                   detector_id="decoy")
    check("T13 duplicate report_id ignored",
          res.get("duplicate") and rec(d)["expires_at"] == expires
          and rec(d)["gen"] == gen and len(obs(d)) == nobs)

# --- observation caps + incomplete hold (T14) ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, {"observation_per_mac_max": 3})
    for i in range(6):
        d.handle("machine", report(evidence={"n": i}),
                 detector_id="drift2alert")
    check("per-MAC observation cap", len(obs(d)) <= 3)
    check("incomplete recorded on cap overflow",
          MAC in d.state.data.get("observation_incomplete", {}))
    pend = d.handle("llm", {"cmd": "pending"})["pending"]
    check("incomplete holds LLM verification",
          pend and pend[0]["verification_hold"]
          == "observations_incomplete")

# --- restart persistence (T15) ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(), detector_id="drift2alert")
    d.handle("machine", decoy(), detector_id="decoy")
    d2 = make_daemon(tmp)
    check("T15 forced keep + observations survive restart",
          rec(d2).get("forced_keep") and len(obs(d2)) == 2)
    res = verdict(d2, MAC, "release")
    check("T15 LLM release still refused after restart", not res["ok"])

# --- TTL expiry removes forced keep with command ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(ttl=60), detector_id="drift2alert")
    d.handle("machine", decoy(ttl=60), detector_id="decoy")
    check("forced keep before TTL", rec(d).get("forced_keep"))
    rec(d)["expires_at"] = int(time.time()) - 1
    # persist the aged expiry, then tick
    activeban.State.save_data(d.state.data)
    d.tick()
    check("TTL expiry removes ban + forced keep",
          MAC not in d.state.data["bans"])
    check("TTL-expired observations ineligible",
          all(not o["eligible"] for o in obs(d)))

# --- pending carries observations for integrated LLM judgement ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(), detector_id="drift2alert")
    pend = d.handle("llm", {"cmd": "pending"})["pending"]
    check("pending includes observations",
          pend and len(pend[0].get("observations", [])) == 1)
    status = d.handle("human", {"cmd": "status"})
    check("status includes observations",
          MAC in status.get("observations", {}))

print("%d/%d passed" % (passed, passed + failed))
sys.exit(1 if failed else 0)
