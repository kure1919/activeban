#!/usr/bin/env python3
"""Review R47-R59 regression tests (daemon side).

R47 human cooldown not overwritten by LLM release; R48 observation
material advances gen on all machine commands; R49 correlation
forced KEEP reaches pre-existing other-executor commands; R50 LLM
release ineligibility covers the whole evaluated observation set;
R51 unresolved notification on provisional refusal; R52 finite
observation metadata; R59 report_id resend registry.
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
passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)


def make_daemon(tmp, extra_policy=None, executors=None):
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
        "executors": executors or {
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


def verdict(d, mac, verdict, eid="pihole", gen=None, req=None):
    r = rec(d, mac, eid)
    return d.handle("llm", {"cmd": "verdict", "mac": mac,
                            "req": req or r["req"],
                            "gen": r["gen"] if gen is None else gen,
                            "executors": [eid], "verdict": verdict,
                            "reason": "test"})


# --- R47: human partial release, then LLM release of the rest ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(executors=["pihole", "nft-wan"]),
             detector_id="drift2alert")
    d.handle("human", {"cmd": "release", "mac": MAC,
                       "executors": ["pihole"]})
    res = verdict(d, MAC, "release", eid="nft-wan")
    check("R47 setup: LLM releases remaining executor", res["ok"])
    cd = d.state.data["cooldowns"][MAC]["normal"]
    check("R47 human_until survives LLM release",
          cd.get("human_until", 0) > time.time()
          and d._cooldown_suppression(cd) == "human")
    # Fresh observations from both detectors correlate, but must
    # not break the human suppression or re-ban either executor.
    d.handle("machine", report(evidence={"n": 2}),
             detector_id="drift2alert")
    res = d.handle("machine", decoy(), detector_id="decoy")
    check("R47 correlation does not re-ban after human release",
          not res["ok"] and MAC not in d.state.data["bans"])
    check("R47 alert only against human judgement",
          MAC in d.state.data.get("correlation_alerts", {}))
    # Restart: suppression origin survives.
    d2 = make_daemon(tmp)
    cd2 = d2.state.data["cooldowns"][MAC]["normal"]
    check("R47 human suppression survives restart",
          d2._cooldown_suppression(cd2) == "human")
    # After human suppression truly expires, policy applies again.
    with d2.state.lock:
        cand = d2._candidate()
        for r in cand["cooldowns"][MAC].values():
            r["until"] = int(time.time()) - 1
            r["human_until"] = int(time.time()) - 1
        d2._commit(cand)
    res = d2.handle("machine", report(evidence={"n": 3}),
                    detector_id="drift2alert")
    check("R47 expired human suppression allows new report",
          res["ok"] and MAC in d2.state.data["bans"])

# --- R47: different severities ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(trigger="intel",
                               executors=["pihole", "nft-wan"]),
             detector_id="drift2alert")
    d.handle("human", {"cmd": "release", "mac": MAC,
                       "executors": ["pihole"]})
    verdict(d, MAC, "release", eid="nft-wan")
    # A normal-severity correlation is still under the human
    # high-severity suppression.
    d.handle("machine", report(evidence={"n": 2}),
             detector_id="drift2alert")
    res = d.handle("machine", decoy(), detector_id="decoy")
    check("R47 human high suppression blocks normal correlation",
          not res["ok"] and MAC not in d.state.data["bans"])

# --- R48: other-executor observation advances gen; stale verdict ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(executors=["pihole"]),
             detector_id="drift2alert")
    gen0, req0 = rec(d)["gen"], rec(d)["req"]
    d.handle("machine", report(evidence={"n": 2},
                               executors=["nft-wan"]),
             detector_id="drift2alert")
    check("R48 other-executor observation advances pihole gen",
          rec(d)["gen"] > gen0)
    res = verdict(d, MAC, "release", gen=gen0, req=req0)
    check("R48 stale RELEASE refused after observation change",
          not res["ok"] and MAC in d.state.data["bans"])

# --- R48: refused-but-valid observation advances gen ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(), detector_id="drift2alert")
    gen0 = rec(d)["gen"]
    # Protected/warn path is hard to reach with a live ban; use a
    # hold-free refused path via observation-only recording through
    # a second MAC ban + cooldown on the same MAC is not possible,
    # so exercise _record_observation_only directly (the refuse
    # paths all funnel through it).
    with d.state.lock:
        d._record_observation_only(
            MAC, {"ts": int(time.time()), "detector_id": "decoy",
                  "trigger": "decoy", "trigger_class": "normal",
                  "reason": "refused", "evidence": {"p": 22},
                  "ip": None, "eligible": True},
            "refuse_cooldown")
    check("R48 refused observation advances gen",
          rec(d)["gen"] > gen0)
    # Duplicate material does not advance gen again.
    gen1 = rec(d)["gen"]
    with d.state.lock:
        d._record_observation_only(
            MAC, {"ts": int(time.time()), "detector_id": "decoy",
                  "trigger": "decoy", "trigger_class": "normal",
                  "reason": "refused", "evidence": {"p": 22},
                  "ip": None, "eligible": True},
            "refuse_cooldown")
    check("R48 duplicate observation keeps gen",
          rec(d)["gen"] == gen1)

# --- R49: correlation reaches pre-existing other executor ---
for order in ("dns-first", "decoy-first"):
    with tempfile.TemporaryDirectory() as tmp:
        d = make_daemon(tmp)
        if order == "dns-first":
            d.handle("machine", report(executors=["pihole"]),
                     detector_id="drift2alert")
            d.handle("machine", decoy(executors=["nft-wan"]),
                     detector_id="decoy")
        else:
            d.handle("machine", decoy(executors=["nft-wan"]),
                     detector_id="decoy")
            d.handle("machine", report(executors=["pihole"]),
                     detector_id="drift2alert")
        check("R49 %s: both executors forced keep" % order,
              rec(d, MAC, "pihole").get("forced_keep")
              and rec(d, MAC, "nft-wan").get("forced_keep"))
        res = verdict(d, MAC, "release", eid="pihole")
        check("R49 %s: LLM release refused on old executor" % order,
              not res["ok"])

# --- R50: cooldown-refused observation evaluated, then ineligible ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(), detector_id="drift2alert")
    verdict(d, MAC, "release")  # LLM cooldown
    d.handle("machine", report(evidence={"n": 2}),
             detector_id="drift2alert")  # refused, recorded
    # Correlation breaks the LLM cooldown and re-bans.
    res = d.handle("machine", decoy(), detector_id="decoy")
    check("R50 setup: correlation re-ban", res["ok"])
    check("R50 evaluated set includes refused observation",
          len(rec(d)["observation_ids"]) == len(
              [o for o in obs(d) if o["eligible"]]))
    # Human release is not the LLM path; use a fresh episode where
    # LLM releases and every evaluated observation must retire.
    d.handle("human", {"cmd": "release", "mac": MAC})
    check("R50 human full release retires observations",
          all(not o["eligible"] for o in obs(d)))

with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    # Observation recorded while no ban exists (cooldown), then a
    # later single-detector ban after cooldown expiry: the old
    # observation is part of the evaluated set.
    d.handle("machine", report(), detector_id="drift2alert")
    verdict(d, MAC, "release")
    d.handle("machine", report(evidence={"n": 2}),
             detector_id="drift2alert")
    with d.state.lock:
        cand = d._candidate()
        for r in cand["cooldowns"][MAC].values():
            r["until"] = int(time.time()) - 1
        d._commit(cand)
    d.handle("machine", report(evidence={"n": 3}),
             detector_id="drift2alert")
    res = verdict(d, MAC, "release")
    check("R50 LLM release ok", res["ok"])
    check("R50 no evaluated observation stays eligible",
          all(not o["eligible"] for o in obs(d)))
    # And it cannot revive correlation on its own.
    res = d.handle("machine", decoy(), detector_id="decoy")
    check("R50 retired observations do not revive correlation",
          not res["ok"] and MAC not in d.state.data["bans"])

# --- R51: unresolved notification when nft-wan disabled ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, executors={
        "pihole": {"enabled": True, "command": "/bin/true"}})
    notes = []
    d.talker.notify = notes.append
    res = d.handle("machine",
                   {"cmd": "report", "ip": "192.168.200.100",
                    "trigger": "decoy", "reason": "decoy contact",
                    "ttl": 3600, "evidence": {}},
                   detector_id="decoy")
    check("R51 provisional refusal returns error", not res["ok"])
    check("R51 unresolved notification sent", len(notes) == 1)
    check("R51 no ban created",
          not d.state.data["bans"]
          and not d.state.data["provisional"])
    log = Path(activeban.LOG_PATH).read_text()
    check("R51 audit log written", "report_unresolved" in log)

# --- R52: caps with many detectors / metadata finiteness ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, {"observation_per_mac_max": 3,
                          "observation_total_max": 5})
    for i in range(8):
        d.handle("machine", report(evidence={"n": i}),
                 detector_id="det-%d" % i)
    check("R52 per-MAC cap holds with many detectors",
          len(obs(d)) <= 3)
    check("R52 incomplete recorded", MAC in d.state.data.get(
        "observation_incomplete", {}))
    check("R52 observation_ids finite",
          len(rec(d)["observation_ids"]) <= 3)
    # correlation_alerts expiry + cap via prune
    with d.state.lock:
        cand = d._candidate()
        cand["correlation_alerts"] = {
            "AA:BB:CC:DD:EE:%02X" % i:
                {"key": "k", "ts": int(time.time())}
            for i in range(20)}
        cand["correlation_alerts"][MAC2] = {
            "key": "old", "ts": int(time.time()) - 100000}
        d._prune_observations(cand)
        check("R52 correlation_alerts capped and expired",
              len(cand["correlation_alerts"]) <= 5
              and MAC2 not in cand["correlation_alerts"])
        # forced_keep fact survives observation pruning
        cand["bans"][MAC]["pihole"]["forced_keep"] = {
            "detectors": ["decoy", "drift2alert"], "since": 123,
            "window_seconds": 3600,
            "observation_ids": ["obs-gone"] * 50}
        d._prune_observations(cand)
        fk = cand["bans"][MAC]["pihole"]["forced_keep"]
        check("R52 forced_keep fact kept, ids pruned",
              fk["detectors"] == ["decoy", "drift2alert"]
              and fk["since"] == 123
              and len(fk["observation_ids"]) <= 3)
    # incomplete-only change is persisted by tick
    with d.state.lock:
        cand = d._candidate()
        cand["observation_incomplete"][MAC2] = int(time.time())
        d._commit(cand)
    d.tick()
    disk = json.loads(Path(activeban.STATE_PATH).read_text())
    check("R52 incomplete state persisted",
          MAC2 in disk.get("observation_incomplete", {}))

# --- R59: report_id registry survives observation deletion ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    r1 = d.handle("machine", decoy(report_id="evt-9"),
                  detector_id="decoy")
    check("R59 first report accepted", r1["ok"])
    expires = rec(d)["expires_at"]
    # Delete observations entirely; resend must still dedupe.
    with d.state.lock:
        cand = d._candidate()
        cand["observations"] = {}
        d._commit(cand)
    r2 = d.handle("machine", decoy(report_id="evt-9", ttl=21600),
                  detector_id="decoy")
    check("R59 resend after observation deletion is duplicate",
          r2.get("duplicate")
          and rec(d)["expires_at"] == expires)
    # Same report_id aimed at a different MAC (IP reassigned) is
    # still the same detection event for this detector.
    r3 = d.handle("machine", decoy(mac=MAC2, report_id="evt-9"),
                  detector_id="decoy")
    check("R59 resend to different MAC is duplicate",
          r3.get("duplicate")
          and MAC2 not in d.state.data["bans"])
    # A different detector may reuse the id string independently.
    r4 = d.handle("machine", report(mac=MAC2, report_id="evt-9"),
                  detector_id="drift2alert")
    check("R59 report_id scoped to detector", r4["ok"])
    # Registry is finite.
    with d.state.lock:
        cand = d._candidate()
        for i in range(50):
            d._record_report_id(cand, "decoy", "bulk-%d" % i,
                                "banned", True)
        cand["report_ids"] = dict(list(
            cand["report_ids"].items()) * 30)
        d._prune_report_ids(cand)
        check("R59 report_id registry capped",
              len(cand["report_ids"]) <= d._report_id_cap())

print("%d/%d passed" % (passed, passed + failed))
sys.exit(1 if failed else 0)
