#!/usr/bin/env python3
"""drift2alert NIGHT reports (trigger "night") on the activeban side.

The daemon needs no night-specific code: trigger_classes maps
"night" to "normal" (see examples/policy.example.json), evidence is
opaque, and the ban flows through the normal machine BAN + LLM
verification path. These checks pin that contract: a MAC report is
banned as normal class, the evidence reaches the pending (LLM)
queue unchanged, and an identical re-report does not duplicate the
report or bump the verification generation.
"""
import json
import os
import sys
import tempfile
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


def make_daemon(tmp, trigger_classes):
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
        "detectors": {"qdetect": "drift2alert"},
        "trigger_classes": trigger_classes,
        "executors": {
            "pihole": {"enabled": True, "command": "/bin/true",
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
    return activeban.Daemon(policy)


EVIDENCE = {
    "device": {"mac": MAC, "ip": "192.168.200.50", "name": "sensor"},
    "recent": {"kind": "NIGHT", "detected_at": 1800000000,
               "window_local": "2026-12-17 00:00-05:00 JST",
               "counts": {"queries": 900, "nx": 90},
               "past_max": 200, "ratio_to_past_max": 4.5,
               "domains": [{"domain": "new.example", "queries": 100,
                            "nx": 50, "class": "new",
                            "first_seen": 1800000000,
                            "selection": "reserve"}],
               "unique_domains": 64, "omitted_domains": 63,
               "reply_types": {"1": 810, "2": 90}},
    "baseline": {"period_days": 30, "top_domains": ["known.example"]},
}
MSG = {"cmd": "report", "mac": MAC, "ip": "192.168.200.50",
       "trigger": "night",
       "reason": "night traffic deviation: 900 queries "
                 "2026-12-17 00:00-05:00 JST "
                 "(previous busiest sampled night 200, ratio 4.50)",
       "ttl": 21600, "evidence": EVIDENCE,
       "device": {"mac": MAC, "ip": "192.168.200.50",
                  "name": "sensor"}}

# Policy example must carry the mapping this contract relies on.
example = json.loads((Path(__file__).resolve().parent.parent
                      / "examples" / "policy.example.json").read_text())
check("policy example maps night to normal",
      example["trigger_classes"].get("night") == "normal")

with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, {"canary": "test", "behavior": "normal",
                          "night": "normal", "intel": "high",
                          "manual": "manual"})
    res = d.handle("machine", dict(MSG), detector_id="drift2alert")
    check("night report accepted as a ban",
          res["ok"] and res["result"] == "banned")
    recs = list(d.state.data["bans"][MAC].values())
    check("night ban is normal class with evidence preserved",
          recs and all(r["trigger"] == "night"
                       and r["trigger_class"] == "normal"
                       and r["evidence"] == EVIDENCE
                       and r["reports"][0]["evidence"] == EVIDENCE
                       for r in recs))
    gen_before = [r["gen"] for r in recs]
    res2 = d.handle("machine", dict(MSG), detector_id="drift2alert")
    recs2 = list(d.state.data["bans"][MAC].values())
    check("identical re-report does not duplicate or bump gen",
          res2["ok"]
          and all(len(r["reports"]) == 1 for r in recs2)
          and [r["gen"] for r in recs2] == gen_before)
    pend = d.handle("llm", {"cmd": "pending"})
    check("night ban reaches the LLM verification queue",
          pend["ok"] and any(
              p.get("mac") == MAC and p.get("trigger") == "night"
              and p.get("evidence") == EVIDENCE
              for p in pend["pending"]))

# Even before the operator adds the mapping, the ban itself must not
# be lost: an unregistered trigger falls back to normal (with a
# warning), it is never refused.
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, {"behavior": "normal"})
    res = d.handle("machine", dict(MSG), detector_id="drift2alert")
    recs = list(d.state.data["bans"][MAC].values())
    check("unmapped night trigger still bans as normal",
          res["ok"] and recs
          and all(r["trigger_class"] == "normal" for r in recs))

print("%d/%d passed" % (passed, passed + failed))
sys.exit(0 if failed == 0 else 1)
