#!/usr/bin/env python3
"""Review R71 regression tests (daemon side; R72 is install.sh,
covered in drift2alert tests).

R71: a provisional IP BAN merged into a MAC command must inherit
the MAC-level observation-incomplete flag, so the LLM-release hold
survives disappearance of the original flag holder (human partial
release, TTL expiry, executor permission revocation).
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


def make_daemon(tmp):
    activeban.STATE_PATH = os.path.join(tmp, "state.json")
    activeban.LOG_PATH = os.path.join(tmp, "activeban.log")
    activeban.SPOOL_PATH = os.path.join(tmp, "spool.jsonl")
    activeban.NC_CONF = os.path.join(tmp, "no-nc.json")
    activeban.NOTE_PATH = os.path.join(tmp, "no-note.txt")
    neigh_path = os.path.join(tmp, "router_neigh.txt")
    if not os.path.exists(neigh_path):
        with open(neigh_path, "w") as f:
            f.write("192.168.200.50 dev br-lan.200 lladdr "
                    "aa:bb:cc:dd:ee:10 REACHABLE\n")
    policy = {
        "lang": "en", "cooldown_hours": 24, "flap_threshold": 99,
        "default_ttl_seconds": 21600, "min_ttl_seconds": 60,
        "max_ttl_seconds": 604800, "do_not_block": [],
        "observation_total_max": 1, "observation_incomplete_max": 1,
        "detectors": {"qdetect": "drift2alert", "qsensor": "decoy"},
        "trigger_classes": {"canary": "test", "behavior": "normal",
                            "decoy": "normal", "intel": "high",
                            "manual": "manual"},
        "executors": {
            "pihole": {"enabled": True, "command": "/bin/true"},
            "nft-wan": {"enabled": True, "target_type": "ip",
                        "command": "/bin/true"},
        },
        "collector": {
            "neigh_path": neigh_path,
            "interfaces": {"br-lan.200": ["192.168.200.0/24"]},
            "freshness_seconds": 900,
            "allowed_cidrs": ["192.168.200.0/24"],
            "static_protected_ips": ["192.168.200.1"],
        },
    }
    return activeban.Daemon(policy)


def report(mac=MAC, evidence=None, **kw):
    msg = {"cmd": "report", "mac": mac, "trigger": "behavior",
           "reason": "x", "ttl": 3600, "executors": ["pihole"],
           "evidence": evidence or {"n": 1}}
    msg.update(kw)
    return msg


def rec(d, eid, mac=MAC):
    return d.state.data["bans"][mac][eid]


def verdict(d, eid, mac=MAC):
    r = rec(d, eid, mac)
    return d.handle("llm", {"cmd": "verdict", "mac": mac,
                            "req": r["req"], "gen": r["gen"],
                            "executors": [eid], "verdict": "release",
                            "reason": "test"})


def merged_daemon(tmp):
    """MAC A pihole command holds the incomplete flag; a provisional
    nft-wan BAN for an unknown IP is then merged into MAC A."""
    d = make_daemon(tmp)
    macs = [MAC, "AA:BB:CC:DD:EE:41", "AA:BB:CC:DD:EE:42"]
    for i, m in enumerate(macs):
        d.handle("machine", report(mac=m, evidence={"n": i}),
                 detector_id="drift2alert")
    assert d._incomplete_effective(d.state.data, MAC)
    assert rec(d, "pihole").get("observation_incomplete")
    res = d.handle("machine", {"cmd": "report", "ip": "192.168.200.100",
                               "trigger": "behavior", "reason": "x",
                               "ttl": 3600},
                   detector_id="drift2alert")
    assert res["ok"] and res.get("provisional"), res
    prov_expires = next(iter(
        d.state.data["provisional"].values()))["expires_at"]
    with open(os.path.join(tmp, "router_neigh.txt"), "a") as f:
        f.write("192.168.200.100 dev br-lan.200 lladdr "
                "aa:bb:cc:dd:ee:40 REACHABLE\n")
    d.tick()
    assert not d.state.data["provisional"]
    assert "nft-wan" in d.state.data["bans"][MAC]
    return d, prov_expires


# --- R71: merge inherits flag; human partial release keeps hold ---
with tempfile.TemporaryDirectory() as tmp:
    d, prov_expires = merged_daemon(tmp)
    check("R71 merged command inherits incomplete flag",
          bool(rec(d, "nft-wan").get("observation_incomplete")))
    check("R71 merged command held",
          d._verification_hold_reason(rec(d, "nft-wan"))
          == "observations_incomplete")
    check("R71 merge does not extend TTL beyond provisional",
          rec(d, "nft-wan")["expires_at"] == prov_expires)
    res = d.handle("human", {"cmd": "release", "mac": MAC,
                             "executors": ["pihole"]})
    check("R71 human partial release not blocked", res["ok"])
    check("R71 hold survives holder human release",
          d._verification_hold_reason(rec(d, "nft-wan"))
          == "observations_incomplete")
    res = verdict(d, "nft-wan")
    check("R71 LLM release refused after holder release",
          not res["ok"] and "nft-wan" in d.state.data["bans"][MAC])
    d2 = make_daemon(tmp)
    check("R71 hold survives restart",
          d2._verification_hold_reason(rec(d2, "nft-wan"))
          == "observations_incomplete")

# --- R71: holder TTL expiry keeps hold ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = merged_daemon(tmp)
    rec(d, "pihole")["expires_at"] = int(time.time()) - 1
    d.tick()
    check("R71 holder expired by TTL",
          "pihole" not in d.state.data["bans"][MAC])
    check("R71 hold survives holder TTL expiry",
          d._verification_hold_reason(rec(d, "nft-wan"))
          == "observations_incomplete")
    res = verdict(d, "nft-wan")
    check("R71 LLM release refused after holder TTL expiry",
          not res["ok"] and "nft-wan" in d.state.data["bans"][MAC])

# --- R71: holder revoked by executor config change keeps hold ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = merged_daemon(tmp)
    d.registry["pihole"]["enabled"] = False
    d.tick()
    check("R71 holder revoked by executor disable",
          "pihole" not in d.state.data["bans"][MAC])
    check("R71 hold survives holder revocation",
          d._verification_hold_reason(rec(d, "nft-wan"))
          == "observations_incomplete")
    res = verdict(d, "nft-wan")
    check("R71 LLM release refused after holder revocation",
          not res["ok"] and "nft-wan" in d.state.data["bans"][MAC])

# --- R71: flag only on holder record ---
with tempfile.TemporaryDirectory() as tmp:
    d, _ = merged_daemon(tmp)
    rec(d, "nft-wan").pop("observation_incomplete", None)
    res = d.handle("human", {"cmd": "release", "mac": MAC,
                             "executors": ["pihole"]})
    check("R71 holder-only human release not blocked", res["ok"])
    check("R71 holder-only hold propagated on holder release",
          d._verification_hold_reason(rec(d, "nft-wan"))
          == "observations_incomplete")
    res = verdict(d, "nft-wan")
    check("R71 holder-only LLM release refused",
          not res["ok"] and "nft-wan" in d.state.data["bans"][MAC])

print("passed=%d failed=%d" % (passed, failed))
sys.exit(1 if failed else 0)
