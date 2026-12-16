#!/usr/bin/env python3
"""Review R76 regression tests.

Observation-incomplete expiry must not silently resolve the LLM
release hold by time alone: the hold is recorded state, and its
resolution (flag removal by prune) and the gen bump for all machine
executors happen in the same state-change transaction. Occurrence
also bumps gen; no material change means no gen bump; expired flags
never revive (R74) and valid flags keep propagating (R68/R71).
"""
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import activeban

MAC = "AA:BB:CC:DD:EE:50"
MAC_B = "AA:BB:CC:DD:EE:51"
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
    neigh_path = os.path.join(tmp, "router_neigh.txt")
    if not os.path.exists(neigh_path):
        with open(neigh_path, "w") as f:
            f.write("192.168.200.50 dev br-lan.200 lladdr "
                    "aa:bb:cc:dd:ee:10 REACHABLE\n")
    policy = {
        "lang": "en", "cooldown_hours": 24, "flap_threshold": 99,
        "default_ttl_seconds": 21600, "min_ttl_seconds": 60,
        "max_ttl_seconds": 604800, "do_not_block": [],
        "correlation_window_seconds": 3600,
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
    if extra_policy:
        policy.update(extra_policy)
    return activeban.Daemon(policy)


def report(mac=MAC, executors=("pihole", "nft-wan"), evidence=None):
    return {"cmd": "report", "mac": mac, "trigger": "behavior",
            "reason": "x", "ttl": 3600,
            "executors": list(executors),
            "evidence": evidence or {"n": 1}}


def rec(d, eid, mac=MAC):
    return d.state.data["bans"][mac][eid]


def gens(d, mac=MAC):
    return {eid: int(r.get("gen", 1))
            for eid, r in d.state.data["bans"][mac].items()}


def prune_and_commit(d):
    data = d._candidate()
    d._prune_observations(data)
    return d._commit(data)


RETENTION = 7200

# --- 欠落発生時にgen更新（全体上限pruneで適格観測が落ちる） ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, {"observation_total_max": 1,
                          "observation_per_mac_max": 20})
    d.handle("machine", report(), detector_id="drift2alert")
    before = gens(d)
    # 別MACの観測で全体上限を超え、MAC側の適格観測が落ちる
    d.handle("machine", report(mac=MAC_B, executors=("pihole",),
                               evidence={"n": 2}),
             detector_id="drift2alert")
    check("R76 incomplete recorded on occurrence",
          d._incomplete_recorded(d.state.data, MAC))
    check("R76 gen bumped on incomplete occurrence (all executors)",
          all(gens(d)[eid] == before[eid] + 1 for eid in before))
    check("R76 hold active after occurrence",
          d._verification_hold_reason(rec(d, "pihole"))
          == "observations_incomplete")

# --- 期限満了: 時刻だけでは解消せず、prune確定でgen更新 ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(), detector_id="drift2alert")
    valid = int(time.time()) - 60
    d.state.data.setdefault("observation_incomplete", {})[MAC] = valid
    for eid in ("pihole", "nft-wan"):
        rec(d, eid)["observation_incomplete"] = valid
        rec(d, eid)["gen"] = 2
    check("R76 hold active while flag valid",
          d._verification_hold_reason(rec(d, "pihole"))
          == "observations_incomplete")
    # 期限内pruneでは材料無変化・gen不変
    check("R76 prune commit ok (valid flag)", prune_and_commit(d))
    check("R76 no gen bump when material unchanged",
          gens(d) == {"pihole": 2, "nft-wan": 2})
    check("R76 valid flag survives prune",
          d._incomplete_recorded(d.state.data, MAC))
    # 期限満了（時刻経過のみ）: 保留は記録済み状態として残る
    expired = int(time.time()) - RETENTION - 10
    d.state.data["observation_incomplete"][MAC] = expired
    for eid in ("pihole", "nft-wan"):
        rec(d, eid)["observation_incomplete"] = expired
    check("R76 expired flag is not effective (R74)",
          not d._incomplete_effective(d.state.data, MAC))
    check("R76 hold not resolved by time alone",
          d._verification_hold_reason(rec(d, "pihole"))
          == "observations_incomplete"
          and d._verification_hold_reason(rec(d, "nft-wan"))
          == "observations_incomplete")
    check("R76 gen unchanged before resolution is confirmed",
          gens(d) == {"pihole": 2, "nft-wan": 2})
    # 古いgenのverdictは保留で拒否される
    req = rec(d, "pihole")["req"]
    res = d.handle("llm", {"cmd": "verdict", "mac": MAC, "req": req,
                           "gen": 2,
                           "executors": ["pihole", "nft-wan"],
                           "verdict": "release", "reason": "test"})
    check("R76 verdict refused while hold unconfirmed",
          not res.get("ok")
          and res.get("verification_hold")
          == "observations_incomplete")
    # prune確定: フラグ削除とgen更新が同一トランザクション
    check("R76 prune commit ok (expiry)", prune_and_commit(d))
    check("R76 flag removed by prune",
          not d._incomplete_recorded(d.state.data, MAC)
          and MAC not in d.state.data.get("observation_incomplete", {})
          and all("observation_incomplete" not in rec(d, eid)
                  for eid in ("pihole", "nft-wan")))
    check("R76 gen bumped on incomplete resolution (all executors)",
          gens(d) == {"pihole": 3, "nft-wan": 3})
    check("R76 hold resolved after prune confirmation",
          d._verification_hold_reason(rec(d, "pihole")) is None
          and d._verification_hold_reason(rec(d, "nft-wan")) is None)
    # 再pruneでは材料無変化・gen不変
    prune_and_commit(d)
    check("R76 repeated prune does not bump gen again",
          gens(d) == {"pihole": 3, "nft-wan": 3})
    # 古いgenのverdictはstaleとして拒否、新genでは解除できる
    res = d.handle("llm", {"cmd": "verdict", "mac": MAC, "req": req,
                           "gen": 2,
                           "executors": ["pihole", "nft-wan"],
                           "verdict": "release", "reason": "test"})
    check("R76 stale-gen verdict refused after resolution",
          not res.get("ok"))
    res = d.handle("llm", {"cmd": "verdict", "mac": MAC, "req": req,
                           "gen": 3,
                           "executors": ["pihole", "nft-wan"],
                           "verdict": "release", "reason": "test"})
    check("R76 new-gen verdict releases after resolution",
          res.get("ok"))

# --- 別MACの期限満了がREPORT経路のpruneで確定しgen更新 ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(mac=MAC_B), detector_id="drift2alert")
    expired = int(time.time()) - RETENTION - 10
    d.state.data.setdefault("observation_incomplete", {})[MAC_B] = expired
    for eid in ("pihole", "nft-wan"):
        rec(d, eid, mac=MAC_B)["observation_incomplete"] = expired
    before = gens(d, mac=MAC_B)
    d.handle("machine", report(evidence={"n": 9}),
             detector_id="drift2alert")
    check("R76 other-MAC expiry confirmed via report prune",
          not d._incomplete_recorded(d.state.data, MAC_B))
    check("R76 other-MAC gen bumped on resolution",
          all(gens(d, mac=MAC_B)[eid] == before[eid] + 1
              for eid in before))

# --- 期限内継承は維持（R68/R71回帰） ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(executors=("pihole",)),
             detector_id="drift2alert")
    valid = int(time.time()) - 60
    rec(d, "pihole")["observation_incomplete"] = valid
    d.handle("machine", report(executors=("nft-wan",),
                               evidence={"n": 2}),
             detector_id="drift2alert")
    check("R76 valid flag still inherited by new executor",
          rec(d, "nft-wan").get("observation_incomplete") == valid)
    prune_and_commit(d)
    check("R76 valid flag not resolved by prune",
          d._incomplete_recorded(d.state.data, MAC)
          and d._verification_hold_reason(rec(d, "nft-wan"))
          == "observations_incomplete")

print("R76: %d/%d passed" % (passed, passed + failed))
sys.exit(1 if failed else 0)
