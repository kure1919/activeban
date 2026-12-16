#!/usr/bin/env python3
"""Review R74 regression tests.

An observation-incomplete flag past its retention (correlation
window x2) must not be captured/propagated back to life by a new
REPORT. Flags inside retention keep propagating as before (R68/R71),
and when several valid flags exist the latest incomplete time wins.
"""
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import activeban

MAC = "AA:BB:CC:DD:EE:50"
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
    return activeban.Daemon(policy)


def report(executors, evidence=None):
    return {"cmd": "report", "mac": MAC, "trigger": "behavior",
            "reason": "x", "ttl": 3600, "executors": executors,
            "evidence": evidence or {"n": 1}}


def rec(d, eid):
    return d.state.data["bans"][MAC][eid]


RETENTION = 7200  # correlation_window_seconds(3600) x2

# --- 期限境界の判定（決定的に ts 指定） ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    ts = 1_800_000_000
    check("R74 flag at retention boundary is valid",
          d._valid_incomplete_flag(ts - RETENTION, ts) == ts - RETENTION)
    check("R74 flag past retention is invalid",
          d._valid_incomplete_flag(ts - RETENTION - 1, ts) is None)
    check("R74 malformed flag is invalid",
          d._valid_incomplete_flag("garbage", ts) is None
          and d._valid_incomplete_flag(0, ts) is None
          and d._valid_incomplete_flag(None, ts) is None)

# --- 期限切れフラグがREPORT受付で復活しない（レビュー再現） ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    res = d.handle("machine", report(["pihole", "nft-wan"]),
                   detector_id="drift2alert")
    check("R74 setup report accepted", res["ok"])
    expired = int(time.time()) - RETENTION - 10
    d.state.data.setdefault("observation_incomplete", {})[MAC] = expired
    rec(d, "pihole")["observation_incomplete"] = expired
    rec(d, "nft-wan")["observation_incomplete"] = expired
    check("R74 expired flag is not effective",
          not d._incomplete_effective(d.state.data, MAC))
    res = d.handle("machine", report(["pihole", "nft-wan"],
                                     evidence={"n": 2}),
                   detector_id="drift2alert")
    check("R74 new report accepted", res["ok"])
    check("R74 expired flag not revived on pihole",
          rec(d, "pihole").get("observation_incomplete") != expired)
    check("R74 expired flag not revived on nft-wan",
          rec(d, "nft-wan").get("observation_incomplete") != expired)
    check("R74 no verification hold from expired flag",
          d._verification_hold_reason(rec(d, "pihole")) is None
          and d._verification_hold_reason(rec(d, "nft-wan")) is None)
    check("R74 incomplete not effective after report",
          not d._incomplete_effective(d.state.data, MAC))

# --- 期限内フラグは従来どおり継承される ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(["pihole"]), detector_id="drift2alert")
    valid = int(time.time()) - 60
    rec(d, "pihole")["observation_incomplete"] = valid
    res = d.handle("machine", report(["nft-wan"], evidence={"n": 2}),
                   detector_id="drift2alert")
    check("R74 valid-flag report accepted", res["ok"])
    check("R74 valid flag inherited by new executor command",
          rec(d, "nft-wan").get("observation_incomplete") == valid)
    check("R74 hold maintained for valid flag",
          d._verification_hold_reason(rec(d, "nft-wan"))
          == "observations_incomplete")

# --- 複数フラグ: 有効な最新の欠落時刻を使う ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp)
    d.handle("machine", report(["pihole"]), detector_id="drift2alert")
    now = int(time.time())
    older, newer = now - 3600, now - 60
    d.state.data.setdefault("observation_incomplete", {})[MAC] = older
    rec(d, "pihole")["observation_incomplete"] = newer
    check("R74 latest valid flag wins",
          d._incomplete_flag_value(d.state.data, MAC) == newer)
    d.handle("machine", report(["nft-wan"], evidence={"n": 2}),
             detector_id="drift2alert")
    check("R74 propagation uses latest valid flag",
          rec(d, "nft-wan").get("observation_incomplete") == newer)
    # 期限切れ dict + 有効な命令フラグ: 有効な方だけ使う
    d.state.data["observation_incomplete"][MAC] = now - RETENTION - 10
    check("R74 expired dict flag ignored beside valid command flag",
          d._incomplete_flag_value(d.state.data, MAC) == newer)
    # 捕捉済み期限切れ flag を直接渡しても継承しない
    data = d.state.data
    rec(d, "nft-wan").pop("observation_incomplete", None)
    rec(d, "pihole").pop("observation_incomplete", None)
    data["observation_incomplete"].pop(MAC, None)
    changed = d._propagate_incomplete(
        data, MAC, flag=now - RETENTION - 10)
    check("R74 captured expired flag is not propagated",
          not changed
          and not rec(d, "nft-wan").get("observation_incomplete"))

print("R74: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
