#!/usr/bin/env python3
"""Implementation review R32-R37 and R40 acceptance tests.

R32 verification grouping only for identical material; R33 commit-
unknown must not be overwritten from stale memory; R34 LLM is
verdict-only (IPC contract change); R35 identification freshness is
per-source (incl. lease expiry), separate from protection-set
completeness; R36 a plan made stale by a command change during
reconciliation is confirmed=false until the next pass converges;
R37 invalid UTF-8 detector prompts hold verification; R40 cooldown
suppression expiry and flap-count accumulation are separate.
"""
import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import activeban

FAKE_EXECUTOR = r'''#!/usr/bin/env python3
import json, os, sys, time
state_path = os.environ["FAKE_EXEC_STATE"]
def load():
    try:
        return json.load(open(state_path))
    except Exception:
        return {}
def save(d):
    json.dump(d, open(state_path, "w"))
op = sys.argv[1]
if op == "check":
    targets = [{"type": k.split(":")[0], "value": k.split(":", 1)[1],
                "expires_at": v} for k, v in load().items()]
    print(json.dumps({"status": "ok", "op": "check", "units": [
        {"unit": "unit-1", "success": True, "targets": targets}]}))
    sys.exit(0)
ttype, target = sys.argv[2], sys.argv[3]
d = load()
key = ttype + ":" + target
if op == "ban":
    d[key] = int(time.time()) + int(sys.argv[4])
elif op == "release":
    d.pop(key, None)
save(d)
units = json.loads(sys.argv[sys.argv.index("--units") + 1])
print(json.dumps({"status": "ok", "op": op, "target_type": ttype,
                  "target": target,
                  "results": [{"unit": u, "success": True}
                              for u in units]}))
'''

MAC = "AA:BB:CC:DD:EE:10"
MAC2 = "AA:BB:CC:DD:EE:11"
PROTECTED = "AA:BB:CC:DD:EE:99"
NEIGH = ("192.168.200.50 dev br-lan.200 lladdr aa:bb:cc:dd:ee:10 "
         "REACHABLE\n")
passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)


def make_daemon(tmp, neigh=None, lease=None, extra_policy=None,
                collector=None):
    activeban.STATE_PATH = os.path.join(tmp, "state.json")
    activeban.LOG_PATH = os.path.join(tmp, "activeban.log")
    activeban.SPOOL_PATH = os.path.join(tmp, "spool.jsonl")
    activeban.NC_CONF = os.path.join(tmp, "no-nc.json")
    activeban.NOTE_PATH = os.path.join(tmp, "no-note.txt")
    scripts = {}
    for eid in ("pihole", "nft-wan"):
        path = os.path.join(tmp, "exec-" + eid)
        with open(path, "w") as f:
            f.write(FAKE_EXECUTOR)
        os.chmod(path, 0o755)
        shim = path + ".sh"
        with open(shim, "w") as f:
            f.write('#!/bin/sh\nFAKE_EXEC_STATE="%s" '
                    'exec python3 "%s" "$@"\n'
                    % (os.path.join(tmp, "fake-%s.json" % eid), path))
        os.chmod(shim, 0o755)
        scripts[eid] = shim
    if collector is None:
        collector = {
            "neigh_path": os.path.join(tmp, "router_neigh.txt"),
            "interfaces": {"br-lan.200": ["192.168.200.0/24"]},
            "freshness_seconds": 900,
            "allowed_cidrs": ["192.168.200.0/24"],
            "static_protected_ips": ["192.168.200.1"],
        }
    policy = {
        "lang": "en", "cooldown_hours": 24, "flap_threshold": 2,
        "default_ttl_seconds": 21600, "min_ttl_seconds": 60,
        "max_ttl_seconds": 604800, "do_not_block": [PROTECTED],
        "detectors": {"qdetect": "det-a", "qdetect2": "det-b"},
        "trigger_classes": {"canary": "test", "behavior": "normal",
                            "intel": "high", "manual": "manual"},
        "reconcile_interval_seconds": 60,
        "tick_interval_seconds": 0.2,
        "ident_interval_seconds": 1,
        "executors": {
            "pihole": {"enabled": True, "command": scripts["pihole"]},
            "nft-wan": {"enabled": True, "target_type": "ip",
                        "command": scripts["nft-wan"]},
        },
        "collector": collector,
    }
    if extra_policy:
        policy.update(extra_policy)
    if neigh is not None and collector.get("neigh_path"):
        with open(collector["neigh_path"], "w") as f:
            f.write(neigh)
    if lease is not None and collector.get("lease_path"):
        with open(collector["lease_path"], "w") as f:
            f.write(lease)
    return activeban.Daemon(policy)


def fake_targets(tmp, eid):
    try:
        return json.load(open(os.path.join(tmp, "fake-%s.json" % eid)))
    except Exception:
        return {}


def report(mac=MAC, ttl=3600, **kw):
    msg = {"cmd": "report", "mac": mac, "trigger": "behavior",
           "reason": "test", "ttl": ttl, "executors": ["pihole"]}
    msg.update(kw)
    return msg


def verdict_release(d, mac=MAC):
    pend = [p for p in d.handle("llm", {"cmd": "pending"})["pending"]
            if p["mac"] == mac]
    return d.handle("llm", {
        "cmd": "verdict", "mac": mac, "req": pend[0]["req"],
        "gen": pend[0]["gen"],
        "executors": [p["executor"] for p in pend],
        "verdict": "release", "reason": "false positive"})


def expire_cooldown(d, mac=MAC):
    with d.state.lock:
        cand = d._candidate()
        for rec in cand["cooldowns"].get(mac, {}).values():
            rec["until"] = int(time.time()) - 1
        d._commit(cand)
    d.tick()


def setup_verify(tmp, prompts):
    """llm.json + prompt files; returns conf path. prompts maps
    detector_id -> text (str) or raw bytes."""
    key = os.path.join(tmp, "key")
    with open(key, "w") as f:
        f.write("test-key")
    mapping = {}
    for detector_id, content in prompts.items():
        path = os.path.join(tmp, "prompt-%s.txt" % detector_id)
        mode = "wb" if isinstance(content, bytes) else "w"
        with open(path, mode) as f:
            f.write(content)
        mapping[detector_id] = path
    activeban.LLM_CONF = os.path.join(tmp, "llm.json")
    with open(activeban.LLM_CONF, "w") as f:
        json.dump({"api_key_file": key, "model": "m",
                   "profiles_file": os.path.join(tmp, "no-profiles.json"),
                   "detector_prompts": mapping}, f)
    return mapping


def run_verify_loop(d, decide):
    """verify_loop(once) with daemon IPC and LLM mocked. decide(payload)
    returns the verdict string. Returns (llm_payloads, ipc_messages)."""
    payloads = []
    ipc = []
    orig_call = activeban.call
    orig_urlopen = activeban.urllib.request.urlopen

    def fake_call(msg):
        ipc.append(msg)
        return d.handle("llm", msg)

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            payload = payloads[-1]
            return json.dumps({"choices": [{"message": {"content":
                json.dumps({"verdict": decide(payload),
                            "reason": "mock", "history_based": False})}}]}
            ).encode()

    def fake_urlopen(req, timeout=None):
        payloads.append(json.loads(
            json.loads(req.data.decode())["messages"][1]["content"]))
        return Resp()

    activeban.call = fake_call
    activeban.urllib.request.urlopen = fake_urlopen
    try:
        activeban.verify_loop(once=True)
    finally:
        activeban.call = orig_call
        activeban.urllib.request.urlopen = orig_urlopen
    return payloads, ipc


# --- R40: cooldown until vs flap count separation ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    del d.policy["flap_threshold"]  # default must stay 2
    check("R40 cycle1 ban+verdict release",
          d.handle("machine", report(), detector_id="det-a")["ok"]
          and verdict_release(d)["ok"])
    cd = d.state.data["cooldowns"][MAC]["normal"]
    check("R40 count=1, until in future, no hold",
          cd["count"] == 1 and cd["until"] > time.time()
          and MAC not in d.state.data["holds"])
    check("R40 cooldown suppresses re-ban before until",
          not d.handle("machine", report(), detector_id="det-a")["ok"])
    expire_cooldown(d)
    cd = d.state.data["cooldowns"][MAC]["normal"]
    check("R40 until expiry keeps count (tick does not delete)",
          cd["count"] == 1 and cd["until"] <= time.time())
    check("R40 re-ban allowed after until, verdict release counts 2",
          d.handle("machine", report(), detector_id="det-a")["ok"]
          and verdict_release(d)["ok"]
          and d.state.data["cooldowns"][MAC]["normal"]["count"] == 2)
    check("R40 hold at default threshold 2",
          MAC in d.state.data["holds"])
    expire_cooldown(d)
    check("R40 hold not released by until expiry, count kept",
          MAC in d.state.data["holds"]
          and d.state.data["cooldowns"][MAC]["normal"]["count"] == 2
          and not d.handle("machine", report(),
                           detector_id="det-a")["ok"])
    check("R40 unhold releases hold and resets accumulation",
          d.handle("human", {"cmd": "unhold", "mac": MAC})["ok"]
          and MAC not in d.state.data["holds"]
          and MAC not in d.state.data["cooldowns"])
    check("R40 after unhold count restarts at 1, no hold",
          d.handle("machine", report(), detector_id="det-a")["ok"]
          and verdict_release(d)["ok"]
          and d.state.data["cooldowns"][MAC]["normal"]["count"] == 1
          and MAC not in d.state.data["holds"])

with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH,
                    extra_policy={"flap_threshold": 3})
    for i in (1, 2, 3):
        d.handle("machine", report(), detector_id="det-a")
        verdict_release(d)
        cd = d.state.data["cooldowns"][MAC]["normal"]
        check("R40 configured threshold 3: count %d hold=%s"
              % (i, i == 3),
              cd["count"] == i
              and (MAC in d.state.data["holds"]) == (i == 3))
        expire_cooldown(d)

with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", report(trigger="canary"), detector_id="det-a")
    check("R40 test class release adds no count/cooldown",
          verdict_release(d)["ok"]
          and MAC not in d.state.data["cooldowns"]
          and MAC not in d.state.data["holds"])
    d.handle("machine", report(), detector_id="det-a")
    verdict_release(d)
    expire_cooldown(d)
    d.handle("machine", report(), detector_id="det-a")
    with d.state.lock:
        cand = d._candidate()
        cand["bans"][MAC]["pihole"]["expires_at"] = \
            int(time.time()) - 1
        d._commit(cand)
    d.tick()
    check("R40 TTL expiry adds no count",
          MAC not in d.state.data["bans"]
          and d.state.data["cooldowns"][MAC]["normal"]["count"] == 1)

# --- R34: LLM is verdict-only ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", report(), detector_id="det-a")
    check("R34 llm direct release refused, ban kept",
          not d.handle("llm", {"cmd": "release", "mac": MAC})["ok"]
          and MAC in d.state.data["bans"])
    pend = d.handle("llm", {"cmd": "pending"})["pending"][0]
    check("R34 stale verdict refused",
          not d.handle("llm", {"cmd": "verdict", "mac": MAC,
                               "req": "deadbeef", "gen": pend["gen"],
                               "executors": ["pihole"],
                               "verdict": "release"})["ok"]
          and MAC in d.state.data["bans"])
    check("R34 verified machine ban verdict release succeeds",
          verdict_release(d)["ok"] and MAC not in d.state.data["bans"])
    # truncated reports: neither direct nor verdict release
    expire_cooldown(d)
    for i in range(11):
        d.handle("machine", report(evidence={"n": i},
                                   reason="r%d" % i),
                 detector_id="det-a")
    check("R34 truncated: llm direct+verdict refused, human works",
          d.state.data["bans"][MAC]["pihole"]["reports_truncated"]
          and not d.handle("llm",
                           {"cmd": "release", "mac": MAC})["ok"]
          and not verdict_release(d)["ok"]
          and MAC in d.state.data["bans"]
          and d.handle("human", {"cmd": "release", "mac": MAC})["ok"])
    # unknown detector (human release above reached the flap
    # threshold, so unhold first)
    d.handle("human", {"cmd": "unhold", "mac": MAC})
    d.handle("machine", report())  # no detector_id
    check("R34 unknown detector: llm direct+verdict refused",
          not d.handle("llm", {"cmd": "release", "mac": MAC})["ok"]
          and not verdict_release(d)["ok"]
          and MAC in d.state.data["bans"])
    # TTL expiry unaffected
    with d.state.lock:
        cand = d._candidate()
        cand["bans"][MAC]["pihole"]["expires_at"] = \
            int(time.time()) - 1
        d._commit(cand)
    d.tick()
    check("R34 TTL expiry unaffected", MAC not in d.state.data["bans"])
    # human ban
    d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 3600,
                       "executors": ["pihole"]})
    rec = d.state.data["bans"][MAC]["pihole"]
    check("R34 human ban: llm direct+verdict refused, human works",
          not d.handle("llm", {"cmd": "release", "mac": MAC})["ok"]
          and not d.handle("llm", {"cmd": "verdict", "mac": MAC,
                                   "req": rec["req"],
                                   "gen": rec["gen"],
                                   "executors": ["pihole"],
                                   "verdict": "release"})["ok"]
          and MAC in d.state.data["bans"]
          and d.handle("human", {"cmd": "release", "mac": MAC})["ok"])
    # provisional ban
    expire_cooldown(d)
    res = d.handle("machine",
                   {"cmd": "report", "ip": "192.168.200.100",
                    "trigger": "behavior", "reason": "x", "ttl": 3600},
                   detector_id="det-a")
    check("R34 provisional: llm direct release by ip refused",
          res["ok"] and res.get("provisional")
          and not d.handle("llm", {"cmd": "release",
                                   "ip": "192.168.200.100"})["ok"]
          and len(d.state.data["provisional"]) == 1
          and d.handle("human", {"cmd": "release",
                                 "ip": "192.168.200.100"})["ok"]
          and not d.state.data["provisional"])

# --- R37: prompt load failures hold, other detectors continue ---
with tempfile.TemporaryDirectory() as tmp:
    good = os.path.join(tmp, "good.txt")
    with open(good, "w") as f:
        f.write("Rules.")
    bad = os.path.join(tmp, "bad.txt")
    with open(bad, "wb") as f:
        f.write(b"\xff\xfe\x00invalid")
    empty = os.path.join(tmp, "empty.txt")
    with open(empty, "w") as f:
        f.write("  \n")
    for name, path in (("invalid utf-8", bad), ("empty", empty),
                       ("missing", good + ".nope")):
        prompts, hold = activeban.load_detector_prompts(
            {"detector_prompts": {"det-a": path}}, ["det-a"])
        check("R37 %s prompt held, not raised" % name,
              prompts is None and hold is not None)
    prompts, hold = activeban.load_detector_prompts(
        {"detector_prompts": {"det-a": good}}, ["det-a"])
    check("R37 normal prompt loads",
          hold is None and prompts == {"det-a": "Rules."})

with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", report(), detector_id="det-a")
    d.handle("machine", report(mac=MAC2), detector_id="det-b")
    setup_verify(tmp, {"det-a": "Rules A.",
                       "det-b": b"\xff\xfe invalid utf-8"})
    payloads, ipc = run_verify_loop(d, lambda p: "release")
    check("R37 bad prompt holds its ban, normal detector verified",
          MAC not in d.state.data["bans"]
          and MAC2 in d.state.data["bans"]
          and d.state.data["bans"][MAC2]["pihole"]["verified"] is None
          and len(payloads) == 1
          and payloads[0]["device"]["mac"] == MAC)

# --- R32: grouping only for identical verification material ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine",
             report(ip="192.168.200.50",
                    executors=["pihole", "nft-wan"],
                    evidence={"n": 1}),
             detector_id="det-a")
    setup_verify(tmp, {"det-a": "Rules."})
    payloads, ipc = run_verify_loop(d, lambda p: "release")
    verdicts = [m for m in ipc if m["cmd"] == "verdict"]
    check("R32 common material verified once for both executors",
          len(payloads) == 1 and len(verdicts) == 1
          and sorted(verdicts[0]["executors"]) == ["nft-wan", "pihole"]
          and MAC not in d.state.data["bans"])

with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine",
             report(ip="192.168.200.50",
                    executors=["pihole", "nft-wan"],
                    evidence={"n": 0}, reason="base"),
             detector_id="det-a")
    d.handle("machine",
             report(executors=["pihole"], evidence={"kind": "a"},
                    reason="benign-a"),
             detector_id="det-a")
    d.handle("machine",
             report(ip="192.168.200.50", executors=["nft-wan"],
                    evidence={"kind": "b"}, reason="suspicious-b"),
             detector_id="det-a")
    cmds = d.state.data["bans"][MAC]
    # R48: each per-executor report is a MAC-shared observation,
    # so both gens advance together (1 -> 2 -> 3) while the
    # per-executor reports still differ.
    check("R32 setup: same mac/req/gen, different reports",
          cmds["pihole"]["req"] == cmds["nft-wan"]["req"]
          and cmds["pihole"]["gen"] == cmds["nft-wan"]["gen"] == 3
          and cmds["pihole"]["reports"]
          != cmds["nft-wan"]["reports"])
    setup_verify(tmp, {"det-a": "Rules."})
    payloads, ipc = run_verify_loop(
        d, lambda p: "release" if p["reason"] == "benign-a" else "keep")
    verdicts = [m for m in ipc if m["cmd"] == "verdict"]
    check("R32 different material verified separately per executor",
          len(payloads) == 2 and len(verdicts) == 2
          and sorted(tuple(v["executors"]) for v in verdicts)
          == [("nft-wan",), ("pihole",)])
    check("R32 one release does not apply to the other command",
          "pihole" not in d.state.data["bans"][MAC]
          and "nft-wan" in d.state.data["bans"][MAC]
          and d.state.data["bans"][MAC]["nft-wan"]["verified"]
          is not None)

# --- R35: per-source freshness separate from completeness ---
with tempfile.TemporaryDirectory() as tmp:
    collector = {
        "neigh_path": os.path.join(tmp, "router_neigh.txt"),
        "lease_path": os.path.join(tmp, "dhcp.leases"),
        "interfaces": {"br-lan.200": ["192.168.200.0/24"]},
        "freshness_seconds": 900,
        "allowed_cidrs": ["192.168.200.0/24"],
        "static_protected_ips": ["192.168.200.1"],
    }
    base = int(time.time())
    lease = "%d aa:bb:cc:dd:ee:11 192.168.200.51 host *\n" % (base + 7200)
    d = make_daemon(tmp, neigh=NEIGH, lease=lease,
                    collector=collector,
                    extra_policy={"ident_interval_seconds": 100000})
    # lease feed stops: its mtime goes stale, neighbor stays valid.
    old = base - 10000
    os.utime(collector["lease_path"], (old, old))
    snap = d._ident()
    check("R35 lease stale: protection incomplete, neighbor still used",
          snap["protection_ready"] is False
          and snap["sources"]["lease"]["valid"] is False
          and snap["sources"]["neigh"]["valid"] is True
          and snap["fresh"].get("192.168.200.50") == MAC
          and "192.168.200.51" not in snap["fresh"])
    neigh_mtime = os.stat(collector["neigh_path"]).st_mtime_ns
    orig_now = activeban.now
    activeban.now = lambda: base + 1000  # neighbor freshness expires
    try:
        snap = d._ident()
    finally:
        activeban.now = orig_now
    check("R35 neighbor expiry while lease stopped: old observation "
          "not used for new identification (files unchanged)",
          os.stat(collector["neigh_path"]).st_mtime_ns == neigh_mtime
          and snap["fresh"] == {}
          and snap["sources"]["neigh"]["valid"] is False
          and snap["protection_ready"] is False)

with tempfile.TemporaryDirectory() as tmp:
    collector = {
        "lease_path": os.path.join(tmp, "dhcp.leases"),
        "freshness_seconds": 900,
        "allowed_cidrs": ["192.168.200.0/24"],
        "static_protected_ips": ["192.168.200.1"],
    }
    base = int(time.time())
    lease = "%d aa:bb:cc:dd:ee:10 192.168.200.50 host *\n" % (base + 100)
    d = make_daemon(tmp, lease=lease, collector=collector,
                    extra_policy={"ident_interval_seconds": 100000})
    snap = d._ident()
    check("R35 lease valid before expiry",
          snap["fresh"].get("192.168.200.50") == MAC
          and snap["protection_ready"] is True)
    lease_mtime = os.stat(collector["lease_path"]).st_mtime_ns
    orig_now = activeban.now
    activeban.now = lambda: base + 200  # lease expired, mtime fresh
    try:
        snap = d._ident()
    finally:
        activeban.now = orig_now
    check("R35 lease expiry with unchanged mtime drops observation, "
          "source completeness stays separate",
          os.stat(collector["lease_path"]).st_mtime_ns == lease_mtime
          and snap["fresh"] == {}
          and snap["sources"]["lease"]["valid"] is True
          and snap["protection_ready"] is True)

with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine",
             report(ip="192.168.200.50", executors=["nft-wan"]),
             detector_id="det-a")
    with open(os.path.join(tmp, "router_neigh.txt"), "w") as f:
        f.write("")
    d.tick()
    targets = d.state.data["bans"][MAC]["nft-wan"]["targets"]
    res = d.reconcile_once()
    check("R35 observation loss alone does not delete target",
          targets == [{"type": "ip", "value": "192.168.200.50"}]
          and "ip:192.168.200.50" in fake_targets(tmp, "nft-wan")
          and res["nft-wan"]["confirmed"] is True)

# --- R36: stale plan during reconciliation -> confirmed=false ---
def hook_once(d, action):
    orig = d.runner.operate
    fired = []

    def operate(eid, op, ttype, target, units, **kw):
        if not fired and op == "ban":
            fired.append(True)
            action()
        return orig(eid, op, ttype, target, units, **kw)

    d.runner.operate = operate
    return orig


with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", report(), detector_id="det-a")
    hook_once(d, lambda: d.handle("machine", report(mac=MAC2),
                                  detector_id="det-a"))
    res = d.reconcile_once()
    check("R36 BAN during reconcile: confirmed=false pending",
          res["pihole"]["confirmed"] is False
          and res["pihole"]["status"] == "pending"
          and ("mac:" + MAC) in fake_targets(tmp, "pihole")
          and ("mac:" + MAC2) not in fake_targets(tmp, "pihole"))
    res = d.reconcile_once()
    check("R36 next pass converges confirmed=true",
          res["pihole"]["confirmed"] is True
          and res["pihole"]["status"] == "applied"
          and ("mac:" + MAC2) in fake_targets(tmp, "pihole"))

with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", report(), detector_id="det-a")
    hook_once(d, lambda: d.handle("human",
                                  {"cmd": "release", "mac": MAC}))
    res = d.reconcile_once()
    check("R36 RELEASE during reconcile: confirmed=false pending",
          res["pihole"]["confirmed"] is False
          and res["pihole"]["status"] == "pending"
          and MAC not in d.state.data["bans"]
          and ("mac:" + MAC) in fake_targets(tmp, "pihole"))
    res = d.reconcile_once()
    check("R36 release converges next pass, command not revived",
          res["pihole"]["confirmed"] is True
          and fake_targets(tmp, "pihole") == {}
          and MAC not in d.state.data["bans"])

with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", report(ttl=3600), detector_id="det-a")
    exp1 = d.state.data["bans"][MAC]["pihole"]["expires_at"]
    hook_once(d, lambda: d.handle("machine", report(ttl=7200),
                                  detector_id="det-a"))
    res = d.reconcile_once()
    fake_exp = fake_targets(tmp, "pihole")["mac:" + MAC]
    check("R36 TTL update during reconcile: confirmed=false pending",
          res["pihole"]["confirmed"] is False
          and res["pihole"]["status"] == "pending"
          and abs(fake_exp - exp1) <= 5
          and d.state.data["bans"][MAC]["pihole"]["expires_at"]
          > exp1 + 3000)
    res = d.reconcile_once()
    check("R36 TTL converges next pass",
          res["pihole"]["confirmed"] is True
          and fake_targets(tmp, "pihole")["mac:" + MAC] > exp1 + 3000)

# --- R33: commit-unknown must not be overwritten from stale memory ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", report(), detector_id="det-a")
    orig_operate = d.runner.operate
    started = threading.Event()
    unblock = threading.Event()
    outcome = {}

    def blocking_operate(eid, op, ttype, target, units, **kw):
        if op == "ban":
            started.set()
            unblock.wait(10)
        return orig_operate(eid, op, ttype, target, units, **kw)

    d.runner.operate = blocking_operate
    thread = threading.Thread(
        target=lambda: outcome.setdefault("res", d.reconcile_once()))
    thread.start()
    check("R33 external op in flight", started.wait(5))
    orig_save = activeban.State.save_data

    def save_then_unknown(data):
        orig_save(data)  # rename done...
        raise activeban.CommitUnknownError("dir fsync failed")

    activeban.State.save_data = staticmethod(save_then_unknown)
    try:
        res = d.handle("human", {"cmd": "release", "mac": MAC})
    finally:
        activeban.State.save_data = orig_save
    disk = json.load(open(activeban.STATE_PATH))
    check("R33 release commit unknown: halted, disk has release, "
          "memory still old",
          not res["ok"] and d._halted
          and MAC not in disk["bans"]
          and MAC in d.state.data["bans"])
    unblock.set()
    thread.join(10)
    disk = json.load(open(activeban.STATE_PATH))
    check("R33 in-flight completion does not resurrect release",
          not thread.is_alive()
          and outcome["res"]["pihole"]["confirmed"] is False
          and outcome["res"]["pihole"]["status"] == "pending"
          and MAC not in d.state.data["bans"]
          and MAC not in disk["bans"]
          and ("mac:" + MAC) in fake_targets(tmp, "pihole"))
    d.runner.operate = orig_operate
    res = d.reconcile_once()
    check("R33 next pass releases physically, confirmed=true",
          res["pihole"]["confirmed"] is True
          and fake_targets(tmp, "pihole") == {}
          and MAC not in d.state.data["bans"])

with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine",
             report(ip="192.168.200.50", executors=["nft-wan"]),
             detector_id="det-a")
    d.handle("machine", report(mac=MAC2), detector_id="det-a")
    with d.state.lock:
        cand = d._candidate()
        cand["bans"][MAC2]["pihole"]["expires_at"] = \
            int(time.time()) - 1
        d._commit(cand)
    with open(os.path.join(tmp, "router_neigh.txt"), "w") as f:
        f.write(NEIGH + "192.168.200.51 dev br-lan.200 lladdr "
                "aa:bb:cc:dd:ee:10 REACHABLE\n")
    orig_save = activeban.State.save_data
    calls = []

    def first_save_unknown(data):
        calls.append(1)
        orig_save(data)
        if len(calls) == 1:
            raise activeban.CommitUnknownError("dir fsync failed")

    activeban.State.save_data = staticmethod(first_save_unknown)
    try:
        d.tick()
    finally:
        activeban.State.save_data = orig_save
    disk = json.load(open(activeban.STATE_PATH))
    disk_targets = {t["value"] for t in
                    disk["bans"][MAC]["nft-wan"]["targets"]}
    mem_targets = {t["value"] for t in
                   d.state.data["bans"][MAC]["nft-wan"]["targets"]}
    check("R33 tick mid commit-unknown aborts later changes",
          len(calls) == 1 and d._halted
          and disk_targets == {"192.168.200.50", "192.168.200.51"}
          and mem_targets == {"192.168.200.50"}
          and MAC2 in disk["bans"] and MAC2 in d.state.data["bans"])
    d.tick()
    mem_targets = {t["value"] for t in
                   d.state.data["bans"][MAC]["nft-wan"]["targets"]}
    check("R33 next tick reloads confirmed state and resumes",
          not d._halted and MAC2 not in d.state.data["bans"]
          and mem_targets == {"192.168.200.50", "192.168.200.51"})

with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", report(), detector_id="det-a")
    # Disk says released; memory is stale and halted. Persisting the
    # applied cache must merge onto the confirmed (released) state.
    json.dump(activeban._empty_state(), open(activeban.STATE_PATH, "w"))
    d._halted = True
    ok = d._persist_applied("pihole", {"command": "x", "units": {}})
    disk = json.load(open(activeban.STATE_PATH))
    check("R33 applied merge onto reloaded state, no resurrection",
          ok and MAC not in d.state.data["bans"]
          and MAC not in disk["bans"])
    # Unconfirmable state: candidate commit must not overwrite disk,
    # and reconcile must not start external operations.
    with open(activeban.STATE_PATH, "w") as f:
        f.write("{broken")
    d._halted = True
    with d.state.lock:
        cand = d._candidate()
        cand["bans"][MAC] = {"pihole": {"origin": "machine"}}
        committed = d._commit(cand)
    res = d.reconcile_once()
    check("R33 unconfirmable: no overwrite, no external op started",
          committed is False and d._halted
          and open(activeban.STATE_PATH).read() == "{broken"
          and all(v["confirmed"] is False
                  and v["check"] == "halted" for v in res.values())
          and fake_targets(tmp, "pihole") == {})

print("%d/%d passed" % (passed, passed + failed))
sys.exit(1 if failed else 0)
