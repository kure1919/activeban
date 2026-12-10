#!/usr/bin/env python3
"""Implementation review R41-R45 acceptance tests.

R41 flap accumulation is per episode (MAC/trigger_class/req), not
per executor release; R42 a duplicate REPORT must not change
verification material without a generation bump; R43 commit-unknown
during identification must not start new physical operations from
unconfirmed memory; R44 a confirmed result is revalidated against
the current command set when published; R45 the daemon's
verification_hold is respected by verify-loop.
"""
import copy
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
    print(json.dumps({"status": "ok", "targets": targets}))
    sys.exit(0)
ttype, target = sys.argv[2], sys.argv[3]
d = load()
key = ttype + ":" + target
if op == "ban":
    d[key] = int(time.time()) + int(sys.argv[4])
elif op == "release":
    d.pop(key, None)
save(d)
print(json.dumps({"status": "ok"}))
'''

MAC = "AA:BB:CC:DD:EE:10"
MAC2 = "AA:BB:CC:DD:EE:11"
PROTECTED = "AA:BB:CC:DD:EE:99"
NEIGH = ("192.168.20.50 dev br-lan.20 lladdr aa:bb:cc:dd:ee:10 "
         "REACHABLE\n")
passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)


def make_daemon(tmp, neigh=None, extra_policy=None):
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
    collector = {
        "neigh_path": os.path.join(tmp, "router_neigh.txt"),
        "interfaces": {"br-lan.20": ["192.168.20.0/24"]},
        "freshness_seconds": 900,
        "allowed_cidrs": ["192.168.20.0/24"],
        "static_protected_ips": ["192.168.20.1"],
    }
    policy = {
        "lang": "en", "cooldown_hours": 24,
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
            "nft-wan": {"enabled": True, "command": scripts["nft-wan"]},
        },
        "collector": collector,
    }
    if extra_policy:
        policy.update(extra_policy)
    if neigh is not None:
        with open(collector["neigh_path"], "w") as f:
            f.write(neigh)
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


def ban_both(d, **kw):
    return d.handle("machine",
                    report(ip="192.168.20.50",
                           executors=["pihole", "nft-wan"], **kw),
                    detector_id="det-a")


def release(d, executors=None, mac=MAC):
    msg = {"cmd": "release", "mac": mac}
    if executors is not None:
        msg["executors"] = executors
    return d.handle("human", msg)


def count(d, mac=MAC, tclass="normal"):
    return d.state.data["cooldowns"].get(mac, {}).get(
        tclass, {}).get("count")


def expire_cooldown(d, mac=MAC):
    with d.state.lock:
        cand = d._candidate()
        for rec in cand["cooldowns"].get(mac, {}).values():
            rec["until"] = int(time.time()) - 1
        d._commit(cand)
    d.tick()


def pending(d, mac=MAC):
    return [p for p in d.handle("llm", {"cmd": "pending"})["pending"]
            if p["mac"] == mac]


def setup_verify(tmp, prompts):
    key = os.path.join(tmp, "key")
    with open(key, "w") as f:
        f.write("test-key")
    mapping = {}
    for detector_id, content in prompts.items():
        path = os.path.join(tmp, "prompt-%s.txt" % detector_id)
        with open(path, "w") as f:
            f.write(content)
        mapping[detector_id] = path
    activeban.LLM_CONF = os.path.join(tmp, "llm.json")
    with open(activeban.LLM_CONF, "w") as f:
        json.dump({"api_key_file": key, "model": "m",
                   "profiles_file": os.path.join(tmp, "no-profiles.json"),
                   "detector_prompts": mapping}, f)
    return mapping


def run_verify_loop(d, decide):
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


# --- 1: R41 same req, bulk vs individual release counts once ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    ban_both(d)
    check("1 setup: both executors share one req",
          d.state.data["bans"][MAC]["pihole"]["req"]
          == d.state.data["bans"][MAC]["nft-wan"]["req"])
    check("1 bulk release counts 1, no hold",
          release(d)["ok"] and count(d) == 1
          and MAC not in d.state.data["holds"]
          and MAC not in d.state.data["bans"])
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    ban_both(d)
    check("1 individual release #1 counts 1",
          release(d, ["pihole"])["ok"] and count(d) == 1)
    check("1 individual release #2 same req still 1, no hold",
          release(d, ["nft-wan"])["ok"] and count(d) == 1
          and MAC not in d.state.data["holds"])

# --- 2: R41 different reqs count independently, bulk included ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", report(), detector_id="det-a")
    d.handle("machine",
             report(ip="192.168.20.50", executors=["nft-wan"]),
             detector_id="det-a")
    check("2 setup: executors have different reqs",
          d.state.data["bans"][MAC]["pihole"]["req"]
          != d.state.data["bans"][MAC]["nft-wan"]["req"])
    check("2 bulk release of 2 episodes counts 2 and holds",
          release(d)["ok"] and count(d) == 2
          and MAC in d.state.data["holds"])
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", report(), detector_id="det-a")
    d.handle("machine",
             report(ip="192.168.20.50", executors=["nft-wan"]),
             detector_id="det-a")
    check("2 individual releases count 1 then 2",
          release(d, ["pihole"])["ok"] and count(d) == 1
          and MAC not in d.state.data["holds"]
          and release(d, ["nft-wan"])["ok"] and count(d) == 2
          and MAC in d.state.data["holds"])

# --- 3: R41 restart between individual releases ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    ban_both(d)
    req = d.state.data["bans"][MAC]["pihole"]["req"]
    release(d, ["pihole"])
    disk = json.load(open(activeban.STATE_PATH))
    check("3 counted episode persisted with the release",
          disk["cooldowns"][MAC]["normal"]["count"] == 1
          and disk["cooldowns"][MAC]["normal"]["counted"]
          == ["req:" + req]
          and "pihole" not in disk["bans"][MAC])
    d = make_daemon(tmp)  # restart: same state file
    check("3 after restart, second executor does not recount",
          release(d, ["nft-wan"])["ok"] and count(d) == 1
          and MAC not in d.state.data["holds"])

# --- 3b: R41 legacy records without req ---
def inject_legacy(d, banned_ats):
    with d.state.lock:
        cand = d._candidate()
        cand["bans"][MAC] = {}
        for eid, banned_at in banned_ats.items():
            cand["bans"][MAC][eid] = {
                "mac": MAC, "executor": eid, "origin": "machine",
                "trigger": "behavior", "trigger_class": "normal",
                "reason": "old", "evidence": {"n": 1},
                "banned_at": banned_at,
                "expires_at": int(time.time()) + 3600,
                "device": {}, "targets": []}
        d._commit(cand)


with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    now_s = int(time.time())
    inject_legacy(d, {"pihole": now_s, "nft-wan": now_s})
    check("3b same legacy episode individual releases count once",
          release(d, ["pihole"])["ok"] and count(d) == 1
          and release(d, ["nft-wan"])["ok"] and count(d) == 1
          and MAC not in d.state.data["holds"])
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    now_s = int(time.time())
    inject_legacy(d, {"pihole": now_s - 1000, "nft-wan": now_s})
    check("3b unrelated legacy commands are not lumped together",
          release(d)["ok"] and count(d) == 2
          and MAC in d.state.data["holds"])

# --- 4: R41 cooldown expiry keeps accumulation; unhold resets ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    ban_both(d)
    release(d, ["pihole"])
    expire_cooldown(d)
    cd = d.state.data["cooldowns"][MAC]["normal"]
    check("4 until expiry keeps count and dedup info",
          cd["count"] == 1 and cd["until"] <= time.time()
          and len(cd["counted"]) == 1)
    check("4 remaining executor after expiry still not recounted",
          release(d, ["nft-wan"])["ok"] and count(d) == 1
          and MAC not in d.state.data["holds"])
    expire_cooldown(d)
    d.handle("machine", report(), detector_id="det-a")
    check("4 next episode reaches threshold 2 and holds",
          release(d, ["pihole"])["ok"] and count(d) == 2
          and MAC in d.state.data["holds"])
    check("4 unhold resets accumulation and dedup info",
          d.handle("human", {"cmd": "unhold", "mac": MAC})["ok"]
          and MAC not in d.state.data["holds"]
          and MAC not in d.state.data["cooldowns"])
    d.handle("machine", report(), detector_id="det-a")
    check("4 after unhold count restarts at 1",
          release(d, ["pihole"])["ok"] and count(d) == 1
          and MAC not in d.state.data["holds"])

# --- 5: R41 test / TTL / save failure / release retry ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    ban_both(d, trigger="canary")
    check("5 test class individual releases add nothing",
          release(d, ["pihole"])["ok"]
          and release(d, ["nft-wan"])["ok"]
          and MAC not in d.state.data["cooldowns"]
          and MAC not in d.state.data["holds"])
    d.handle("machine", report(), detector_id="det-a")
    with d.state.lock:
        cand = d._candidate()
        cand["bans"][MAC]["pihole"]["expires_at"] = \
            int(time.time()) - 1
        d._commit(cand)
    d.tick()
    check("5 TTL expiry adds nothing",
          MAC not in d.state.data["bans"]
          and MAC not in d.state.data["cooldowns"])
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    ban_both(d)
    orig_save = activeban.State.save_data

    def failing_save(data):
        raise OSError("disk full")

    activeban.State.save_data = staticmethod(failing_save)
    try:
        res = release(d, ["pihole"])
    finally:
        activeban.State.save_data = orig_save
    check("5 save failure: release not accepted, nothing counted",
          not res["ok"] and "pihole" in d.state.data["bans"][MAC]
          and MAC not in d.state.data["cooldowns"])
    check("5 retry after save failure counts exactly once",
          release(d, ["pihole"])["ok"] and count(d) == 1
          and not release(d, ["pihole"])["ok"] and count(d) == 1
          and release(d, ["nft-wan"])["ok"] and count(d) == 1
          and MAC not in d.state.data["holds"])
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    ban_both(d)
    orig_save = activeban.State.save_data

    def save_then_unknown(data):
        orig_save(data)
        raise activeban.CommitUnknownError("dir fsync failed")

    activeban.State.save_data = staticmethod(save_then_unknown)
    try:
        res = release(d, ["pihole"])
    finally:
        activeban.State.save_data = orig_save
    disk = json.load(open(activeban.STATE_PATH))
    check("5 commit-unknown: disk has release+count1, memory old",
          not res["ok"] and d._halted
          and "pihole" not in disk["bans"][MAC]
          and disk["cooldowns"][MAC]["normal"]["count"] == 1
          and "pihole" in d.state.data["bans"][MAC])
    check("5 retry after reload does not recount the episode",
          not release(d, ["pihole"])["ok"] and count(d) == 1
          and release(d, ["nft-wan"])["ok"] and count(d) == 1
          and MAC not in d.state.data["holds"])

# --- 6: R42 A -> B -> A resend keeps material at same gen ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", report(reason="A", evidence={"n": 1}),
             detector_id="det-a")
    d.handle("machine", report(reason="B", evidence={"n": 2}),
             detector_id="det-a")
    pend = pending(d)[0]
    material = activeban._verification_material(pend)
    check("6 setup gen=2 with B material",
          pend["gen"] == 2 and pend["reason"] == "B"
          and pend["evidence"] == {"n": 2}
          and len(pend["reports"]) == 2)
    d.handle("machine", report(reason="A", evidence={"n": 1}),
             detector_id="det-a")
    pend = pending(d)[0]
    rec = d.state.data["bans"][MAC]["pihole"]
    check("6 A resend: gen, reason, evidence, reports unchanged",
          pend["gen"] == 2 and rec["reason"] == "B"
          and rec["evidence"] == {"n": 2}
          and len(rec["reports"]) == 2
          and activeban._verification_material(pend) == material)
    check("6 stale gen=1 verdict refused, gen=2 keep accepted",
          not d.handle("llm", {"cmd": "verdict", "mac": MAC,
                               "req": pend["req"], "gen": 1,
                               "executors": ["pihole"],
                               "verdict": "release"})["ok"]
          and MAC in d.state.data["bans"]
          and d.handle("llm", {"cmd": "verdict", "mac": MAC,
                               "req": pend["req"], "gen": 2,
                               "executors": ["pihole"],
                               "verdict": "keep"})["ok"])
    d.handle("machine", report(reason="C", evidence={}),
             detector_id="det-a")
    rec = d.state.data["bans"][MAC]["pihole"]
    check("6 empty evidence: top level matches latest report",
          rec["gen"] == 3 and rec["reason"] == "C"
          and rec["evidence"] == {}
          and rec["reports"][-1]["evidence"] == {}
          and rec["verified"] is None)
    d.handle("machine", report(reason="B", evidence={"n": 2}),
             detector_id="det-a")
    rec = d.state.data["bans"][MAC]["pihole"]
    check("6 B resend after C: material stays C at gen=3",
          rec["gen"] == 3 and rec["reason"] == "C"
          and rec["evidence"] == {} and len(rec["reports"]) == 3)

# --- 7: R42 ip change bumps gen and rejects old verdict ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine",
             report(ip="192.168.20.50", reason="A",
                    evidence={"n": 1}),
             detector_id="det-a")
    pend = pending(d)[0]
    d.handle("machine",
             report(ip="192.168.20.50", reason="A",
                    evidence={"n": 1}),
             detector_id="det-a")
    check("7 same report + same ip: gen unchanged",
          d.state.data["bans"][MAC]["pihole"]["gen"] == 1)
    check("7 verdict keep at gen=1",
          d.handle("llm", {"cmd": "verdict", "mac": MAC,
                           "req": pend["req"], "gen": 1,
                           "executors": ["pihole"],
                           "verdict": "keep"})["ok"])
    d.handle("machine",
             report(ip="192.168.20.51", reason="A",
                    evidence={"n": 1}),
             detector_id="det-a")
    rec = d.state.data["bans"][MAC]["pihole"]
    check("7 ip change: gen bumped, verified reset, reverify queued",
          rec["gen"] == 2 and rec["ip"] == "192.168.20.51"
          and rec["verified"] is None
          and rec["reverify_count"] == 1
          and len(rec["reports"]) == 1)
    check("7 old-gen verdict refused after ip change",
          not d.handle("llm", {"cmd": "verdict", "mac": MAC,
                               "req": pend["req"], "gen": 1,
                               "executors": ["pihole"],
                               "verdict": "release"})["ok"]
          and MAC in d.state.data["bans"]
          and pending(d)[0]["gen"] == 2)

# --- 8: R42 identical resend consumes no report slot / TTL only ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", report(ttl=3600, reason="A",
                               evidence={"n": 1}),
             detector_id="det-a")
    exp1 = d.state.data["bans"][MAC]["pihole"]["expires_at"]
    for _ in range(12):
        d.handle("machine", report(ttl=7200, reason="A",
                                   evidence={"n": 1}),
                 detector_id="det-a")
    rec = d.state.data["bans"][MAC]["pihole"]
    check("8 resends: one report, gen=1, not truncated, TTL extended",
          len(rec["reports"]) == 1 and rec["gen"] == 1
          and rec["reports_truncated"] is False
          and rec["expires_at"] > exp1 + 3000)

# --- 9: R42 provisional merge + per-executor material ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine",
             report(ip="192.168.20.50", executors=["nft-wan"],
                    reason="A", evidence={"n": 1}),
             detector_id="det-a")
    res = d.handle("machine",
                   {"cmd": "report", "ip": "192.168.20.100",
                    "trigger": "behavior", "reason": "P",
                    "evidence": {"p": 1}, "ttl": 3600},
                   detector_id="det-a")
    check("9 provisional created", res["ok"] and res.get("provisional"))
    with open(os.path.join(tmp, "router_neigh.txt"), "w") as f:
        f.write(NEIGH + "192.168.20.100 dev br-lan.20 lladdr "
                "aa:bb:cc:dd:ee:10 REACHABLE\n")
    d.tick()
    rec = d.state.data["bans"][MAC]["nft-wan"]
    check("9 merge appends report, gen+1, top level is latest",
          not d.state.data["provisional"] and rec["gen"] == 2
          and [r["reason"] for r in rec["reports"]] == ["A", "P"]
          and rec["reason"] == "P" and rec["evidence"] == {"p": 1})
    pend = pending(d)[0]
    check("9 pre-merge gen verdict refused",
          not d.handle("llm", {"cmd": "verdict", "mac": MAC,
                               "req": pend["req"], "gen": 1,
                               "executors": ["nft-wan"],
                               "verdict": "release"})["ok"])
    # Duplicate material arriving via another provisional merge.
    d.handle("machine",
             {"cmd": "report", "ip": "192.168.20.101",
              "trigger": "behavior", "reason": "P",
              "evidence": {"p": 1}, "ttl": 3600},
             detector_id="det-a")
    with open(os.path.join(tmp, "router_neigh.txt"), "w") as f:
        f.write(NEIGH
                + "192.168.20.100 dev br-lan.20 lladdr "
                  "aa:bb:cc:dd:ee:10 REACHABLE\n"
                + "192.168.20.101 dev br-lan.20 lladdr "
                  "aa:bb:cc:dd:ee:10 REACHABLE\n")
    d.tick()
    rec = d.state.data["bans"][MAC]["nft-wan"]
    check("9 duplicate merge: gen and material unchanged",
          not d.state.data["provisional"] and rec["gen"] == 2
          and rec["reason"] == "P" and rec["evidence"] == {"p": 1}
          and len(rec["reports"]) == 2)
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    # Provisional extension path obeys the same invariant.
    for reason, ev in (("P", {"p": 1}), ("Q", {"q": 2}),
                       ("P", {"p": 1})):
        d.handle("machine",
                 {"cmd": "report", "ip": "192.168.20.100",
                  "trigger": "behavior", "reason": reason,
                  "evidence": ev, "ttl": 3600},
                 detector_id="det-a")
    prov = next(iter(d.state.data["provisional"].values()))
    check("9 provisional A->B->A: material stays B at gen=2",
          prov["gen"] == 2 and prov["reason"] == "Q"
          and prov["evidence"] == {"q": 2}
          and len(prov["reports"]) == 2)
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    ban_both(d, reason="A", evidence={"n": 1})
    d.handle("machine", report(reason="B", evidence={"n": 2}),
             detector_id="det-a")  # pihole only
    d.handle("machine", report(reason="A", evidence={"n": 1}),
             detector_id="det-a")  # duplicate for pihole
    cmds = d.state.data["bans"][MAC]
    check("9 per-executor: pihole gen=2/B, nft-wan gen=1/A",
          cmds["pihole"]["gen"] == 2
          and cmds["pihole"]["reason"] == "B"
          and cmds["pihole"]["evidence"] == {"n": 2}
          and cmds["nft-wan"]["gen"] == 1
          and cmds["nft-wan"]["reason"] == "A"
          and cmds["nft-wan"]["evidence"] == {"n": 1})

# --- 10: R43 commit-unknown during identification ---
def inject_unknown_during_ident(d, on_call, disk_data):
    """Replace d._ident so that the on_call-th call simulates a
    commit-unknown (disk differs, halted) during identification."""
    orig_ident = d._ident
    calls = []

    def ident():
        calls.append(1)
        snap = orig_ident()
        if len(calls) == on_call:
            with open(activeban.STATE_PATH, "w") as f:
                json.dump(disk_data, f)
            d._halted = True
        return snap

    d._ident = ident
    return orig_ident


with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", report(), detector_id="det-a")
    disk = copy.deepcopy(d.state.data)
    disk["bans"] = {}  # the unknown commit was a release
    # Call 1 = reconcile start, call 2 = _latest_desired.
    orig = inject_unknown_during_ident(d, 2, disk)
    res = d.reconcile_once()
    d._ident = orig
    check("10 BAN: unknown during ident starts no operation",
          fake_targets(tmp, "pihole") == {}
          and res["pihole"]["confirmed"] is False
          and res["pihole"]["status"] == "pending"
          and MAC not in d.state.data["bans"])
    res = d.reconcile_once()
    check("10 BAN: next pass converges on confirmed state",
          res["pihole"]["confirmed"] is True
          and fake_targets(tmp, "pihole") == {})
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", report(), detector_id="det-a")
    disk = copy.deepcopy(d.state.data)
    disk["bans"] = {}
    orig = inject_unknown_during_ident(d, 1, disk)
    res = d.reconcile_once()
    d._ident = orig
    check("10 BAN: unknown at pass-start ident starts no operation",
          fake_targets(tmp, "pihole") == {}
          and res["pihole"]["confirmed"] is False
          and res["pihole"]["status"] == "pending"
          and MAC not in d.state.data["bans"])
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", report(), detector_id="det-a")
    d.reconcile_once()
    check("10 setup applied", ("mac:" + MAC)
          in fake_targets(tmp, "pihole"))
    disk = copy.deepcopy(d.state.data)  # unknown commit: re-ban
    release(d, ["pihole"])
    orig = inject_unknown_during_ident(d, 2, disk)
    res = d.reconcile_once()
    d._ident = orig
    check("10 RELEASE: unknown during ident starts no operation",
          ("mac:" + MAC) in fake_targets(tmp, "pihole")
          and res["pihole"]["confirmed"] is False
          and res["pihole"]["status"] == "pending"
          and MAC in d.state.data["bans"])
    res = d.reconcile_once()
    check("10 RELEASE: next pass keeps confirmed ban applied",
          res["pihole"]["confirmed"] is True
          and ("mac:" + MAC) in fake_targets(tmp, "pihole"))

# --- 11: R43 in-flight I/O result lands only in applied cache ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", report(), detector_id="det-a")
    orig_operate = d.runner.operate
    started = threading.Event()
    unblock = threading.Event()
    outcome = {}

    def blocking_operate(eid, op, ttype, target, **kw):
        if op == "ban":
            started.set()
            unblock.wait(10)
        return orig_operate(eid, op, ttype, target, **kw)

    d.runner.operate = blocking_operate
    thread = threading.Thread(
        target=lambda: outcome.setdefault("res", d.reconcile_once()))
    thread.start()
    check("11 external op in flight", started.wait(5))
    orig_save = activeban.State.save_data

    def save_then_unknown(data):
        orig_save(data)
        raise activeban.CommitUnknownError("dir fsync failed")

    activeban.State.save_data = staticmethod(save_then_unknown)
    try:
        res = release(d, ["pihole"])
    finally:
        activeban.State.save_data = orig_save
    check("11 release commit unknown while I/O in flight",
          not res["ok"] and d._halted)
    unblock.set()
    thread.join(10)
    disk = json.load(open(activeban.STATE_PATH))
    check("11 completion merges into applied only, ban not revived",
          not thread.is_alive()
          and outcome["res"]["pihole"]["confirmed"] is False
          and MAC not in d.state.data["bans"]
          and MAC not in disk["bans"]
          and ("mac:" + MAC)
          in disk["applied"]["pihole"]["targets"]
          and ("mac:" + MAC) in fake_targets(tmp, "pihole"))
    d.runner.operate = orig_operate
    res = d.reconcile_once()
    check("11 next pass releases physically, confirmed=true",
          res["pihole"]["confirmed"] is True
          and fake_targets(tmp, "pihole") == {})

# --- 12/13: R44 confirmed revalidation at publication/status ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    ban_both(d)
    res = d.reconcile_once()
    check("12 setup both confirmed",
          res["pihole"]["confirmed"] is True
          and res["nft-wan"]["confirmed"] is True)
    orig_check = d.runner.check
    armed = [True]
    seen = {}

    def check_hook(eid, **kw):
        if armed[0] and eid == "nft-wan":
            armed[0] = False
            # Command change for the already-reconciled executor
            # while the later executor is being reconciled.
            d.handle("machine", report(mac=MAC2), detector_id="det-a")
            seen["status"] = d.handle(
                "human", {"cmd": "status"})["reconcile"]
        return orig_check(eid, **kw)

    d.runner.check = check_hook
    res = d.reconcile_once()
    d.runner.check = orig_check
    check("12 status during later reconcile drops old confirmed",
          seen["status"]["pihole"]["confirmed"] is False
          and seen["status"]["pihole"]["status"] == "pending"
          and seen["status"]["nft-wan"]["confirmed"] is True)
    check("12 published result drops old confirmed, other kept",
          res["pihole"]["confirmed"] is False
          and res["pihole"]["status"] == "pending"
          and res["nft-wan"]["confirmed"] is True
          and ("mac:" + MAC2) not in fake_targets(tmp, "pihole"))
    st = d.handle("human", {"cmd": "status"})["reconcile"]
    check("12 status after pass still pending for changed executor",
          st["pihole"]["confirmed"] is False
          and st["pihole"]["status"] == "pending")
    res = d.reconcile_once()
    st = d.handle("human", {"cmd": "status"})["reconcile"]
    check("13 next pass converges: confirmed returns",
          res["pihole"]["confirmed"] is True
          and st["pihole"]["confirmed"] is True
          and st["pihole"]["status"] == "applied"
          and ("mac:" + MAC2) in fake_targets(tmp, "pihole"))
    # Command change after the pass: status must not keep confirmed.
    release(d, ["pihole"], mac=MAC2)
    st = d.handle("human", {"cmd": "status"})["reconcile"]
    check("12 release after pass drops confirmed in status",
          st["pihole"]["confirmed"] is False
          and st["pihole"]["status"] == "pending"
          and st["nft-wan"]["confirmed"] is True)
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    ban_both(d, ttl=3600)
    d.reconcile_once()
    orig_now = activeban.now
    activeban.now = lambda: orig_now() + 3700  # past expiry
    try:
        st = d.handle("human", {"cmd": "status"})["reconcile"]
    finally:
        activeban.now = orig_now
    check("12 expiry (desired change) drops confirmed in status",
          st["pihole"]["confirmed"] is False
          and st["pihole"]["status"] == "pending"
          and st["nft-wan"]["confirmed"] is False)
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    ban_both(d)
    d.reconcile_once()
    # Identification change: the target IP now belongs to a
    # protected MAC, so desired excludes it.
    with open(os.path.join(tmp, "router_neigh.txt"), "w") as f:
        f.write("192.168.20.50 dev br-lan.20 lladdr "
                "aa:bb:cc:dd:ee:99 REACHABLE\n")
    st = d.handle("human", {"cmd": "status"})["reconcile"]
    check("12 ident desired change drops nft-wan confirmed only",
          st["nft-wan"]["confirmed"] is False
          and st["nft-wan"]["status"] == "pending"
          and st["pihole"]["confirmed"] is True)

# --- 14/15: R45 daemon verification_hold respected by verify-loop ---
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", report(), detector_id="det-a")
    d.handle("machine", report(mac=MAC2), detector_id="det-b")
    setup_verify(tmp, {"det-a": "Rules A.", "det-b": "Rules B."})
    # Detector registration removed; its prompt file remains.
    d.detectors = {"qdetect2": "det-b"}
    pend = pending(d)
    check("14 daemon holds unregistered detector in pending",
          pend[0]["verification_hold"] == "unknown_detector"
          and pending(d, MAC2)[0]["verification_hold"] is None)
    payloads, ipc = run_verify_loop(d, lambda p: "release")
    check("15 held episode not called, normal episode verified",
          len(payloads) == 1
          and payloads[0]["device"]["mac"] == MAC2
          and MAC2 not in d.state.data["bans"]
          and MAC in d.state.data["bans"]
          and d.state.data["bans"][MAC]["pihole"]["verified"]
          is None)
    # Group rule: any held record holds the whole group, even with
    # a prompt configured for its detector.
    conf = json.load(open(activeban.LLM_CONF))
    hold, prompts = activeban.verification_hold_for_episode(
        [{"verification_hold": None,
          "reports": [{"detector_id": "det-b"}]},
         {"verification_hold": "unknown_detector",
          "reports": [{"detector_id": "det-a"}]}], conf)
    check("14 any held record holds the group, reason passed through",
          hold == "unknown_detector" and prompts is None)
    hold, prompts = activeban.verification_hold_for_episode(
        [{"verification_hold": "reports_truncated",
          "reports": [{"detector_id": "det-a"}]}], conf)
    check("14 truncated hold passed through",
          hold == "reports_truncated" and prompts is None)
    # Hold cleared (registration restored): verification resumes.
    d.detectors = {"qdetect": "det-a", "qdetect2": "det-b"}
    check("15 hold cleared in pending after re-registration",
          pending(d)[0]["verification_hold"] is None)
    payloads, ipc = run_verify_loop(d, lambda p: "release")
    check("15 re-verification after hold clears releases the ban",
          len(payloads) == 1
          and payloads[0]["device"]["mac"] == MAC
          and MAC not in d.state.data["bans"])
with tempfile.TemporaryDirectory() as tmp:
    d = make_daemon(tmp, neigh=NEIGH)
    d.handle("machine", report(), detector_id="det-a")
    setup_verify(tmp, {"det-a": "Rules A."})
    d.detectors = {}
    payloads, ipc = run_verify_loop(d, lambda p: "release")
    check("14 prompt remains but no API call while held; human works",
          payloads == [] and MAC in d.state.data["bans"]
          and release(d, ["pihole"])["ok"]
          and MAC not in d.state.data["bans"])

print("%d/%d passed" % (passed, passed + failed))
sys.exit(1 if failed else 0)
