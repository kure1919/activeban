#!/usr/bin/env python3
"""Unit executor contract tests: multi-unit partial success, external
ban non-interference, 0-unit, response validation, parallelism."""
import json
import os
import sys
import tempfile
import threading
import time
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


FAKE = r'''#!/usr/bin/env python3
import json, os, sys, time
state_path = os.environ["FAKE_STATE"]
def load():
    try: return json.load(open(state_path))
    except Exception: return {}
def save(d): json.dump(d, open(state_path, "w"))
op = sys.argv[1]
units_all = ["u1", "u2"]
if os.path.exists(state_path + ".zero"):
    units_all = []
if op == "check":
    d = load()
    units = []
    for u in units_all:
        if os.path.exists(state_path + ".unknown-" + u):
            units.append({"unit": u, "success": False})
        else:
            units.append({"unit": u, "success": True, "targets": [
                {"type": k.split(":")[0], "value": k.split(":", 1)[1],
                 "expires_at": v}
                for k, v in d.get(u, {}).items()]})
    ok = units and all(u["success"] for u in units)
    print(json.dumps({"status": "ok" if ok else "unknown",
                      "op": "check", "units": units}))
    sys.exit(0 if ok else 4)
ttype, target = sys.argv[2], sys.argv[3]
units = json.loads(sys.argv[sys.argv.index("--units") + 1])
if os.path.exists(state_path + ".na"):
    print(json.dumps({"status": "not_applicable", "op": op,
                      "target_type": ttype, "target": target}))
    sys.exit(3)
d = load(); results = []
for u in units:
    if u not in units_all or os.path.exists(
            state_path + ".fail-" + u):
        results.append({"unit": u, "success": False}); continue
    key = ttype + ":" + target
    if op == "ban":
        d.setdefault(u, {})[key] = int(time.time()) + int(sys.argv[4])
    else:
        d.setdefault(u, {}).pop(key, None)
    results.append({"unit": u, "success": True})
save(d)
derived = "ok" if all(r["success"] for r in results) else \
    "partial" if any(r["success"] for r in results) else "failed"
print(json.dumps({"status": derived, "op": op,
                  "target_type": ttype, "target": target,
                  "results": results}))
sys.exit(0 if derived == "ok" else 1)
'''


def make_daemon(tmp, executors=None, release_unowned=False,
                refresh_ban=False):
    activeban.STATE_PATH = os.path.join(tmp, "state.json")
    activeban.LOG_PATH = os.path.join(tmp, "activeban.log")
    activeban.SPOOL_PATH = os.path.join(tmp, "spool.jsonl")
    activeban.NC_CONF = os.path.join(tmp, "no-nc.json")
    activeban.NOTE_PATH = os.path.join(tmp, "no-note.txt")
    path = os.path.join(tmp, "exec-multi")
    with open(path, "w") as f:
        f.write(FAKE)
    os.chmod(path, 0o755)
    shim = path + ".sh"
    with open(shim, "w") as f:
        f.write('#!/bin/sh\nFAKE_STATE="%s" exec python3 "%s" "$@"\n'
                % (os.path.join(tmp, "fake.json"), path))
    os.chmod(shim, 0o755)
    policy = {
        "lang": "en", "cooldown_hours": 24, "flap_threshold": 99,
        "default_ttl_seconds": 21600, "min_ttl_seconds": 60,
        "max_ttl_seconds": 604800, "do_not_block": [],
        "detectors": {"qdetect": "test-detector"},
        "trigger_classes": {"behavior": "normal", "manual": "manual"},
        "executors": executors or {
            "multi": {"enabled": True, "command": shim,
                      "release_unowned": release_unowned,
                      "refresh_ban_on_reconcile": refresh_ban}},
    }
    return activeban.Daemon(policy), os.path.join(tmp, "fake.json")


def ban(d):
    res = d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 3600,
                             "executors": ["multi"]})
    d.reconcile_once()
    return res


def seed_unowned(state, mac=MAC, units=("u1", "u2")):
    json.dump({u: {"mac:" + mac: int(time.time()) + 3600}
               for u in units}, open(state, "w"))


def ban_with_lost_response(d):
    """BAN は物理的に成功するが daemon には失敗として見える
    （応答消失）。Applied 記録は作られない。"""
    d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 3600,
                       "executors": ["multi"]})
    orig = d.runner.operate

    def operate(eid, op, ttype, target, units, **kw):
        res = orig(eid, op, ttype, target, units, **kw)
        if op == "ban":
            return {"status": "failed",
                    "results": {u: False for u in units},
                    "error": "response lost (injected)"}
        return res

    d.runner.operate = operate
    try:
        d.reconcile_once()
    finally:
        d.runner.operate = orig
    # 次周期: desired 有・present・未所有 -> 静観で confirmed。
    return d.reconcile_once()["multi"]


# partial success: u2 fails, u1 record kept, retry only repairs u2
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp)
    open(state + ".fail-u2", "w").close()
    ban(d)
    res = d.reconcile_once()["multi"]
    applied = d.state.data["applied"]["multi"]["units"]
    check("partial: status partial, not confirmed",
          res["status"] == "partial" and not res["confirmed"])
    check("partial: successful unit recorded, failed not",
          "mac:" + MAC in applied["u1"]["targets"]
          and "u2" not in applied)
    os.unlink(state + ".fail-u2")
    res = d.reconcile_once()["multi"]
    check("partial: retry converges confirmed",
          res["confirmed"] and res["status"] == "applied")
    # release: both units released, entry removed
    d.handle("human", {"cmd": "release", "mac": MAC})
    res = d.reconcile_once()["multi"]
    check("release: confirmed, applied entry removed",
          res["confirmed"] and "multi" not in d.state.data["applied"]
          and json.load(open(state)) == {"u1": {}, "u2": {}})

# external ban: present without applied record is left alone
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp)
    json.dump({"u1": {"mac:" + MAC: int(time.time()) + 3600},
               "u2": {"mac:" + MAC: int(time.time()) + 3600}},
              open(state, "w"))
    res = d.reconcile_once()["multi"]
    check("external: no desired, untouched, no record",
          json.load(open(state))["u1"] != {}
          and "multi" not in d.state.data["applied"])
    ban(d)
    res = d.reconcile_once()["multi"]
    check("external: desired satisfied statically, still no record",
          res["confirmed"]
          and "multi" not in d.state.data["applied"])
    d.handle("human", {"cmd": "release", "mac": MAC})
    d.reconcile_once()
    check("external: release does not remove external ban",
          json.load(open(state))["u1"] != {})

# 0 units: never confirmed with desired
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp)
    open(state + ".zero", "w").close()
    ban(d)
    res = d.reconcile_once()["multi"]
    check("zero units: unknown, not confirmed",
          res["check"] == "unknown" and not res["confirmed"]
          and res["units_observed"] == 0)

# unknown unit: other unit still operates, record retained
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp)
    ban(d)
    d.reconcile_once()
    open(state + ".unknown-u2", "w").close()
    d.handle("human", {"cmd": "release", "mac": MAC})
    res = d.reconcile_once()["multi"]
    applied = d.state.data["applied"]["multi"]["units"]
    check("unknown unit: healthy unit released, record kept",
          "u1" not in applied and "u2" in applied
          and not res["confirmed"]
          and res["unknown_units"] == ["u2"])
    os.unlink(state + ".unknown-u2")
    res = d.reconcile_once()["multi"]
    check("unknown unit: recovery releases and confirms",
          res["confirmed"]
          and "multi" not in d.state.data["applied"])

# not_applicable: no persistent record
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp)
    open(state + ".na", "w").close()
    ban(d)
    res = d.reconcile_once()["multi"]
    check("not_applicable: failed, no applied record",
          not res["confirmed"]
          and "multi" not in d.state.data["applied"])

# R87 release_unowned=false (default): unowned ban is left alone
# even after a human release / with no desired at all.
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp)  # release_unowned defaults False
    seed_unowned(state)
    res = d.reconcile_once()["multi"]
    check("R87 false: unowned ban untouched, no record generated",
          json.load(open(state))["u1"] != {}
          and json.load(open(state))["u2"] != {}
          and "multi" not in d.state.data["applied"]
          and res["confirmed"])

# R87 release_unowned=true: pre-existing unowned ban (present before
# daemon startup) is released; no applied record is generated.
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp, release_unowned=True)
    seed_unowned(state)
    res = d.reconcile_once()["multi"]
    check("R87 true: pre-existing unowned ban released",
          json.load(open(state)) == {"u1": {}, "u2": {}}
          and "multi" not in d.state.data["applied"]
          and res["confirmed"] and res["status"] == "applied")

# R87: desired present + unowned present -> static, never released
# and never adopted into applied, even with release_unowned=true.
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp, release_unowned=True)
    seed_unowned(state)
    ban(d)
    res = d.reconcile_once()["multi"]
    check("R87 true: desired unowned ban kept, not adopted",
          res["confirmed"]
          and json.load(open(state))["u1"] != {}
          and "multi" not in d.state.data["applied"])

# R87: ban response lost, then logical TTL expires -> unowned ban
# is released instead of remaining indefinitely.
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp, release_unowned=True)
    res = ban_with_lost_response(d)
    check("R87 lost response: present, unowned, statically confirmed",
          res["confirmed"]
          and json.load(open(state))["u1"] != {}
          and "multi" not in d.state.data["applied"])
    d.state.data["bans"][MAC]["multi"]["expires_at"] = \
        int(time.time()) - 1
    d.tick()
    res = d.reconcile_once()["multi"]
    check("R87 lost response + TTL expiry: ban released",
          json.load(open(state)) == {"u1": {}, "u2": {}}
          and "multi" not in d.state.data["applied"]
          and res["confirmed"])

# R87: ban response lost, daemon restarts, human releases -> the
# unowned ban is released by the restarted daemon.
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp, release_unowned=True)
    ban_with_lost_response(d)
    d2, state2 = make_daemon(tmp, release_unowned=True)
    check("R87 restart: desired kept, still no applied record",
          MAC in d2.state.data["bans"]
          and "multi" not in d2.state.data["applied"])
    d2.handle("human", {"cmd": "release", "mac": MAC})
    res = d2.reconcile_once()["multi"]
    check("R87 lost response + restart + human release: released",
          json.load(open(state2)) == {"u1": {}, "u2": {}}
          and res["confirmed"])

# R87 false: ban response lost + human release leaves the ban
# (accepted residual risk, e.g. flint-kick with physical TTL).
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp, release_unowned=False)
    ban_with_lost_response(d)
    d.handle("human", {"cmd": "release", "mac": MAC})
    d.reconcile_once()
    check("R87 false: lost-response ban remains after human release",
          json.load(open(state))["u1"] != {})

# R87: CHECK unknown suppresses release on that unit only; the
# healthy unit still releases (multi-unit partial progress).
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp, release_unowned=True)
    seed_unowned(state)
    open(state + ".unknown-u2", "w").close()
    res = d.reconcile_once()["multi"]
    check("R87 unknown unit: healthy released, unknown untouched",
          json.load(open(state))["u1"] == {}
          and json.load(open(state))["u2"] != {}
          and not res["confirmed"]
          and res["unknown_units"] == ["u2"])
    os.unlink(state + ".unknown-u2")
    res = d.reconcile_once()["multi"]
    check("R87 unknown unit recovery: remaining ban released",
          json.load(open(state)) == {"u1": {}, "u2": {}}
          and res["confirmed"])

# R87: RELEASE partial failure is retried by the next CHECK cycle;
# only the failed unit remains and is then released.
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp, release_unowned=True)
    seed_unowned(state)
    open(state + ".fail-u2", "w").close()
    res = d.reconcile_once()["multi"]
    check("R87 release partial: one unit kept, not confirmed",
          res["status"] == "partial" and not res["confirmed"]
          and json.load(open(state))["u1"] == {}
          and json.load(open(state))["u2"] != {}
          and "multi" not in d.state.data["applied"])
    os.unlink(state + ".fail-u2")
    res = d.reconcile_once()["multi"]
    check("R87 release retry: converges confirmed",
          json.load(open(state)) == {"u1": {}, "u2": {}}
          and res["confirmed"])

# R87: a new ban command arriving just before RELEASE execution
# (during CHECK) suppresses the release via desired revalidation.
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp, release_unowned=True)
    seed_unowned(state)
    orig_check = d.runner.check

    def check_then_ban(eid, **kw):
        out = orig_check(eid, **kw)
        d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 3600,
                           "executors": ["multi"]})
        return out

    d.runner.check = check_then_ban
    try:
        d.reconcile_once()
    finally:
        d.runner.check = orig_check
    check("R87 new ban before release: release suppressed",
          json.load(open(state))["u1"] != {}
          and json.load(open(state))["u2"] != {})
    res = d.reconcile_once()["multi"]
    check("R87 new ban before release: desired now static",
          res["confirmed"]
          and "multi" not in d.state.data["applied"])

# R87 retired executor: release_unowned copied into the applied
# entry keeps working after removal from the registry.
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp, release_unowned=True)
    ban(d)
    d.reconcile_once()
    entry = d.state.data["applied"]["multi"]
    check("R87 applied entry carries release_unowned copy",
          entry.get("release_unowned") is True)
    mac2 = "AA:BB:CC:DD:EE:11"
    cur = json.load(open(state))
    for u in ("u1", "u2"):
        cur[u]["mac:" + mac2] = int(time.time()) + 3600
    json.dump(cur, open(state, "w"))
    d.handle("human", {"cmd": "release", "mac": MAC})
    shim = os.path.join(tmp, "exec-multi.sh")
    d2, state2 = make_daemon(tmp, executors={
        "other": {"enabled": True, "command": shim}})
    res = d2.reconcile_once()["multi"]
    check("R87 retired executor: self + unowned bans released",
          json.load(open(state2)) == {"u1": {}, "u2": {}}
          and "multi" not in d2.state.data["applied"]
          and res["confirmed"])

# R93 retiring: enabled=false but still in registry keeps releasing
# self + unowned bans; no new desired is accepted for it.
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp, release_unowned=True)
    ban(d)
    mac2 = "AA:BB:CC:DD:EE:11"
    cur = json.load(open(state))
    for u in ("u1", "u2"):
        cur[u]["mac:" + mac2] = int(time.time()) + 3600
    json.dump(cur, open(state, "w"))
    shim = os.path.join(tmp, "exec-multi.sh")
    d2, state2 = make_daemon(tmp, executors={
        "multi": {"enabled": False, "command": shim,
                  "release_unowned": True}})
    check("R93 disabled executor not permitted for new desired",
          not d2.permitted("multi", MAC))
    d2.tick()
    res = d2.reconcile_once()["multi"]
    check("R93 disabled-in-registry releases self + unowned",
          json.load(open(state2)) == {"u1": {}, "u2": {}}
          and "multi" not in d2.state.data["applied"]
          and res["confirmed"])

# R86 refresh_ban_on_reconcile=false (default): a converged
# self-applied ban is not re-executed on later cycles.
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp)
    ban(d)
    res = d.reconcile_once()["multi"]
    check("R86 false: converged, no re-execution",
          res["confirmed"] and res["ops"] == 0)
    check("R86 false: applied copy is false",
          d.state.data["applied"]["multi"]
          ["refresh_ban_on_reconcile"] is False)

# R86 refresh=true: the self-applied ban is re-executed every
# cycle even though desired/observed/applied agree, using the
# remaining logical TTL; the logical expiry does not move.
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp, refresh_ban=True)
    ban(d)
    want = d.state.data["bans"][MAC]["multi"]["expires_at"]
    # Simulate a short physical expiry (executor-side cap): the
    # next cycle must re-ban and push the physical expiry back out.
    cur = json.load(open(state))
    for u in ("u1", "u2"):
        cur[u]["mac:" + MAC] = int(time.time()) + 10
    json.dump(cur, open(state, "w"))
    calls = []
    orig = d.runner.operate

    def counting(eid, op, ttype, target, units, **kw):
        calls.append((op, tuple(units), kw.get("ttl")))
        return orig(eid, op, ttype, target, units, **kw)

    d.runner.operate = counting
    try:
        res = d.reconcile_once()["multi"]
        res2 = d.reconcile_once()["multi"]
    finally:
        d.runner.operate = orig
    check("R86 true: re-executed every cycle, confirmed",
          res["confirmed"] and res2["confirmed"]
          and res["ops"] == 2 and res2["ops"] == 2
          and [c[0] for c in calls] == ["ban", "ban"]
          and all(set(c[1]) == {"u1", "u2"} for c in calls))
    check("R86 true: ttl is remaining logical ttl",
          all(0 < c[2] <= want - int(time.time()) + 5
              for c in calls))
    check("R86 true: logical expiry unchanged, record kept",
          d.state.data["bans"][MAC]["multi"]["expires_at"] == want
          and d.state.data["applied"]["multi"]["units"]["u1"]
          ["targets"]["mac:" + MAC]["command_expires_at"] == want
          and json.load(open(state))["u1"]["mac:" + MAC]
          > int(time.time()) + 3000)
    check("R86 true: applied copy is true",
          d.state.data["applied"]["multi"]
          ["refresh_ban_on_reconcile"] is True)

# R86 refresh=true: an unowned ban is never refreshed or adopted.
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp, refresh_ban=True)
    seed_unowned(state)
    before = json.load(open(state))
    ban(d)
    res = d.reconcile_once()["multi"]
    check("R86 true: unowned ban not refreshed, not adopted",
          res["confirmed"] and res["ops"] == 0
          and json.load(open(state)) == before
          and "multi" not in d.state.data["applied"])

# R86 refresh=true: after logical TTL expiry the ban is released
# and never re-banned.
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp, refresh_ban=True)
    ban(d)
    d.reconcile_once()
    d.state.data["bans"][MAC]["multi"]["expires_at"] = \
        int(time.time()) - 1
    d.tick()
    calls = []
    orig = d.runner.operate

    def counting2(eid, op, ttype, target, units, **kw):
        calls.append(op)
        return orig(eid, op, ttype, target, units, **kw)

    d.runner.operate = counting2
    try:
        res = d.reconcile_once()["multi"]
        res2 = d.reconcile_once()["multi"]
    finally:
        d.runner.operate = orig
    check("R86 true: TTL expiry releases, no re-ban",
          calls == ["release"]
          and json.load(open(state)) == {"u1": {}, "u2": {}}
          and "multi" not in d.state.data["applied"]
          and res["confirmed"] and res2["ops"] == 0)

# R86 refresh=true: a human release arriving during CHECK wins
# over the planned refresh (desired revalidation); the next
# cycle releases instead of re-banning.
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp, refresh_ban=True)
    ban(d)
    orig_check = d.runner.check

    def check_then_release(eid, **kw):
        out = orig_check(eid, **kw)
        d.handle("human", {"cmd": "release", "mac": MAC})
        return out

    calls = []
    orig = d.runner.operate

    def counting3(eid, op, ttype, target, units, **kw):
        calls.append(op)
        return orig(eid, op, ttype, target, units, **kw)

    d.runner.check = check_then_release
    d.runner.operate = counting3
    try:
        d.reconcile_once()
    finally:
        d.runner.check = orig_check
        d.runner.operate = orig
    check("R86 true: human release during CHECK suppresses refresh",
          calls == [] and json.load(open(state))["u1"] != {})
    res = d.reconcile_once()["multi"]
    check("R86 true: next cycle releases, confirmed",
          res["confirmed"]
          and json.load(open(state)) == {"u1": {}, "u2": {}}
          and "multi" not in d.state.data["applied"])

# R86 refresh=true: CHECK unknown suppresses refresh on that
# unit only; the healthy unit still refreshes. A refresh
# failure on one unit keeps the other unit's record.
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp, refresh_ban=True)
    ban(d)
    open(state + ".unknown-u2", "w").close()
    res = d.reconcile_once()["multi"]
    check("R86 true: unknown unit not refreshed, healthy is",
          res["ops"] == 1 and not res["confirmed"]
          and res["unknown_units"] == ["u2"]
          and "u2" in d.state.data["applied"]["multi"]["units"])
    os.unlink(state + ".unknown-u2")
    open(state + ".fail-u2", "w").close()
    res = d.reconcile_once()["multi"]
    check("R86 true: refresh partial failure keeps records",
          res["status"] == "partial" and not res["confirmed"]
          and "mac:" + MAC in d.state.data["applied"]["multi"]
          ["units"]["u2"]["targets"])
    os.unlink(state + ".fail-u2")
    res = d.reconcile_once()["multi"]
    check("R86 true: refresh retry converges confirmed",
          res["confirmed"] and res["ops"] == 2)

# policy validation: interface/units/legacy keys and bad timeout
for bad in ({"interface": "unit"}, {"units": ["u1"]},
            {"timeout_seconds": "60"}, {"timeout_seconds": True},
            {"timeout_seconds": float("nan")}):
    try:
        activeban.validate_executors({"executors": {
            "x": dict({"enabled": True, "command": "/bin/true"},
                      **bad)}})
        rejected = False
    except ValueError:
        rejected = True
    check("policy rejects %s" % list(bad), rejected)
try:
    activeban.validate_executors(
        {"ban_cmd": "/bin/true", "release_cmd": "/bin/true"})
    rejected = False
except ValueError:
    rejected = True
check("policy without executors rejected", rejected)
reg = activeban.validate_executors({
    "executor_timeout_seconds": 30,
    "executors": {"x": {"command": "/bin/true"},
                  "y": {"command": "/bin/true",
                        "timeout_seconds": 60}}})
check("timeout precedence individual > common",
      reg["x"]["timeout_seconds"] == 30
      and reg["y"]["timeout_seconds"] == 60)
check("R87 release_unowned defaults to false",
      reg["x"]["release_unowned"] is False)
for bad in ("true", 1, 0, None, []):
    try:
        activeban.validate_executors({"executors": {
            "x": {"command": "/bin/true",
                  "release_unowned": bad}}})
        rejected = False
    except ValueError:
        rejected = True
    check("R87 release_unowned rejects non-boolean %r" % (bad,),
          rejected)
reg = activeban.validate_executors({"executors": {
    "x": {"command": "/bin/true", "release_unowned": True}}})
check("R87 release_unowned true accepted",
      reg["x"]["release_unowned"] is True)
bad_state = activeban._empty_state()
bad_state["applied"]["x"] = {"command": "/bin/true", "units": {},
                             "release_unowned": "yes"}
try:
    activeban.validate_state(bad_state)
    rejected = False
except ValueError:
    rejected = True
check("R87 applied release_unowned copy must be boolean", rejected)
check("R86 refresh_ban_on_reconcile defaults to false",
      reg["x"]["refresh_ban_on_reconcile"] is False)
for bad in ("true", 1, 0, None, []):
    try:
        activeban.validate_executors({"executors": {
            "x": {"command": "/bin/true",
                  "refresh_ban_on_reconcile": bad}}})
        rejected = False
    except ValueError:
        rejected = True
    check("R86 refresh_ban_on_reconcile rejects non-boolean %r"
          % (bad,), rejected)
reg = activeban.validate_executors({"executors": {
    "x": {"command": "/bin/true",
          "refresh_ban_on_reconcile": True}}})
check("R86 refresh_ban_on_reconcile true accepted",
      reg["x"]["refresh_ban_on_reconcile"] is True)
bad_state = activeban._empty_state()
bad_state["applied"]["x"] = {"command": "/bin/true", "units": {},
                             "refresh_ban_on_reconcile": "yes"}
try:
    activeban.validate_state(bad_state)
    rejected = False
except ValueError:
    rejected = True
check("R86 applied refresh copy must be boolean", rejected)

# response validation: malformed operate response is all-false
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp)
    orig = d.runner._run_raw
    d.runner._run_raw = lambda argv, timeout: {
        "rc": 0, "error": "",
        "payload": {"status": "ok", "op": "ban",
                    "target_type": "mac", "target": MAC,
                    "results": [{"unit": "u1", "success": True},
                                {"unit": "evil", "success": True}]}}
    res = d.runner.operate("multi", "ban", "mac", MAC, ["u1"], ttl=60)
    check("operate: unknown unit in results distrusts all",
          res["status"] == "failed"
          and res["results"] == {"u1": False})
    d.runner._run_raw = orig

# R88/F38: confirmed RELEASE result survives a save failure; an
# external ban appearing afterwards must not be misreleased.
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp)
    ban(d)
    d.reconcile_once()
    d.handle("human", {"cmd": "release", "mac": MAC})
    orig_save = activeban.State.save_data

    def failing_save(data):
        raise OSError("injected save failure")

    activeban.State.save_data = staticmethod(failing_save)
    try:
        res = d.reconcile_once()["multi"]
        check("R88 release save failure: not confirmed, pending kept",
              not res["confirmed"]
              and "multi" in d._pending_applied
              and d._pending_applied["multi"] is None
              and json.load(open(state)) == {"u1": {}, "u2": {}})
        # External system bans the same target after our release.
        ext = int(time.time()) + 3600
        json.dump({"u1": {"mac:" + MAC: ext},
                   "u2": {"mac:" + MAC: ext}}, open(state, "w"))
        res = d.reconcile_once()["multi"]
        check("R88 save still failing: external ban not released",
              not res["confirmed"]
              and json.load(open(state))["u1"] != {}
              and json.load(open(state))["u2"] != {})
    finally:
        activeban.State.save_data = orig_save
    res = d.reconcile_once()["multi"]
    check("R88 recovery: pending persisted first, external kept",
          res["confirmed"] and "multi" not in d._pending_applied
          and "multi" not in d.state.data["applied"]
          and json.load(open(state))["u1"] != {})

# R88/F38 symmetric: confirmed BAN result survives a save failure.
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp)
    d.handle("human", {"cmd": "ban", "mac": MAC, "ttl": 3600,
                       "executors": ["multi"]})
    orig_save = activeban.State.save_data
    activeban.State.save_data = staticmethod(
        lambda data: (_ for _ in ()).throw(
            OSError("injected save failure")))
    try:
        res = d.reconcile_once()["multi"]
        check("R88 ban save failure: pending kept, not confirmed",
              not res["confirmed"]
              and d._pending_applied.get("multi") is not None
              and "multi" not in d.state.data["applied"])
    finally:
        activeban.State.save_data = orig_save
    res = d.reconcile_once()["multi"]
    check("R88 ban recovery: record persisted, confirmed",
          res["confirmed"] and "multi" not in d._pending_applied
          and "u1" in d.state.data["applied"]["multi"]["units"])

# default timeout exceeds bundled executor budgets (R91)
reg = activeban.validate_executors({"executors": {
    "x": {"command": "/bin/true"}}})
check("R91 default timeout 30s > pihole 24 / nft-wan 25 budgets",
      reg["x"]["timeout_seconds"] == 30.0)

# parallelism: slow executor does not block another
with tempfile.TemporaryDirectory() as tmp:
    d, state = make_daemon(tmp, executors={
        "multi": {"enabled": True,
                  "command": os.path.join(tmp, "exec-multi.sh")},
        "slow": {"enabled": True,
                 "command": os.path.join(tmp, "exec-multi.sh")}})
    orig_check = d.runner.check
    started = threading.Event()
    release_slow = threading.Event()

    def check_hook(eid, **kw):
        if eid == "slow":
            started.set()
            release_slow.wait(10)
        return orig_check(eid, **kw)

    d.runner.check = check_hook
    outcome = {}
    t = threading.Thread(
        target=lambda: outcome.setdefault("res", d.reconcile_once()))
    t.start()
    check("parallel: slow executor started", started.wait(5))
    # multi result must be computable while slow is blocked: run its
    # reconcile directly (same-executor lock is free for multi).
    snap = d._ident()
    with d.state.lock:
        import copy
        data = copy.deepcopy(d.state.data)
    res = d._reconcile_executor("multi", data, snap)
    check("parallel: other executor not blocked",
          res["status"] == "applied")
    release_slow.set()
    t.join(10)
    check("parallel: cycle completes", not t.is_alive())

print("%d/%d passed" % (passed, passed + failed))
sys.exit(1 if failed else 0)
