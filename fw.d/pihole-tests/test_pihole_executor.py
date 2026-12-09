#!/usr/bin/env python3
"""Stub-based tests for the Pi-hole independent executor
(fw.d/activeban-pihole): check read-back (R05) and opt-in IP
targets (R20), delegating to the pair scripts.

Reuses the fake Pi-hole v6 API from test_pihole_pair.py and runs the
actual executor + pair scripts as subprocesses against it.

Run: python3 test_pihole_executor.py   (exit 0 = all passed)
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from test_pihole_pair import FakePihole, MAC, PASSWORD, GROUP  # noqa: E402

EXECUTOR = os.path.join(HERE, "..", "activeban-pihole")
BAN = os.path.join(HERE, "..", "activeban-ban-pihole")
RELEASE = os.path.join(HERE, "..", "activeban-release-pihole")
IP_TARGET = "192.168.20.216"
OTHER_MAC = "AA:BB:CC:DD:EE:02"


class Ctx:
    def __init__(self, ip_targets=False, password=PASSWORD):
        self.fakes = [FakePihole(password).start() for _ in range(2)]
        self.tmp = tempfile.mkdtemp(prefix="pihole-executor-test-")
        self.conf = os.path.join(self.tmp, "fw-target.conf")
        self.write_conf(ip_targets, password)

    def write_conf(self, ip_targets=False, password=PASSWORD):
        urls = " ".join(f.url for f in self.fakes)
        with open(self.conf, "w", encoding="utf-8") as fh:
            fh.write('PIHOLE_URLS="%s"\n' % urls)
            fh.write('PIHOLE_PASSWORD="%s"\n' % password)
            if ip_targets:
                fh.write('PIHOLE_IP_TARGETS=1\n')

    def run(self, *args):
        env = dict(os.environ)
        env["ACTIVEBAN_TARGET_CONF"] = self.conf
        env["ACTIVEBAN_PIHOLE_BAN_CMD"] = os.path.abspath(BAN)
        env["ACTIVEBAN_PIHOLE_RELEASE_CMD"] = os.path.abspath(RELEASE)
        proc = subprocess.run([sys.executable, EXECUTOR] + list(args),
                              capture_output=True, text=True, env=env,
                              timeout=60)
        payload = None
        lines = [l for l in proc.stdout.splitlines() if l.strip()]
        if lines:
            try:
                payload = json.loads(lines[-1])
            except ValueError:
                payload = None
        return proc.returncode, payload, proc.stdout, proc.stderr

    def check(self):
        return self.run("check")

    def close(self):
        for f in self.fakes:
            f.stop()


RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print("%s %s%s" % ("PASS" if cond else "FAIL", name,
                       (" -- " + detail) if (detail and not cond) else ""))


def targets_of(payload):
    return {(t["type"], t["value"]) for t in payload.get("targets", [])}


# ---------------------------------------------------------------- check
def test_check_no_group_is_empty_ok():
    ctx = Ctx()
    try:
        # An unmanaged client exists; no ban group anywhere yet.
        for f in ctx.fakes:
            f.clients.append({"client": OTHER_MAC, "comment": "",
                              "groups": [0]})
        rc, payload, _out, err = ctx.check()
        check("check no-group rc=0", rc == 0, err)
        check("check no-group status ok, empty targets",
              payload["status"] == "ok" and payload["targets"] == []
              and payload["partial_targets"] == [])
        check("check no-group group_present false on both",
              [i["group_present"] for i in payload["instances"]]
              == [False, False])
    finally:
        ctx.close()


def test_check_both_sides_consistent():
    ctx = Ctx()
    try:
        rc, payload, _o, err = ctx.run("ban", "mac", MAC, "21600")
        check("executor ban mac rc=0", rc == 0, err)
        # Unmanaged client on both sides must not be reported.
        for f in ctx.fakes:
            f.clients.append({"client": OTHER_MAC, "comment": "",
                              "groups": [0]})
        rc, payload, _o, err = ctx.check()
        check("check consistent rc=0", rc == 0, err)
        check("check consistent targets = banned mac only",
              targets_of(payload) == {("mac", MAC)})
        check("check consistent partial empty",
              payload["partial_targets"] == [])
    finally:
        ctx.close()


def test_check_partial_one_side_only():
    ctx = Ctx()
    try:
        rc, _p, _o, err = ctx.run("ban", "mac", MAC, "21600")
        assert rc == 0, err
        # Simulate split state: entry vanished on instance 1.
        ctx.fakes[1].clients = [
            c for c in ctx.fakes[1].clients
            if c["client"].lower() != MAC.lower()]
        rc, payload, _o, err = ctx.check()
        check("check partial rc=0 (both read)", rc == 0, err)
        check("check partial not in targets",
              targets_of(payload) == set())
        partial = payload["partial_targets"]
        check("check partial lists the mac once",
              len(partial) == 1 and partial[0]["type"] == "mac"
              and partial[0]["value"] == MAC)
        check("check partial present/missing instances named",
              partial[0]["present_on"] == [ctx.fakes[0].url]
              and partial[0]["exclusive_on"] == [ctx.fakes[0].url]
              and partial[0]["missing_on"] == [ctx.fakes[1].url]
              and partial[0]["unreachable_on"] == [])
    finally:
        ctx.close()


def test_check_partial_non_exclusive():
    ctx = Ctx()
    try:
        rc, _p, _o, err = ctx.run("ban", "mac", MAC, "21600")
        assert rc == 0, err
        # One side keeps another group too: allow entries there can
        # defeat the deny-all, so it is not confirmed enforced.
        f = ctx.fakes[1]
        other = f.add_group("other")
        f.client_entry(MAC)["groups"].append(other)
        rc, payload, _o, err = ctx.check()
        check("check non-exclusive rc=0", rc == 0, err)
        check("check non-exclusive is partial, not target",
              targets_of(payload) == set()
              and len(payload["partial_targets"]) == 1
              and payload["partial_targets"][0]["present_on"]
              == [ctx.fakes[0].url, ctx.fakes[1].url]
              and payload["partial_targets"][0]["exclusive_on"]
              == [ctx.fakes[0].url])
    finally:
        ctx.close()


def test_check_unreachable_is_unknown():
    ctx = Ctx()
    try:
        rc, _p, _o, err = ctx.run("ban", "mac", MAC, "21600")
        assert rc == 0, err
        down_url = ctx.fakes[1].url
        ctx.fakes[1].stop()
        rc, payload, out, err = ctx.check()
        check("check unreachable rc=4", rc == 4)
        check("check unreachable status unknown, targets empty",
              payload["status"] == "unknown"
              and payload["targets"] == [])
        check("check unreachable instance named",
              [u["instance"] for u in payload["unreachable_instances"]]
              == [down_url])
        partial = payload["partial_targets"]
        check("check unreachable observed state still reported",
              len(partial) == 1 and partial[0]["value"] == MAC
              and partial[0]["present_on"] == [ctx.fakes[0].url]
              and partial[0]["unreachable_on"] == [down_url])
        check("check unreachable: password not leaked",
              PASSWORD not in out and PASSWORD not in err)
    finally:
        ctx.close()


def test_check_bad_password_is_unknown_not_empty():
    ctx = Ctx()
    try:
        ctx.write_conf(password="wrong-password")
        rc, payload, out, err = ctx.check()
        check("check bad-password rc=4 unknown",
              rc == 4 and payload["status"] == "unknown")
        check("check bad-password: password not leaked",
              "wrong-password" not in out
              and "wrong-password" not in err)
    finally:
        ctx.close()


# ------------------------------------------------------------- ip targets
def test_ip_disabled_is_not_applicable():
    ctx = Ctx(ip_targets=False)
    try:
        rc, payload, _o, _e = ctx.run("ban", "ip", IP_TARGET, "21600")
        check("ip ban disabled rc=3 not_applicable",
              rc == 3 and payload["status"] == "not_applicable")
        check("ip ban disabled creates nothing",
              all(f.client_entry(IP_TARGET) is None
                  for f in ctx.fakes))
        # Release is never gated by the flag (R10 rule): turning it
        # off must not strand an existing IP ban.
        rc, payload, _o, _e = ctx.run("release", "ip", IP_TARGET)
        check("ip release works even when flag disabled",
              rc == 0 and payload["status"] == "ok")
    finally:
        ctx.close()


def test_ip_enabled_ban_release_and_check():
    ctx = Ctx(ip_targets=True)
    try:
        rc, payload, _o, err = ctx.run("ban", "ip", IP_TARGET, "21600")
        check("ip ban enabled rc=0", rc == 0, err)
        ok = True
        for f in ctx.fakes:
            gid = f.group_id(GROUP)
            entry = f.client_entry(IP_TARGET)
            ok = ok and entry is not None and entry["groups"] == [gid]
        check("ip ban: ip client exclusively in ban group on both", ok)
        rc, _p, _o, err = ctx.run("ban", "ip", IP_TARGET, "21600")
        check("ip ban idempotent rc=0", rc == 0, err)

        rc, payload, _o, err = ctx.check()
        check("check reports ip target as type ip",
              rc == 0 and targets_of(payload) == {("ip", IP_TARGET)})

        # Disabling the flag must not hide the existing ban.
        ctx.write_conf(ip_targets=False)
        rc, payload, _o, err = ctx.check()
        check("check still reports ip target while disabled",
              rc == 0 and targets_of(payload) == {("ip", IP_TARGET)})
        ctx.write_conf(ip_targets=True)

        rc, payload, _o, err = ctx.run("release", "ip", IP_TARGET)
        check("ip release enabled rc=0", rc == 0, err)
        check("ip release: entry gone on both",
              all(f.client_entry(IP_TARGET) is None
                  for f in ctx.fakes))
        rc, payload, _o, err = ctx.check()
        check("check empty after ip release",
              rc == 0 and payload["targets"] == [])
    finally:
        ctx.close()


def test_ip_bad_values_rejected():
    ctx = Ctx(ip_targets=True)
    try:
        for bad in ("192.168.20.0/24", "not-an-ip", "127.0.0.1",
                    "169.254.1.1"):
            rc, payload, _o, _e = ctx.run("ban", "ip", bad, "21600")
            check("ip ban %r rc=64" % bad, rc == 64)
    finally:
        ctx.close()


def main():
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    for t in tests:
        t()
    failed = [n for n, ok in RESULTS if not ok]
    print("---")
    print("%d/%d checks passed" % (len(RESULTS) - len(failed),
                                   len(RESULTS)))
    if failed:
        print("FAILED: %s" % ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
