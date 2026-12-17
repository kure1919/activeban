#!/usr/bin/env python3
"""Unit tests for fw.d/activeban-flint (flint-kick executor).

The executor is loaded as a module and driven through an injected
fake SSH runner, so the Unit IF contract (one unit per AP x BSS),
the per-AP wire format, strict agent-response validation (R80),
per-AP key/known_hosts pinning (R78), the expected-unit source of
truth (R83), fail-closed configuration, and the 1800 s physical
TTL cap are all exercised without touching a live AP.
"""
import contextlib
import io
import json
import os
import subprocess
import tempfile
import threading
import types
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
flint = SourceFileLoader(
    "activeban_flint", str(ROOT / "fw.d" / "activeban-flint")
).load_module()

MAC = "aa:bb:cc:dd:ee:01"
MAC2 = "aa:bb:cc:dd:ee:02"
APS = {"ap-a": "192.168.150.1", "ap-b": "192.168.150.2"}
AP_UNITS = {"ap-a": ["ap-a/phy0-ap0", "ap-a/phy0-ap1"],
            "ap-b": ["ap-b/phy0-ap0"]}
ALL_UNITS = AP_UNITS["ap-a"] + AP_UNITS["ap-b"]
HOST_AP = {host: ap for ap, host in APS.items()}


class FakeSSH:
    """Simulates ssh to the AP agents.

    Default behaviour answers the wire command correctly from the
    per-test state (check_targets / failed_units / config_ok /
    op_success). `overrides[ap]` replaces the answer for one AP:
    a (rc, stdout, stderr) tuple, an exception instance to raise,
    or a callable(wire) -> tuple.
    """

    def __init__(self):
        self.calls = []  # (args, kwargs)
        self.check_targets = {}   # unit -> [mac, ...]
        self.failed_units = set()  # check: success false
        self.config_ok = {}       # ap -> bool (default True)
        self.op_success = {}      # unit -> bool (default True)
        self.overrides = {}       # ap -> tuple | Exception | callable
        self.lock = threading.Lock()

    def __call__(self, args, **kwargs):
        with self.lock:
            self.calls.append((list(args), kwargs))
        dest, wire = args[-2], args[-1]
        ap = HOST_AP[dest.split("@", 1)[1]]
        override = self.overrides.get(ap)
        if override is not None:
            if isinstance(override, Exception):
                raise override
            rc, stdout, stderr = override(wire) \
                if callable(override) else override
            return types.SimpleNamespace(returncode=rc,
                                         stdout=stdout,
                                         stderr=stderr)
        tokens = wire.split(" ")
        if tokens[0] == "check":
            units = []
            for unit in AP_UNITS[ap]:
                if unit in self.failed_units:
                    units.append({"unit": unit.split("/",1)[1], "success": False})
                else:
                    units.append({
                        "unit": unit.split("/",1)[1], "success": True,
                        "targets": [{"type": "mac", "value": mac}
                                    for mac in
                                    self.check_targets.get(unit,
                                                           [])]})
            config_ok = self.config_ok.get(ap, True)
            ok = config_ok and all(u["success"] for u in units)
            payload = {"status": "ok" if ok else "unknown",
                       "op": "check", "config_ok": config_ok,
                       "units": units}
            return self._reply(0 if ok else 4, payload)
        op, mac = tokens[0], tokens[1]
        bsses = tokens[3:] if op == "ban" else tokens[2:]
        results = [{"unit": bss,
                    "success": self.op_success.get(
                        "%s/%s" % (ap, bss), True)}
                   for bss in bsses]
        derived = ("ok" if all(r["success"] for r in results)
                   else "partial" if any(r["success"]
                                         for r in results)
                   else "failed")
        payload = {"status": derived, "op": op,
                   "target_type": "mac", "target": mac,
                   "results": results}
        return self._reply(0 if derived == "ok" else 1, payload)

    @staticmethod
    def _reply(rc, payload):
        return types.SimpleNamespace(
            returncode=rc, stdout=json.dumps(payload) + "\n",
            stderr="")

    def wires(self):
        """{ap: wire} for every recorded call."""
        return {HOST_AP[args[-2].split("@", 1)[1]]: args[-1]
                for args, _kw in self.calls}


class FlintTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.key_dir = os.path.join(self.tmp.name, "keys")
        os.mkdir(self.key_dir)
        for ap in APS:
            for suffix in (".key", ".known_hosts"):
                Path(self.key_dir, ap + suffix).write_text("x\n")
        self.conf_path = os.path.join(self.tmp.name,
                                      "fw-target.conf")
        self.write_conf()
        self.ssh = FakeSSH()

    def tearDown(self):
        self.tmp.cleanup()

    def write_conf(self, overrides=None, drop=(), extra_lines=()):
        values = {
            "FLINT_APS": '"ap-a=192.168.150.1 ap-b=192.168.150.2"',
            "FLINT_USER": "activeban",
            "FLINT_KEY_DIR": self.key_dir,
            "FLINT_UNITS": '"ap-a/phy0-ap0 ap-a/phy0-ap1 '
                           'ap-b/phy0-ap0"',
        }
        values.update(overrides or {})
        lines = ["%s=%s" % (k, v) for k, v in values.items()
                 if k not in drop]
        lines += list(extra_lines)
        Path(self.conf_path).write_text("\n".join(lines) + "\n")

    def run_main(self, argv, ssh=None):
        buf, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf), \
                contextlib.redirect_stderr(err):
            code = flint.main(argv, run=ssh or self.ssh,
                              conf_path=self.conf_path)
        lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1, buf.getvalue())
        return code, json.loads(lines[-1])

    @staticmethod
    def ban_argv(units=ALL_UNITS, mac=MAC, ttl="3600"):
        return ["ban", "mac", mac, ttl, "--units",
                json.dumps(list(units))]

    @staticmethod
    def release_argv(units=ALL_UNITS, mac=MAC):
        return ["release", "mac", mac, "--units",
                json.dumps(list(units))]


class TestNormalOperation(FlintTest):
    def test_check_ok_reports_all_units_without_expires_at(self):
        self.ssh.check_targets = {"ap-a/phy0-ap0": [MAC],
                                  "ap-b/phy0-ap0": [MAC2, MAC]}
        code, payload = self.run_main(["check"])
        self.assertEqual(code, 0)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["op"], "check")
        self.assertEqual([u["unit"] for u in payload["units"]],
                         ALL_UNITS)
        by_unit = {u["unit"]: u for u in payload["units"]}
        self.assertEqual(by_unit["ap-a/phy0-ap0"]["targets"],
                         [{"type": "mac", "value": MAC}])
        self.assertEqual(by_unit["ap-a/phy0-ap1"]["targets"], [])
        # Sorted, and no expires_at is ever invented.
        self.assertEqual(by_unit["ap-b/phy0-ap0"]["targets"],
                         [{"type": "mac", "value": MAC},
                          {"type": "mac", "value": MAC2}])
        self.assertEqual(self.ssh.wires(),
                         {"ap-a": "check", "ap-b": "check"})

    def test_ban_and_release_wire_format_and_results_order(self):
        # Request order interleaves APs; results must keep it,
        # while each AP receives only its own BSSes in that order.
        units = ["ap-b/phy0-ap0", "ap-a/phy0-ap1", "ap-a/phy0-ap0"]
        code, payload = self.run_main(self.ban_argv(units, ttl="300"))
        self.assertEqual(code, 0)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["target_type"], "mac")
        self.assertEqual(payload["target"], MAC)
        self.assertEqual(payload["results"],
                         [{"unit": u, "success": True}
                          for u in units])
        self.assertEqual(self.ssh.wires(), {
            "ap-a": "ban %s 360 phy0-ap1 phy0-ap0" % MAC,
            "ap-b": "ban %s 360 phy0-ap0" % MAC})
        self.ssh.calls.clear()
        code, payload = self.run_main(self.release_argv(units))
        self.assertEqual(code, 0)
        self.assertEqual(self.ssh.wires(), {
            "ap-a": "release %s phy0-ap1 phy0-ap0" % MAC,
            "ap-b": "release %s phy0-ap0" % MAC})

    def test_mac_normalised_to_lowercase_on_wire_and_echo(self):
        code, payload = self.run_main(
            self.ban_argv(["ap-a/phy0-ap0"], mac=MAC.upper()))
        self.assertEqual(code, 0)
        self.assertEqual(payload["target"], MAC)
        self.assertIn("ban %s " % MAC, self.ssh.wires()["ap-a"])

    def test_partial_success_kept_no_rollback(self):
        self.ssh.op_success = {"ap-a/phy0-ap1": False}
        code, payload = self.run_main(self.ban_argv())
        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "partial")
        self.assertEqual(payload["results"], [
            {"unit": "ap-a/phy0-ap0", "success": True},
            {"unit": "ap-a/phy0-ap1", "success": False},
            {"unit": "ap-b/phy0-ap0", "success": True}])
        # Both APs were still contacted exactly once.
        self.assertEqual(len(self.ssh.calls), 2)

    def test_all_failed_is_failed(self):
        self.ssh.op_success = {u: False for u in ALL_UNITS}
        code, payload = self.run_main(self.release_argv())
        self.assertEqual((code, payload["status"]), (1, "failed"))
        self.assertTrue(all(not r["success"]
                            for r in payload["results"]))

    def test_check_failed_unit_unknown_without_targets(self):
        self.ssh.failed_units = {"ap-a/phy0-ap1"}
        self.ssh.check_targets = {"ap-a/phy0-ap0": [MAC]}
        code, payload = self.run_main(["check"])
        self.assertEqual((code, payload["status"]), (4, "unknown"))
        by_unit = {u["unit"]: u for u in payload["units"]}
        self.assertFalse(by_unit["ap-a/phy0-ap1"]["success"])
        self.assertNotIn("targets", by_unit["ap-a/phy0-ap1"])
        # Healthy units' observations are kept.
        self.assertEqual(by_unit["ap-a/phy0-ap0"]["targets"],
                         [{"type": "mac", "value": MAC}])
        self.assertTrue(by_unit["ap-b/phy0-ap0"]["success"])

    def test_config_ok_false_overall_unknown_observation_kept(self):
        self.ssh.config_ok = {"ap-b": False}
        self.ssh.check_targets = {"ap-b/phy0-ap0": [MAC]}
        code, payload = self.run_main(["check"])
        self.assertEqual((code, payload["status"]), (4, "unknown"))
        by_unit = {u["unit"]: u for u in payload["units"]}
        self.assertTrue(by_unit["ap-b/phy0-ap0"]["success"])
        self.assertEqual(by_unit["ap-b/phy0-ap0"]["targets"],
                         [{"type": "mac", "value": MAC}])
        self.assertIn("config_ok", payload["error"])

    def test_aps_run_in_parallel(self):
        barrier = threading.Barrier(2)

        # Each AP answers with its own units; use per-AP overrides
        # that rendezvous before replying (deadlock if serial).
        def make(ap):
            def handler(wire):
                barrier.wait(timeout=10)
                units = [{"unit": u.split("/",1)[1], "success": True, "targets": []}
                         for u in AP_UNITS[ap]]
                return 0, json.dumps({
                    "status": "ok", "op": "check",
                    "config_ok": True, "units": units}) + "\n", ""
            return handler

        self.ssh.overrides = {ap: make(ap) for ap in APS}
        code, payload = self.run_main(["check"])
        self.assertEqual((code, payload["status"]), (0, "ok"))


class TestPhysicalTtl(FlintTest):
    def wire_ttl(self, ttl, grace=None):
        if grace is not None:
            self.write_conf({"FLINT_GRACE": str(grace)})
        self.ssh.calls.clear()
        code, _payload = self.run_main(
            self.ban_argv(["ap-a/phy0-ap0"], ttl=str(ttl)))
        self.assertEqual(code, 0)
        return int(self.ssh.wires()["ap-a"].split(" ")[2])

    def test_ttl_plus_default_grace(self):
        self.assertEqual(self.wire_ttl(300), 360)

    def test_physical_ttl_capped_at_1800(self):
        self.assertEqual(self.wire_ttl(21600), 1800)
        self.assertEqual(self.wire_ttl(1740), 1800)
        self.assertEqual(self.wire_ttl(1739), 1799)

    def test_configured_grace(self):
        self.assertEqual(self.wire_ttl(300, grace=0), 300)
        self.assertEqual(self.wire_ttl(300, grace=1800), 1800)


class TestSshInvocation(FlintTest):
    def test_per_ap_key_and_known_hosts_and_options(self):
        code, _payload = self.run_main(["check"])
        self.assertEqual(code, 0)
        seen = {}
        for args, kwargs in self.ssh.calls:
            ap = HOST_AP[args[-2].split("@", 1)[1]]
            seen[ap] = (args, kwargs)
        self.assertEqual(set(seen), set(APS))
        for ap, (args, kwargs) in seen.items():
            self.assertEqual(args[0], "ssh")
            self.assertEqual(args[args.index("-i") + 1],
                             os.path.join(self.key_dir, ap + ".key"))
            for option in (
                    "BatchMode=yes",
                    "StrictHostKeyChecking=yes",
                    "UserKnownHostsFile=%s"
                    % os.path.join(self.key_dir,
                                   ap + ".known_hosts"),
                    "GlobalKnownHostsFile=/dev/null",
                    "IdentitiesOnly=yes",
                    "ConnectTimeout=5",
                    "LogLevel=ERROR"):
                self.assertIn(option, args, ap)
            self.assertEqual(args[-2], "activeban@%s" % APS[ap])
            self.assertEqual(kwargs["timeout"], 20)
            self.assertTrue(kwargs["capture_output"])

    def test_configured_ssh_timeout_passed_through(self):
        self.write_conf({"FLINT_SSH_TIMEOUT": "7"})
        self.run_main(["check"])
        self.assertTrue(all(kw["timeout"] == 7
                            for _a, kw in self.ssh.calls))


class TestTransportFailure(FlintTest):
    def test_one_ap_timeout_healthy_ap_kept_ban(self):
        self.ssh.overrides["ap-b"] = subprocess.TimeoutExpired(
            "ssh", 20)
        code, payload = self.run_main(self.ban_argv())
        self.assertEqual((code, payload["status"]), (1, "partial"))
        self.assertEqual(payload["results"], [
            {"unit": "ap-a/phy0-ap0", "success": True},
            {"unit": "ap-a/phy0-ap1", "success": True},
            {"unit": "ap-b/phy0-ap0", "success": False}])

    def test_one_ap_rc255_healthy_ap_kept_check(self):
        self.ssh.overrides["ap-a"] = (
            255, "", "ssh: connect to host: Connection refused")
        self.ssh.check_targets = {"ap-b/phy0-ap0": [MAC]}
        code, payload = self.run_main(["check"])
        self.assertEqual((code, payload["status"]), (4, "unknown"))
        by_unit = {u["unit"]: u for u in payload["units"]}
        for unit in AP_UNITS["ap-a"]:
            self.assertFalse(by_unit[unit]["success"])
            self.assertNotIn("targets", by_unit[unit])
        self.assertEqual(by_unit["ap-b/phy0-ap0"]["targets"],
                         [{"type": "mac", "value": MAC}])

    def test_both_aps_down_check_unknown_not_empty_ok(self):
        self.ssh.overrides = {ap: (255, "", "down") for ap in APS}
        code, payload = self.run_main(["check"])
        self.assertEqual((code, payload["status"]), (4, "unknown"))
        self.assertEqual([u["unit"] for u in payload["units"]],
                         ALL_UNITS)
        self.assertTrue(all(not u["success"]
                            for u in payload["units"]))


class TestAgentResponseValidation(FlintTest):
    """R80: a violating AP is distrusted whole; the other AP's
    verified result survives."""

    def ban_with_ap_a_reply(self, rc, stdout):
        self.ssh.overrides["ap-a"] = (rc, stdout, "")
        return self.run_main(self.ban_argv())

    def assert_ap_a_distrusted(self, code, payload):
        self.assertEqual((code, payload["status"]), (1, "partial"))
        self.assertEqual(payload["results"], [
            {"unit": "ap-a/phy0-ap0", "success": False},
            {"unit": "ap-a/phy0-ap1", "success": False},
            {"unit": "ap-b/phy0-ap0", "success": True}])

    def op_payload(self, **over):
        payload = {"status": "ok", "op": "ban",
                   "target_type": "mac", "target": MAC,
                   "results": [{"unit": u.split("/",1)[1], "success": True}
                               for u in AP_UNITS["ap-a"]]}
        payload.update(over)
        return json.dumps(payload) + "\n"

    def test_rc_status_mismatch(self):
        for rc, stdout in ((1, self.op_payload()),
                           (255, self.op_payload()),
                           (4, self.op_payload()),
                           (0, self.op_payload(status="failed",
                                               results=[
                                                   {"unit": u,
                                                    "success": False}
                                                   for u in
                                                   AP_UNITS["ap-a"]]))):
            code, payload = self.ban_with_ap_a_reply(rc, stdout)
            self.assert_ap_a_distrusted(code, payload)

    def test_status_disagrees_with_results(self):
        stdout = self.op_payload(results=[
            {"unit": "phy0-ap0", "success": True},
            {"unit": "phy0-ap1", "success": False}])
        code, payload = self.ban_with_ap_a_reply(0, stdout)
        self.assert_ap_a_distrusted(code, payload)

    def test_invalid_json_and_multiline_and_empty(self):
        for stdout in ("not json\n", "", "\n",
                       self.op_payload() + self.op_payload(),
                       "noise\n" + self.op_payload(),
                       "[1,2]\n",
                       '{"status":"ok","status":"ok"}\n'):
            code, payload = self.ban_with_ap_a_reply(0, stdout)
            self.assert_ap_a_distrusted(code, payload)

    def test_wrong_echo_op_target_type_target(self):
        for over in ({"op": "release"}, {"op": "check"},
                     {"target_type": "ip"},
                     {"target": MAC2}, {"target": MAC.upper()},
                     {"target": None}):
            code, payload = self.ban_with_ap_a_reply(
                0, self.op_payload(**over))
            self.assert_ap_a_distrusted(code, payload)

    def test_results_unit_set_and_order_must_match(self):
        variants = [
            # reversed order
            [{"unit": "phy0-ap1", "success": True},
             {"unit": "phy0-ap0", "success": True}],
            # duplicate unit, one missing
            [{"unit": "phy0-ap0", "success": True},
             {"unit": "phy0-ap0", "success": True}],
            # foreign unit
            [{"unit": "phy0-ap0", "success": True},
             {"unit": "phy0-ap0", "success": True}],
            # missing one
            [{"unit": "phy0-ap0", "success": True}],
            # extra one
            [{"unit": u.split("/",1)[1], "success": True} for u in AP_UNITS["ap-a"]]
            + [{"unit": "phy0-ap9", "success": True}],
            # full unit id instead of bare BSS
            [{"unit": "ap-a/phy0-ap0", "success": True},
             {"unit": "ap-a/phy0-ap1", "success": True}],
            # success not a bool
            [{"unit": "phy0-ap0", "success": 1},
             {"unit": "phy0-ap1", "success": True}],
        ]
        for results in variants:
            code, payload = self.ban_with_ap_a_reply(
                0, self.op_payload(results=results))
            self.assert_ap_a_distrusted(code, payload)

    def check_with_ap_a_reply(self, rc, stdout):
        self.ssh.overrides["ap-a"] = (rc, stdout, "")
        self.ssh.check_targets = {"ap-b/phy0-ap0": [MAC]}
        return self.run_main(["check"])

    def assert_check_ap_a_distrusted(self, code, payload):
        self.assertEqual((code, payload["status"]), (4, "unknown"))
        by_unit = {u["unit"]: u for u in payload["units"]}
        for unit in AP_UNITS["ap-a"]:
            self.assertFalse(by_unit[unit]["success"])
            self.assertNotIn("targets", by_unit[unit])
        self.assertEqual(by_unit["ap-b/phy0-ap0"]["targets"],
                         [{"type": "mac", "value": MAC}])

    def check_payload(self, units=None, **over):
        payload = {"status": "ok", "op": "check",
                   "config_ok": True,
                   "units": units if units is not None else [
                       {"unit": u.split("/",1)[1], "success": True, "targets": []}
                       for u in AP_UNITS["ap-a"]]}
        payload.update(over)
        return json.dumps(payload) + "\n"

    def test_check_unit_set_must_match_expected(self):
        variants = [
            # duplicate unit, one missing
            [{"unit": "phy0-ap0", "success": True,
              "targets": []},
             {"unit": "phy0-ap0", "success": True,
              "targets": []}],
            # unregistered BSS appears (R83 anomaly)
            [{"unit": "phy0-ap0", "success": True,
              "targets": []},
             {"unit": "phy0-ap1", "success": True,
              "targets": []},
             {"unit": "phy1-ap0", "success": True,
              "targets": []}],
            # missing unit
            [{"unit": "phy0-ap0", "success": True,
              "targets": []}],
            # other AP's unit
            [{"unit": "phy0-ap0", "success": True,
              "targets": []},
             {"unit": "phy0-ap0", "success": True,
              "targets": []}],
        ]
        for units in variants:
            code, payload = self.check_with_ap_a_reply(
                0, self.check_payload(units=units))
            self.assert_check_ap_a_distrusted(code, payload)

    def test_check_units_any_order_accepted(self):
        units = [{"unit": "phy0-ap1", "success": True,
                  "targets": []},
                 {"unit": "phy0-ap0", "success": True,
                  "targets": [{"type": "mac", "value": MAC}]}]
        code, payload = self.check_with_ap_a_reply(
            0, self.check_payload(units=units))
        self.assertEqual((code, payload["status"]), (0, "ok"))
        self.assertEqual([u["unit"] for u in payload["units"]],
                         ALL_UNITS)

    def test_check_config_ok_must_be_bool(self):
        for over in ({"config_ok": "yes"}, {"config_ok": 1},
                     {"config_ok": None}):
            code, payload = self.check_with_ap_a_reply(
                0, self.check_payload(**over))
            self.assert_check_ap_a_distrusted(code, payload)
        payload = json.loads(self.check_payload())
        del payload["config_ok"]
        code, payload = self.check_with_ap_a_reply(
            0, json.dumps(payload) + "\n")
        self.assert_check_ap_a_distrusted(code, payload)

    def test_check_target_shape_strict(self):
        bad_targets = [
            [{"type": "mac", "value": MAC, "expires_at": 123}],
            [{"type": "ip", "value": "192.168.150.9"}],
            [{"type": "mac", "value": "01:00:5e:00:00:01"}],  # mcast
            [{"type": "mac", "value": "ff:ff:ff:ff:ff:ff"}],
            [{"type": "mac", "value": "00:00:00:00:00:00"}],
            [{"type": "mac", "value": "aa-bb-cc-dd-ee-01"}],
            [{"type": "mac", "value": MAC},
             {"type": "mac", "value": MAC}],  # duplicate
            [{"type": "mac", "value": MAC},
             {"type": "mac", "value": MAC.upper()}],  # dup normalised
            ["aa:bb:cc:dd:ee:01"],
            [{"value": MAC}],
        ]
        for targets in bad_targets:
            units = [{"unit": "phy0-ap0", "success": True,
                      "targets": targets},
                     {"unit": "phy0-ap1", "success": True,
                      "targets": []}]
            code, payload = self.check_with_ap_a_reply(
                0, self.check_payload(units=units))
            self.assert_check_ap_a_distrusted(code, payload)

    def test_check_failed_unit_must_not_carry_targets(self):
        units = [{"unit": "phy0-ap0", "success": False,
                  "targets": []},
                 {"unit": "phy0-ap1", "success": True,
                  "targets": []}]
        code, payload = self.check_with_ap_a_reply(
            4, self.check_payload(units=units, status="unknown"))
        self.assert_check_ap_a_distrusted(code, payload)

    def test_check_success_without_targets_distrusted(self):
        units = [{"unit": "phy0-ap0", "success": True},
                 {"unit": "phy0-ap1", "success": True,
                  "targets": []}]
        code, payload = self.check_with_ap_a_reply(
            0, self.check_payload(units=units))
        self.assert_check_ap_a_distrusted(code, payload)

    def test_check_rc_status_mismatch(self):
        code, payload = self.check_with_ap_a_reply(
            4, self.check_payload())
        self.assert_check_ap_a_distrusted(code, payload)
        code, payload = self.check_with_ap_a_reply(
            0, self.check_payload(status="unknown"))
        self.assert_check_ap_a_distrusted(code, payload)


class TestUnknownUnits(FlintTest):
    def test_unknown_unit_mixed_others_still_execute(self):
        units = ["ap-a/phy0-ap0", "ap-c/phy0-ap0", "bogus",
                 "ap-b/phy0-ap0"]
        code, payload = self.run_main(self.ban_argv(units))
        self.assertEqual((code, payload["status"]), (1, "partial"))
        self.assertEqual(payload["results"], [
            {"unit": "ap-a/phy0-ap0", "success": True},
            {"unit": "ap-c/phy0-ap0", "success": False},
            {"unit": "bogus", "success": False},
            {"unit": "ap-b/phy0-ap0", "success": True}])
        # Only known BSSes went on the wire.
        self.assertEqual(self.ssh.wires(), {
            "ap-a": "ban %s 1800 phy0-ap0" % MAC,
            "ap-b": "ban %s 1800 phy0-ap0" % MAC})

    def test_only_unknown_units_no_ssh(self):
        code, payload = self.run_main(
            self.release_argv(["bogus", "ap-a/phy9-ap9"]))
        self.assertEqual((code, payload["status"]), (1, "failed"))
        self.assertTrue(all(not r["success"]
                            for r in payload["results"]))
        self.assertEqual(self.ssh.calls, [])


class TestInputValidation(FlintTest):
    def assert_arg_error(self, argv):
        self.ssh.calls.clear()
        code, payload = self.run_main(argv)
        self.assertEqual((code, payload["status"]), (1, "failed"),
                         argv)
        self.assertEqual(self.ssh.calls, [], argv)
        return payload

    def test_bad_macs_refused(self):
        for mac in ("01:00:5e:00:00:01",   # multicast
                    "ff:ff:ff:ff:ff:ff",   # broadcast
                    "00:00:00:00:00:00",   # all zero
                    "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:01:02",
                    "aa-bb-cc-dd-ee-01", "zz:bb:cc:dd:ee:01",
                    "", "aa:bb:cc:dd:ee:1"):
            payload = self.assert_arg_error(
                self.ban_argv(["ap-a/phy0-ap0"], mac=mac))
            self.assertEqual(payload["results"],
                             [{"unit": "ap-a/phy0-ap0",
                               "success": False}], mac)

    def test_locally_administered_mac_allowed(self):
        code, _payload = self.run_main(self.ban_argv(
            ["ap-a/phy0-ap0"], mac="02:11:22:33:44:55"))
        self.assertEqual(code, 0)

    def test_ttl_validation_and_leading_zeros(self):
        for ttl in ("0", "0000", "-5", "+5", "3_600", "36.5",
                    "604801", "99999999999999999999999999", "",
                    " 300", "300 "):
            self.assert_arg_error(
                self.ban_argv(["ap-a/phy0-ap0"], ttl=ttl))
        code, _payload = self.run_main(
            self.ban_argv(["ap-a/phy0-ap0"], ttl="000300"))
        self.assertEqual(code, 0)
        self.assertIn("ban %s 360 " % MAC,
                      self.ssh.wires()["ap-a"])
        code, _payload = self.run_main(
            self.ban_argv(["ap-a/phy0-ap0"], ttl="604800"))
        self.assertEqual(code, 0)

    def test_units_validation(self):
        for raw in ("[]", "not json", '"ap-a/phy0-ap0"', "{}", "[1]",
                    '[""]', '["ap-a/phy0-ap0", null]',
                    '["ap-a/phy0\\u0001-ap0"]',
                    '["%s"]' % ("x" * 257),
                    # > 4096 bytes overall
                    json.dumps(["u%04d" % i + "x" * 100
                                for i in range(50)])):
            payload = self.assert_arg_error(
                ["ban", "mac", MAC, "3600", "--units", raw])
            self.assertEqual(payload["results"], [], raw)

    def test_duplicate_units_fail_and_report_distinct(self):
        payload = self.assert_arg_error(
            ["release", "mac", MAC, "--units",
             '["ap-a/phy0-ap0", "bogus", "ap-a/phy0-ap0"]'])
        self.assertEqual(payload["results"], [
            {"unit": "ap-a/phy0-ap0", "success": False},
            {"unit": "bogus", "success": False}])

    def test_argument_shape(self):
        for argv in ([], ["frobnicate"], ["check", "extra"],
                     ["check", "--units", '["ap-a/phy0-ap0"]'],
                     ["ban", "mac", MAC, "3600"],
                     ["ban", "mac", MAC, "--units",
                      '["ap-a/phy0-ap0"]'],
                     ["release", "mac", MAC, "3600", "--units",
                      '["ap-a/phy0-ap0"]'],
                     ["ban", "host", "example", "3600", "--units",
                      '["ap-a/phy0-ap0"]']):
            self.assert_arg_error(argv)

    def test_ip_target_not_applicable_no_ssh(self):
        for argv in (["ban", "ip", "192.168.150.9", "3600",
                      "--units", json.dumps(ALL_UNITS)],
                     ["release", "ip", "192.168.150.9",
                      "--units", json.dumps(ALL_UNITS)]):
            code, payload = self.run_main(argv)
            self.assertEqual((code, payload["status"]),
                             (3, "not_applicable"), argv)
            self.assertEqual(payload["target"], "192.168.150.9")
            self.assertEqual(payload["results"],
                             [{"unit": u, "success": False}
                              for u in ALL_UNITS])
        self.assertEqual(self.ssh.calls, [])

    def test_ip_target_bad_form_is_arg_error_not_na(self):
        self.assert_arg_error(
            ["ban", "ip", "junk", "3600", "--units",
             '["ap-a/phy0-ap0"]'])


class TestConfigFailClosed(FlintTest):
    def assert_config_error(self):
        self.ssh.calls.clear()
        code, payload = self.run_main(["check"])
        self.assertEqual((code, payload["status"]), (4, "unknown"))
        self.assertEqual(payload["units"], [])
        code, payload = self.run_main(self.ban_argv())
        self.assertEqual((code, payload["status"]), (1, "failed"))
        self.assertEqual(payload["results"],
                         [{"unit": u, "success": False}
                          for u in ALL_UNITS])
        self.assertEqual(self.ssh.calls, [])

    def test_missing_config_file(self):
        self.conf_path = os.path.join(self.tmp.name, "nope.conf")
        self.assert_config_error()

    def test_missing_required_keys(self):
        for key in ("FLINT_APS", "FLINT_USER", "FLINT_KEY_DIR",
                    "FLINT_UNITS"):
            self.write_conf(drop=(key,))
            self.assert_config_error()

    def test_duplicate_ap_name_and_host(self):
        self.write_conf({"FLINT_APS":
                         '"ap-a=192.168.150.1 ap-a=192.168.150.2"'})
        self.assert_config_error()
        self.write_conf({"FLINT_APS":
                         '"ap-a=192.168.150.1 ap-b=192.168.150.1"'})
        self.assert_config_error()

    def test_unit_for_unregistered_ap(self):
        self.write_conf({"FLINT_UNITS":
                         '"ap-a/phy0-ap0 ap-c/phy0-ap0"'})
        self.assert_config_error()

    def test_duplicate_unit_and_zero_units(self):
        self.write_conf({"FLINT_UNITS":
                         '"ap-a/phy0-ap0 ap-a/phy0-ap0 '
                         'ap-b/phy0-ap0"'})
        self.assert_config_error()
        self.write_conf({"FLINT_UNITS": '""'})
        self.assert_config_error()

    def test_ap_without_units(self):
        self.write_conf({"FLINT_UNITS": '"ap-a/phy0-ap0"'})
        self.assert_config_error()

    def test_missing_key_or_known_hosts_no_fallback(self):
        os.unlink(os.path.join(self.key_dir, "ap-b.key"))
        self.assert_config_error()
        Path(self.key_dir, "ap-b.key").write_text("x\n")
        os.unlink(os.path.join(self.key_dir, "ap-a.known_hosts"))
        self.assert_config_error()

    def test_bad_grace_and_timeout(self):
        for key, value in (("FLINT_GRACE", "-1"),
                           ("FLINT_GRACE", "1801"),
                           ("FLINT_GRACE", "soon"),
                           ("FLINT_SSH_TIMEOUT", "0"),
                           ("FLINT_SSH_TIMEOUT", "-5"),
                           ("FLINT_SSH_TIMEOUT", "1.5")):
            self.write_conf({key: value})
            self.assert_config_error()

    def test_unknown_and_duplicate_flint_keys(self):
        self.write_conf(extra_lines=["FLINT_BOGUS=1"])
        self.assert_config_error()
        self.write_conf(extra_lines=["FLINT_GRACE=10",
                                     "FLINT_GRACE=20"])
        self.assert_config_error()
        self.write_conf(extra_lines=["FLINT_GRACE 10"])
        self.assert_config_error()

    def test_bad_ap_name_bss_user_host(self):
        cases = [
            {"FLINT_APS": '"ap/a=192.168.150.1 ap-b=192.168.150.2"'},
            {"FLINT_APS": '"../ap=192.168.150.1 ap-b=192.168.150.2"'},
            {"FLINT_APS": '"ap-a=999.1.1.1 ap-b=192.168.150.2"'},
            {"FLINT_APS": '"ap-a=-oProxyCommand=x '
                          'ap-b=192.168.150.2"'},
            {"FLINT_UNITS": '"ap-a/phy0/ap0 ap-b/phy0-ap0"'},
            {"FLINT_UNITS": '"ap-a/phy0;id ap-b/phy0-ap0"'},
            {"FLINT_USER": "-oProxyCommand=x"},
            {"FLINT_KEY_DIR": "relative/keys"},
        ]
        for overrides in cases:
            self.write_conf(overrides)
            self.assert_config_error()

    def test_other_executors_keys_ignored(self):
        self.write_conf(extra_lines=[
            "# shared file",
            'PIHOLE_INSTANCES="pihole-a=https://192.168.150.6:8443"',
            "NFT_HOST=gateway.example",
        ])
        code, payload = self.run_main(["check"])
        self.assertEqual((code, payload["status"]), (0, "ok"))


if __name__ == "__main__":
    unittest.main()
