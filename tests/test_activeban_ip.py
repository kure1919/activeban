#!/usr/bin/env python3
"""Unit tests for fw.d/activeban-ip (R07-R10), no real nft needed.

The executor is loaded as a module and driven through an injected
fake nft runner, so the Unit IF contract (single "gateway" unit),
structure validation/rebuild, JSON element parsing, ban timeout
refresh, release verification, and the SSH forwarding mode are all
exercised without touching a live ruleset. The nft JSON fixtures
follow the documented libnftables-json shape (set elem val/expires,
rule expr match/drop); the script itself is still unverified on
real hardware.
"""
import contextlib
import copy
import io
import json
import os
import shlex
import tempfile
import types
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ip_exec = SourceFileLoader(
    "activeban_ip", str(ROOT / "fw.d" / "activeban-ip")).load_module()

WAN = "eth1"
NOW = 1_700_000_000


def set_obj(name, elems=(), **over):
    body = {"family": "inet", "table": ip_exec.TABLE, "name": name,
            "type": ip_exec.SETS[name][1], "flags": ["timeout"],
            "elem": [{"elem": {"val": v, "expires": e}}
                     if e is not None else {"elem": {"val": v}}
                     for v, e in elems]}
    body.update(over)
    return body


def set_json(name, elems=(), **over):
    return json.dumps({"nftables": [{"metainfo": {}},
                                    {"set": set_obj(name, elems,
                                                    **over)}]})


def table_objects(elems4=(), elems6=(), wan=WAN):
    objects = ip_exec._valid_structure_objects(wan)
    for obj in objects:
        if obj.get("set", {}).get("name") == "banned4":
            obj["set"] = set_obj("banned4", elems4)
        if obj.get("set", {}).get("name") == "banned6":
            obj["set"] = set_obj("banned6", elems6)
    return objects


def table_json(**kw):
    return json.dumps({"nftables": table_objects(**kw)})


class FakeRunner:
    """Simulates nft: canned table/set reads, script/delete results.

    A rebuild script (contains `delete table`) flips the table read
    to after_rebuild_table when set, mimicking a successful repair.
    """

    def __init__(self, table=None, table_rc=0, table_err="",
                 after_rebuild_table=None, sets=None, delete_rc=0,
                 script_rcs=None):
        self.table = table_json() if table is None else table
        self.table_rc = table_rc
        self.table_err = table_err
        self.after_rebuild_table = after_rebuild_table
        self.sets = sets or {}  # name -> JSON text or list of texts
        self.delete_rc = delete_rc
        self.script_rcs = list(script_rcs or [])
        self.calls = []  # (args, input_text)

    def __call__(self, args, input_text):
        self.calls.append((list(args), input_text))
        if args[:3] == ["-j", "list", "table"]:
            return self.table_rc, self.table, self.table_err
        if args[:3] == ["-j", "list", "set"]:
            name = args[-1]
            out = self.sets.get(name)
            if isinstance(out, list):
                out = out.pop(0) if len(out) > 1 else out[0]
            if out is None:
                out = set_json(name)
            if isinstance(out, tuple):  # (rc, text, err)
                return out
            return 0, out, ""
        if args == ["-f", "-"]:
            rc = self.script_rcs.pop(0) if self.script_rcs else 0
            if rc == 0 and "delete table" in (input_text or "") \
                    and self.after_rebuild_table is not None:
                self.table, self.table_rc = self.after_rebuild_table, 0
            return rc, "", "script failed" if rc else ""
        if args[:2] == ["delete", "element"]:
            return self.delete_rc, "", \
                "No such file or directory" if self.delete_rc else ""
        raise AssertionError("unexpected nft args %r" % (args,))

    def scripts(self):
        return [inp for args, inp in self.calls if args == ["-f", "-"]]


class IpExecutorTest(unittest.TestCase):
    ENV = {"ACTIVEBAN_WAN_IFACE": WAN,
           "ACTIVEBAN_ALLOWED_CIDRS": "192.168.200.0/24 fd00::/64",
           "ACTIVEBAN_PROTECTED_IPS": "192.168.200.1",
           "ACTIVEBAN_NFT_GRACE": "300"}

    def setUp(self):
        self.saved = {k: os.environ.get(k) for k in
                      list(self.ENV) + ["ACTIVEBAN_DRY_RUN",
                                        "ACTIVEBAN_NFT_LOCAL",
                                        "ACTIVEBAN_TARGET_CONF",
                                        "SSH_ORIGINAL_COMMAND"]}
        os.environ.update(self.ENV)
        for k in ("ACTIVEBAN_DRY_RUN", "ACTIVEBAN_NFT_LOCAL",
                  "ACTIVEBAN_TARGET_CONF", "SSH_ORIGINAL_COMMAND"):
            os.environ.pop(k, None)

    def tearDown(self):
        for k, v in self.saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    @staticmethod
    def argv_for(op, addr=None, ttl=None, units=("gateway",),
                 target_type="ip"):
        if op == "check":
            return ["check"]
        argv = [op, target_type, addr]
        if op == "ban":
            argv.append(str(ttl))
        return argv + ["--units", json.dumps(list(units))]

    def run_local(self, op, addr=None, ttl=None, runner=None,
                  units=("gateway",), target_type="ip"):
        """Parse the Unit IF argv and run it locally on a fake nft."""
        parsed = ip_exec.parse_argv(
            self.argv_for(op, addr, ttl, units, target_type))
        nft = ip_exec.Nft(dry=False, runner=runner or FakeRunner())
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = ip_exec.local_main(parsed, nft=nft,
                                      now_fn=lambda: NOW)
        payload = json.loads(buf.getvalue().strip().splitlines()[-1])
        return code, payload, nft

    def run_main(self, argv):
        """main() with stdout captured; returns (code, payload)."""
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = ip_exec.main(argv)
        payload = json.loads(buf.getvalue().strip().splitlines()[-1])
        return code, payload


class TestParseArgvAndGuard(IpExecutorTest):
    def test_release_format_validation_kept(self):
        for bad in ("fe80::1", "127.0.0.1", "224.0.0.1", "0.0.0.0",
                    "192.168.200.0/24", "junk"):
            with self.assertRaises(Exception, msg=bad):
                ip_exec.parse_argv(["release", "ip", bad, "--units",
                                    '["gateway"]'])

    def test_guard_ban_only_release_ignores_config_change(self):
        # Target is outside the (changed) allowed CIDRs and now on
        # the protected list: release must still remove it.
        os.environ["ACTIVEBAN_ALLOWED_CIDRS"] = "192.168.99.0/24"
        os.environ["ACTIVEBAN_PROTECTED_IPS"] = "192.168.200.50"
        runner = FakeRunner()
        code, payload, _ = self.run_local("release", "192.168.200.50",
                                          runner=runner)
        self.assertEqual(code, 0)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["op"], "release")
        self.assertEqual(payload["target_type"], "ip")
        self.assertEqual(payload["target"], "192.168.200.50")
        self.assertEqual(payload["results"],
                         [{"unit": "gateway", "success": True}])
        self.assertTrue(any(a[:2] == ["delete", "element"]
                            for a, _ in runner.calls))

    def test_guard_still_blocks_ban_before_touching_nft(self):
        runner = FakeRunner()
        code, payload, _ = self.run_local("ban", "192.168.99.5", 3600,
                                          runner=runner)
        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["results"],
                         [{"unit": "gateway", "success": False}])
        self.assertEqual(runner.calls, [])  # no rebuild side effect
        code, _, _ = self.run_local("ban", "192.168.200.1", 3600,
                                    runner=FakeRunner())
        self.assertEqual(code, 1)  # statically protected


class TestSetParsing(IpExecutorTest):
    def test_json_elem_expires_and_ipv6_normalisation(self):
        elements = ip_exec.parse_set_elements(
            set_obj("banned6", [("FD00:0000:0000:0000:0000:0000:0000:0050",
                                 3900)]),
            "banned6", require_expires=True)
        targets = ip_exec.elements_to_targets(
            {"banned6": elements}, NOW, grace=300)
        self.assertEqual(targets, [{"type": "ip", "value": "fd00::50",
                                    "expires_at": NOW + 3900 - 300}])

    def test_missing_expires_is_unknown_not_empty(self):
        with self.assertRaises(ip_exec.UnknownError):
            ip_exec.parse_set_elements(
                set_obj("banned4", [("192.168.200.50", None)]),
                "banned4", require_expires=True)

    def test_unreadable_elements_are_unknown(self):
        for elems in ([({"prefix": {"addr": "192.168.200.0",
                                     "len": 24}}, 100)],
                      [("not-an-ip", 100)],
                      [("fd00::50", 100)],          # wrong family
                      [("192.168.200.50", "soon")],  # bad expires
                      [("192.168.200.50", 100),
                       ("192.168.200.50", 200)]):    # duplicate
            body = {"elem": [{"elem": {"val": v, "expires": e}}
                             for v, e in elems]}
            with self.assertRaises(ip_exec.UnknownError, msg=repr(elems)):
                ip_exec.parse_set_elements(body, "banned4",
                                           require_expires=True)

    def test_empty_set_is_legitimately_empty(self):
        self.assertEqual(ip_exec.parse_set_elements(
            set_obj("banned4"), "banned4", require_expires=True), [])
        body = set_obj("banned4")
        del body["elem"]
        self.assertEqual(ip_exec.parse_set_elements(
            body, "banned4", require_expires=True), [])

    def test_bad_json_is_unknown(self):
        for text in ("", "not json", "{}", '{"nftables": {}}',
                     '{"nftables": [42]}'):
            with self.assertRaises(ip_exec.UnknownError, msg=text):
                ip_exec.parse_nft_json(text, "test")


class TestStructureValidation(IpExecutorTest):
    def validate(self, objects):
        return ip_exec.validate_structure(objects, WAN)

    def test_valid_structure(self):
        problems, preserved, dropped = self.validate(table_objects(
            elems4=[("192.168.200.50", 1000)]))
        self.assertEqual(problems, [])
        self.assertEqual(len(preserved), 1)
        self.assertEqual(dropped, 0)

    def test_each_defect_is_detected(self):
        def mutate(fn):
            objects = copy.deepcopy(table_objects())
            fn(objects)
            return objects

        def drop_rule(objects):
            objects[:] = [o for o in objects if "rule" not in o][:] \
                + [o for o in objects if "rule" in o][1:]

        cases = {
            "missing rule": drop_rule,
            "wrong priority": lambda o: [x["chain"].update(prio=0)
                                         for x in o if "chain" in x],
            "wrong policy": lambda o: [x["chain"].update(policy="drop")
                                       for x in o if "chain" in x],
            "wrong hook": lambda o: [x["chain"].update(hook="input")
                                     for x in o if "chain" in x],
            "missing chain": lambda o: o.__setitem__(
                slice(None), [x for x in o if "chain" not in x]),
            "missing set": lambda o: o.__setitem__(
                slice(None),
                [x for x in o
                 if x.get("set", {}).get("name") != "banned6"]),
            "set without timeout flag": lambda o: [
                x["set"].update(flags=[]) for x in o
                if x.get("set", {}).get("name") == "banned4"],
            "set wrong type": lambda o: [
                x["set"].update(type="ipv6_addr") for x in o
                if x.get("set", {}).get("name") == "banned4"],
            "extra accept rule": lambda o: o.append({"rule": {
                "family": "inet", "table": ip_exec.TABLE,
                "chain": "forward", "expr": [{"accept": None}]}}),
            "extra chain": lambda o: o.append({"chain": {
                "family": "inet", "table": ip_exec.TABLE,
                "name": "input", "type": "filter", "hook": "input",
                "prio": 0, "policy": "accept"}}),
        }
        for name, fn in cases.items():
            problems, _p, _d = self.validate(mutate(fn))
            self.assertTrue(problems, name)

    def test_wrong_wan_interface_is_inconsistent(self):
        problems, _p, _d = self.validate(table_objects(wan="eth9"))
        self.assertTrue(any("missing_rule" in p for p in problems))

    def test_uninterpretable_shape_is_unknown_not_missing(self):
        objects = table_objects()
        for obj in objects:
            if obj.get("set", {}).get("name") == "banned4":
                obj["set"]["elem"] = "garbage"
        with self.assertRaises(ip_exec.UnknownError):
            self.validate(objects)


class TestRebuild(IpExecutorTest):
    def test_missing_table_rebuilt_atomically_and_reported(self):
        runner = FakeRunner(table="", table_rc=1,
                            table_err="Error: No such file or directory",
                            after_rebuild_table=table_json())
        code, payload, _ = self.run_local("check", runner=runner)
        self.assertEqual(code, 0)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["op"], "check")
        self.assertEqual(payload["units"],
                         [{"unit": "gateway", "success": True,
                           "targets": []}])
        self.assertNotIn("targets", payload)  # no legacy top level
        self.assertTrue(payload["rebuilt"])
        self.assertTrue(payload["recreated"])
        self.assertEqual(payload["rebuild_reasons"], ["table_missing"])
        scripts = runner.scripts()
        self.assertEqual(len(scripts), 1)
        script = scripts[0]
        # Only the managed table is touched, replaced in one file.
        self.assertIn("add table inet activeban_wan\n"
                      "delete table inet activeban_wan\n"
                      "add table inet activeban_wan", script)
        self.assertNotIn("fw4", script)
        for line in script.splitlines():
            self.assertIn("activeban_wan", line)
        self.assertEqual(script.count("add rule"), 4)

    def test_broken_structure_preserves_readable_elements(self):
        objects = table_objects(
            elems4=[("192.168.200.50", 1000), ("192.168.200.51", None)],
            elems6=[("fd00::50", 2000)])
        objects = [o for o in objects if "rule" not in o] \
            + [o for o in objects if "rule" in o][1:]  # break a rule
        runner = FakeRunner(
            table=json.dumps({"nftables": objects}),
            after_rebuild_table=table_json())
        code, payload, _ = self.run_local("check", runner=runner)
        self.assertEqual(code, 0)
        self.assertTrue(payload["rebuilt"])
        self.assertEqual(payload["preserved_elements"], 3)
        self.assertEqual(payload["dropped_elements"], 0)
        script = runner.scripts()[0]
        self.assertIn("192.168.200.50 timeout 1000s", script)
        self.assertIn("192.168.200.51", script)  # kept, no timeout
        self.assertIn("fd00::50 timeout 2000s", script)

    def test_failed_rebuild_check_unknown_not_rebuilt(self):
        runner = FakeRunner(table="", table_rc=1,
                            table_err="Error: No such file or directory",
                            script_rcs=[1])
        code, payload, _ = self.run_local("check", runner=runner)
        self.assertEqual(code, 4)
        self.assertEqual(payload["status"], "unknown")
        self.assertEqual(payload["units"],
                         [{"unit": "gateway", "success": False}])
        self.assertFalse(payload["rebuilt"])
        self.assertEqual(payload["rebuild_reasons"], ["table_missing"])

    def test_rebuild_then_unreadable_verify_is_unknown_but_recorded(self):
        runner = FakeRunner(table="", table_rc=1,
                            table_err="Error: No such file or directory",
                            after_rebuild_table="not json")
        code, payload, _ = self.run_local("check", runner=runner)
        self.assertEqual(code, 4)
        self.assertEqual(payload["status"], "unknown")
        self.assertTrue(payload["rebuilt"])  # transaction was applied

    def test_unobservable_structure_is_unknown_no_rebuild(self):
        for runner in (
                FakeRunner(table="", table_rc=1,
                           table_err="Operation not permitted"),
                FakeRunner(table="not json")):
            code, payload, _ = self.run_local("check", runner=runner)
            self.assertEqual(code, 4)
            self.assertEqual(payload["status"], "unknown")
            self.assertEqual(payload["units"],
                             [{"unit": "gateway", "success": False}])
            self.assertNotIn("targets", payload)
            self.assertEqual(runner.scripts(), [])


class TestBan(IpExecutorTest):
    def test_existing_element_delete_then_add_one_transaction(self):
        runner = FakeRunner(sets={"banned4": set_json(
            "banned4", [("192.168.200.50", 100)])})
        code, payload, _ = self.run_local("ban", "192.168.200.50", 3600,
                                          runner=runner)
        self.assertEqual(code, 0)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["target_type"], "ip")
        self.assertEqual(payload["target"], "192.168.200.50")
        self.assertEqual(payload["results"],
                         [{"unit": "gateway", "success": True}])
        self.assertEqual(payload["timeout_seconds"], 3900)
        scripts = runner.scripts()
        self.assertEqual(len(scripts), 1)
        lines = scripts[0].splitlines()
        self.assertEqual(lines[0], "delete element inet activeban_wan "
                                   "banned4 { 192.168.200.50 }")
        self.assertIn("192.168.200.50 timeout 3900s", lines[1])

    def test_absent_element_plain_add(self):
        runner = FakeRunner()
        code, _payload, _ = self.run_local("ban", "192.168.200.50", 3600,
                                           runner=runner)
        self.assertEqual(code, 0)
        self.assertNotIn("delete element", runner.scripts()[0])

    def test_failed_transaction_retried_against_fresh_read(self):
        # Element present on first read, expires before the
        # transaction (delete fails), absent on the retry read.
        runner = FakeRunner(
            sets={"banned4": [set_json("banned4",
                                       [("192.168.200.50", 5)]),
                              set_json("banned4")]},
            script_rcs=[1, 0])
        code, _payload, _ = self.run_local("ban", "192.168.200.50", 3600,
                                           runner=runner)
        self.assertEqual(code, 0)
        self.assertEqual(len(runner.scripts()), 2)
        self.assertNotIn("delete element", runner.scripts()[1])


class TestRelease(IpExecutorTest):
    def test_residual_element_is_failure_not_success(self):
        runner = FakeRunner(sets={"banned4": set_json(
            "banned4", [("192.168.200.50", 100)])})
        code, payload, _ = self.run_local("release", "192.168.200.50",
                                          runner=runner)
        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["results"],
                         [{"unit": "gateway", "success": False}])
        self.assertIn("still present", payload["error"])

    def test_absent_element_is_idempotent_success(self):
        runner = FakeRunner(delete_rc=1)  # delete of absent element
        code, payload, _ = self.run_local("release", "192.168.200.50",
                                          runner=runner)
        self.assertEqual(code, 0)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["results"],
                         [{"unit": "gateway", "success": True}])

    def test_unreadable_verification_is_failed_not_success(self):
        runner = FakeRunner(sets={"banned4": (1, "", "Operation not "
                                              "permitted")})
        code, payload, _ = self.run_local("release", "192.168.200.50",
                                          runner=runner)
        # ban/release have no unknown status in the Unit IF: an
        # unverifiable release is a failed unit.
        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["results"],
                         [{"unit": "gateway", "success": False}])


class TestCheck(IpExecutorTest):
    def test_check_reports_logical_deadlines(self):
        runner = FakeRunner(sets={
            "banned4": set_json("banned4", [("192.168.200.50", 3900)]),
            "banned6": set_json("banned6", [("fd00:0::50", 600)])})
        code, payload, _ = self.run_local("check", runner=runner)
        self.assertEqual(code, 0)
        self.assertEqual(payload["status"], "ok")
        self.assertFalse(payload["rebuilt"])
        self.assertNotIn("targets", payload)
        self.assertEqual(payload["units"], [
            {"unit": "gateway", "success": True, "targets": [
                {"type": "ip", "value": "192.168.200.50",
                 "expires_at": NOW + 3600},
                {"type": "ip", "value": "fd00::50",
                 "expires_at": NOW + 300}]}])

    def test_check_unknown_never_fakes_empty(self):
        runner = FakeRunner(sets={"banned4": set_json(
            "banned4", [("192.168.200.50", None)])})  # no expires
        code, payload, _ = self.run_local("check", runner=runner)
        self.assertEqual(code, 4)
        self.assertEqual(payload["status"], "unknown")
        self.assertEqual(payload["units"],
                         [{"unit": "gateway", "success": False}])
        self.assertNotIn("targets", payload)


class TestDryRun(IpExecutorTest):
    def run_dry(self, op, addr=None, ttl=None):
        parsed = ip_exec.parse_argv(self.argv_for(op, addr, ttl))
        nft = ip_exec.Nft(dry=True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = ip_exec.local_main(parsed, nft=nft,
                                      now_fn=lambda: NOW)
        return code, json.loads(buf.getvalue().strip().splitlines()[-1])

    def test_dry_check_shows_structure_rebuild_and_reads(self):
        code, payload = self.run_dry("check")
        self.assertEqual(code, 0)
        self.assertEqual(payload["units"],
                         [{"unit": "gateway", "success": True,
                           "targets": []}])
        self.assertTrue(payload["dry_run"])
        commands = "\n".join(payload["commands"])
        self.assertIn("nft -j list table inet activeban_wan", commands)
        self.assertIn("delete table inet activeban_wan", commands)
        self.assertIn("nft -j list set inet activeban_wan banned4",
                      commands)
        self.assertIn("nft -j list set inet activeban_wan banned6",
                      commands)

    def test_dry_ban_and_release_show_commands(self):
        code, payload = self.run_dry("ban", "192.168.200.50", 3600)
        self.assertEqual(code, 0)
        commands = "\n".join(payload["commands"])
        self.assertIn("nft -j list set inet activeban_wan banned4",
                      commands)
        self.assertIn("add element inet activeban_wan banned4 "
                      "{ 192.168.200.50 timeout 3900s }", commands)
        code, payload = self.run_dry("release", "192.168.200.50")
        self.assertEqual(code, 0)
        commands = "\n".join(payload["commands"])
        self.assertIn("nft delete element inet activeban_wan banned4",
                      commands)


class TestUnitIf(IpExecutorTest):
    MAC = "aa:bb:cc:dd:ee:ff"

    def test_old_form_without_units_is_rejected(self):
        for argv in (["ban", "ip", "192.168.200.50", "3600"],
                     ["release", "ip", "192.168.200.50"],
                     ["ban", "ip", "192.168.200.50", "3600",
                      '["gateway"]'],            # missing --units flag
                     ["release", "ip", "192.168.200.50", "--units"],
                     ["check", "--units", '["gateway"]'],
                     ["frobnicate"]):
            code, payload = self.run_main(argv)
            self.assertEqual(code, 1, argv)
            self.assertEqual(payload["status"], "failed", argv)
        code, payload = self.run_main(["check", "extra"])
        self.assertEqual(payload["units"],
                         [{"unit": "gateway", "success": False}])

    def test_malformed_units_fail_without_executing(self):
        for raw in ("[]", "not json", '"gateway"', "{}", "[1]",
                    '[""]', '["gateway", null]', '["gate\\u0001way"]',
                    '["%s"]' % ("x" * 257)):
            argv = ["ban", "ip", "192.168.200.50", "3600",
                    "--units", raw]
            code, payload = self.run_main(argv)
            self.assertEqual(code, 1, raw)
            self.assertEqual(payload["status"], "failed", raw)
            self.assertEqual(payload["results"], [], raw)
            with self.assertRaises(ip_exec.ArgError, msg=raw):
                ip_exec.parse_argv(argv)

    def test_duplicate_units_fail_and_report_distinct(self):
        code, payload = self.run_main(
            ["release", "ip", "192.168.200.50", "--units",
             '["gateway", "bogus", "gateway"]'])
        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["results"],
                         [{"unit": "gateway", "success": False},
                          {"unit": "bogus", "success": False}])

    def test_bad_arguments_fail_with_units_reported_false(self):
        cases = (
            ["ban", "ip", "junk", "3600", "--units", '["gateway"]'],
            ["ban", "ip", "192.168.200.50", "0", "--units",
             '["gateway"]'],
            ["ban", "ip", "192.168.200.50", "-5", "--units",
             '["gateway"]'],
            ["ban", "ip", "192.168.200.50", "3_600", "--units",
             '["gateway"]'],
            ["ban", "ip", "192.168.200.50", "604801", "--units",
             '["gateway"]'],
            ["ban", "host", "example", "3600", "--units",
             '["gateway", "bogus"]'],
        )
        for argv in cases:
            code, payload = self.run_main(argv)
            self.assertEqual(code, 1, argv)
            self.assertEqual(payload["status"], "failed", argv)
            self.assertTrue(payload["results"], argv)
            self.assertTrue(all(not r["success"]
                                for r in payload["results"]), argv)

    def test_unknown_unit_only_touches_nothing(self):
        for op, ttl in (("ban", 3600), ("release", None)):
            runner = FakeRunner()
            code, payload, _ = self.run_local(
                op, "192.168.200.50", ttl, runner=runner,
                units=["bogus", "also-bogus"])
            self.assertEqual(code, 1, op)
            self.assertEqual(payload["status"], "failed", op)
            self.assertEqual(payload["results"],
                             [{"unit": "bogus", "success": False},
                              {"unit": "also-bogus",
                               "success": False}], op)
            self.assertEqual(runner.calls, [], op)

    def test_unknown_unit_alongside_gateway_is_partial(self):
        runner = FakeRunner()
        code, payload, _ = self.run_local(
            "ban", "192.168.200.50", 3600, runner=runner,
            units=["bogus", "gateway"])
        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "partial")
        self.assertEqual(payload["results"],
                         [{"unit": "bogus", "success": False},
                          {"unit": "gateway", "success": True}])
        self.assertTrue(runner.scripts())  # gateway really executed
        runner = FakeRunner()
        code, payload, _ = self.run_local(
            "release", "192.168.200.50", runner=runner,
            units=["gateway", "bogus"])
        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "partial")
        self.assertEqual(payload["results"],
                         [{"unit": "gateway", "success": True},
                          {"unit": "bogus", "success": False}])
        self.assertTrue(any(a[:2] == ["delete", "element"]
                            for a, _ in runner.calls))

    def test_gateway_failure_with_unknown_unit_is_failed(self):
        # Guard rejects the ban: gateway false + unknown false is
        # failed, not partial, and nft is never touched.
        runner = FakeRunner()
        code, payload, _ = self.run_local(
            "ban", "192.168.99.5", 3600, runner=runner,
            units=["gateway", "bogus"])
        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["results"],
                         [{"unit": "gateway", "success": False},
                          {"unit": "bogus", "success": False}])
        self.assertEqual(runner.calls, [])

    def test_mac_target_is_not_applicable(self):
        for op, ttl in (("ban", 3600), ("release", None)):
            runner = FakeRunner()
            code, payload, _ = self.run_local(
                op, self.MAC, ttl, runner=runner, target_type="mac")
            self.assertEqual(code, 3, op)
            self.assertEqual(payload["status"], "not_applicable", op)
            self.assertEqual(payload["op"], op)
            self.assertEqual(payload["target_type"], "mac")
            self.assertEqual(payload["target"], self.MAC)
            self.assertEqual(payload["results"],
                             [{"unit": "gateway", "success": False}], op)
            self.assertEqual(runner.calls, [], op)

    def test_mac_answered_without_gateway_or_ssh(self):
        # SSH mode (no ACTIVEBAN_NFT_LOCAL, no readable target conf):
        # mac and unknown-only requests are decided locally.
        os.environ["ACTIVEBAN_TARGET_CONF"] = "/nonexistent/fw.conf"
        code, payload = self.run_main(
            ["ban", "mac", self.MAC, "3600", "--units", '["gateway"]'])
        self.assertEqual(code, 3)
        self.assertEqual(payload["status"], "not_applicable")
        code, payload = self.run_main(
            ["release", "ip", "192.168.200.50", "--units", '["bogus"]'])
        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["results"],
                         [{"unit": "bogus", "success": False}])

    def test_missing_wan_iface_check_unknown_ban_failed(self):
        os.environ.pop("ACTIVEBAN_WAN_IFACE")
        runner = FakeRunner()
        code, payload, _ = self.run_local("check", runner=runner)
        self.assertEqual(code, 4)
        self.assertEqual(payload["status"], "unknown")
        self.assertEqual(payload["units"],
                         [{"unit": "gateway", "success": False}])
        code, payload, _ = self.run_local("ban", "192.168.200.50",
                                          3600, runner=runner)
        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["results"],
                         [{"unit": "gateway", "success": False}])
        self.assertEqual(runner.calls, [])


class TestSshMode(IpExecutorTest):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        conf = os.path.join(self.tmp.name, "fw-target.conf")
        with open(conf, "w", encoding="utf-8") as f:
            f.write("NFT_HOST=gateway.example\nNFT_USER=activeban\n"
                    "NFT_KEY=/keys/nft\n")
        os.environ["ACTIVEBAN_TARGET_CONF"] = conf
        self.ssh_calls = []

    def tearDown(self):
        self.tmp.cleanup()
        super().tearDown()

    def fake_run(self, returncode=0, stdout="", stderr=""):
        def run(args, **kw):
            self.ssh_calls.append((list(args), kw))
            return types.SimpleNamespace(returncode=returncode,
                                         stdout=stdout, stderr=stderr)
        return run

    def run_ssh(self, argv, run):
        parsed = ip_exec.parse_argv(argv)
        buf, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf), \
                contextlib.redirect_stderr(err):
            code = ip_exec.ssh_main(argv, parsed, run=run)
        lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
        return code, json.loads(lines[-1])

    def test_forwards_argv_verbatim_including_units(self):
        # A hostile unknown unit id must arrive as data, not shell.
        units = ["gateway", "x; rm -rf / $(id) 'quoted'"]
        argv = ["ban", "ip", "192.168.200.50", "3600", "--units",
                json.dumps(units)]
        verdict = {"status": "partial", "op": "ban",
                   "target_type": "ip", "target": "192.168.200.50",
                   "results": [{"unit": "gateway", "success": True},
                               {"unit": units[1], "success": False}]}
        code, payload = self.run_ssh(
            argv, self.fake_run(1, json.dumps(verdict) + "\n"))
        self.assertEqual(code, 1)
        self.assertEqual(payload, verdict)
        args, _kw = self.ssh_calls[0]
        self.assertIn("activeban@gateway.example", args)
        self.assertNotIn("--", args)
        # SSH_ORIGINAL_COMMAND on the gateway is args[-1]; splitting
        # it must recover the exact argv, --units included.
        self.assertEqual(shlex.split(args[-1]), argv)

    def test_check_forwarded_and_verdict_passed_through(self):
        verdict = {"status": "ok", "op": "check", "units": [
            {"unit": "gateway", "success": True, "targets": [
                {"type": "ip", "value": "192.168.200.50",
                 "expires_at": NOW + 3600}]}]}
        code, payload = self.run_ssh(
            ["check"], self.fake_run(0, json.dumps(verdict) + "\n"))
        self.assertEqual(code, 0)
        self.assertEqual(payload, verdict)
        self.assertEqual(shlex.split(self.ssh_calls[0][0][-1]),
                         ["check"])

    def test_transport_failure_is_unit_if_shaped(self):
        argv = ["ban", "ip", "192.168.200.50", "3600", "--units",
                '["gateway", "bogus"]']
        code, payload = self.run_ssh(
            argv, self.fake_run(255, "", "Permission denied"))
        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["results"],
                         [{"unit": "gateway", "success": False},
                          {"unit": "bogus", "success": False}])
        code, payload = self.run_ssh(
            ["check"], self.fake_run(255, "", "Permission denied"))
        self.assertEqual(code, 4)
        self.assertEqual(payload["status"], "unknown")
        self.assertEqual(payload["units"],
                         [{"unit": "gateway", "success": False}])

    def test_ssh_exception_and_missing_conf(self):
        def boom(args, **kw):
            raise OSError("no ssh binary")
        code, payload = self.run_ssh(["check"], boom)
        self.assertEqual(code, 4)
        self.assertEqual(payload["status"], "unknown")
        os.environ["ACTIVEBAN_TARGET_CONF"] = "/nonexistent/fw.conf"
        code, payload = self.run_ssh(
            ["release", "ip", "192.168.200.50", "--units",
             '["gateway"]'], self.fake_run())
        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["results"],
                         [{"unit": "gateway", "success": False}])
        self.assertEqual(self.ssh_calls, [])  # never attempted

    def test_unusable_gateway_verdict_is_not_passed_on(self):
        argv = ["ban", "ip", "192.168.200.50", "3600", "--units",
                '["gateway"]']
        for stdout in ("", "garbage\n",
                       # old pre-Unit-IF shape must not pass
                       '{"status": "ok", "op": "ban", '
                       '"target": "192.168.200.50"}\n',
                       # status/results inconsistency
                       '{"status": "ok", "op": "ban", '
                       '"target_type": "ip", '
                       '"target": "192.168.200.50", "results": '
                       '[{"unit": "gateway", "success": false}]}\n'):
            code, payload = self.run_ssh(argv,
                                         self.fake_run(0, stdout))
            self.assertEqual(code, 1, stdout)
            self.assertEqual(payload["status"], "failed", stdout)
            self.assertEqual(payload["results"],
                             [{"unit": "gateway", "success": False}],
                             stdout)

    def test_ssh_rc_must_agree_with_json_verdict(self):
        # R89: ok JSON with a non-zero ssh rc is not a success.
        argv = ["ban", "ip", "192.168.200.50", "3600", "--units",
                '["gateway"]']
        verdict = {"status": "ok", "op": "ban", "target_type": "ip",
                   "target": "192.168.200.50",
                   "results": [{"unit": "gateway", "success": True}]}
        for rc in (255, 1):
            code, payload = self.run_ssh(
                argv, self.fake_run(rc, json.dumps(verdict) + "\n"))
            self.assertEqual(code, 1, rc)
            self.assertEqual(payload["status"], "failed", rc)
            self.assertEqual(payload["results"],
                             [{"unit": "gateway", "success": False}],
                             rc)
        check_verdict = {"status": "ok", "op": "check", "units": [
            {"unit": "gateway", "success": True, "targets": []}]}
        code, payload = self.run_ssh(
            ["check"],
            self.fake_run(255, json.dumps(check_verdict) + "\n"))
        self.assertEqual(code, 4)
        self.assertEqual(payload["status"], "unknown")
        # Matching rc still passes through.
        code, payload = self.run_ssh(
            argv, self.fake_run(0, json.dumps(verdict) + "\n"))
        self.assertEqual((code, payload["status"]), (0, "ok"))

    def test_ssh_original_command_new_form_only(self):
        os.environ["ACTIVEBAN_DRY_RUN"] = "1"
        argv = ["ban", "ip", "192.168.200.50", "3600", "--units",
                '["gateway"]']
        os.environ["SSH_ORIGINAL_COMMAND"] = " ".join(
            shlex.quote(a) for a in argv)
        code, payload = self.run_main([])
        self.assertEqual(code, 0)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["results"],
                         [{"unit": "gateway", "success": True}])
        self.assertTrue(payload["dry_run"])
        # Old form and unparseable commands are refused, not run.
        os.environ["SSH_ORIGINAL_COMMAND"] = \
            "ban ip 192.168.200.50 3600"
        code, payload = self.run_main([])
        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "failed")
        os.environ["SSH_ORIGINAL_COMMAND"] = "'unbalanced"
        code, payload = self.run_main([])
        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "failed")


if __name__ == "__main__":
    unittest.main()
