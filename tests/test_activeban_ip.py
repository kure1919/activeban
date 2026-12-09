#!/usr/bin/env python3
"""Unit tests for fw.d/activeban-ip (R07-R10), no real nft needed.

The executor is loaded as a module and driven through an injected
fake nft runner, so structure validation/rebuild, JSON element
parsing, ban timeout refresh, and release verification are all
exercised without touching a live ruleset. The nft JSON fixtures
follow the documented libnftables-json shape (set elem val/expires,
rule expr match/drop); the script itself is still unverified on
real hardware.
"""
import contextlib
import copy
import io
import ipaddress
import json
import os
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
           "ACTIVEBAN_ALLOWED_CIDRS": "192.168.20.0/24 fd00::/64",
           "ACTIVEBAN_PROTECTED_IPS": "192.168.20.1",
           "ACTIVEBAN_NFT_GRACE": "300"}

    def setUp(self):
        self.saved = {k: os.environ.get(k) for k in
                      list(self.ENV) + ["ACTIVEBAN_DRY_RUN"]}
        os.environ.update(self.ENV)
        os.environ.pop("ACTIVEBAN_DRY_RUN", None)

    def tearDown(self):
        for k, v in self.saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def run_local(self, op, addr=None, ttl=None, runner=None):
        nft = ip_exec.Nft(dry=False, runner=runner or FakeRunner())
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = ip_exec.local_main(
                op, ipaddress.ip_address(addr) if addr else None, ttl,
                nft=nft, now_fn=lambda: NOW)
        payload = json.loads(buf.getvalue().strip().splitlines()[-1])
        return code, payload, nft


class TestParseArgvAndGuard(IpExecutorTest):
    def test_release_format_validation_kept(self):
        for bad in ("fe80::1", "127.0.0.1", "224.0.0.1", "0.0.0.0",
                    "192.168.20.0/24", "junk"):
            with self.assertRaises(Exception, msg=bad):
                ip_exec.parse_argv(["release", "ip", bad])

    def test_guard_ban_only_release_ignores_config_change(self):
        # Target is outside the (changed) allowed CIDRs and now on
        # the protected list: release must still remove it.
        os.environ["ACTIVEBAN_ALLOWED_CIDRS"] = "192.168.99.0/24"
        os.environ["ACTIVEBAN_PROTECTED_IPS"] = "192.168.20.50"
        runner = FakeRunner()
        code, payload, _ = self.run_local("release", "192.168.20.50",
                                          runner=runner)
        self.assertEqual(code, 0)
        self.assertEqual(payload["status"], "ok")
        self.assertTrue(any(a[:2] == ["delete", "element"]
                            for a, _ in runner.calls))

    def test_guard_still_blocks_ban_before_touching_nft(self):
        runner = FakeRunner()
        code, payload, _ = self.run_local("ban", "192.168.99.5", 3600,
                                          runner=runner)
        self.assertEqual(code, 1)
        self.assertEqual(runner.calls, [])  # no rebuild side effect
        code, _, _ = self.run_local("ban", "192.168.20.1", 3600,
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
                set_obj("banned4", [("192.168.20.50", None)]),
                "banned4", require_expires=True)

    def test_unreadable_elements_are_unknown(self):
        for elems in ([({"prefix": {"addr": "192.168.20.0",
                                     "len": 24}}, 100)],
                      [("not-an-ip", 100)],
                      [("fd00::50", 100)],          # wrong family
                      [("192.168.20.50", "soon")],  # bad expires
                      [("192.168.20.50", 100),
                       ("192.168.20.50", 200)]):    # duplicate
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
            elems4=[("192.168.20.50", 1000)]))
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
            elems4=[("192.168.20.50", 1000), ("192.168.20.51", None)],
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
        self.assertIn("192.168.20.50 timeout 1000s", script)
        self.assertIn("192.168.20.51", script)  # kept, no timeout
        self.assertIn("fd00::50 timeout 2000s", script)

    def test_failed_rebuild_not_reported_as_rebuilt(self):
        runner = FakeRunner(table="", table_rc=1,
                            table_err="Error: No such file or directory",
                            script_rcs=[1])
        code, payload, _ = self.run_local("check", runner=runner)
        self.assertEqual(code, 1)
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
            self.assertNotIn("targets", payload)
            self.assertEqual(runner.scripts(), [])


class TestBan(IpExecutorTest):
    def test_existing_element_delete_then_add_one_transaction(self):
        runner = FakeRunner(sets={"banned4": set_json(
            "banned4", [("192.168.20.50", 100)])})
        code, payload, _ = self.run_local("ban", "192.168.20.50", 3600,
                                          runner=runner)
        self.assertEqual(code, 0)
        self.assertEqual(payload["timeout_seconds"], 3900)
        scripts = runner.scripts()
        self.assertEqual(len(scripts), 1)
        lines = scripts[0].splitlines()
        self.assertEqual(lines[0], "delete element inet activeban_wan "
                                   "banned4 { 192.168.20.50 }")
        self.assertIn("192.168.20.50 timeout 3900s", lines[1])

    def test_absent_element_plain_add(self):
        runner = FakeRunner()
        code, _payload, _ = self.run_local("ban", "192.168.20.50", 3600,
                                           runner=runner)
        self.assertEqual(code, 0)
        self.assertNotIn("delete element", runner.scripts()[0])

    def test_failed_transaction_retried_against_fresh_read(self):
        # Element present on first read, expires before the
        # transaction (delete fails), absent on the retry read.
        runner = FakeRunner(
            sets={"banned4": [set_json("banned4",
                                       [("192.168.20.50", 5)]),
                              set_json("banned4")]},
            script_rcs=[1, 0])
        code, _payload, _ = self.run_local("ban", "192.168.20.50", 3600,
                                           runner=runner)
        self.assertEqual(code, 0)
        self.assertEqual(len(runner.scripts()), 2)
        self.assertNotIn("delete element", runner.scripts()[1])


class TestRelease(IpExecutorTest):
    def test_residual_element_is_failure_not_success(self):
        runner = FakeRunner(sets={"banned4": set_json(
            "banned4", [("192.168.20.50", 100)])})
        code, payload, _ = self.run_local("release", "192.168.20.50",
                                          runner=runner)
        self.assertEqual(code, 1)
        self.assertEqual(payload["status"], "failed")
        self.assertIn("still present", payload["error"])

    def test_absent_element_is_idempotent_success(self):
        runner = FakeRunner(delete_rc=1)  # delete of absent element
        code, payload, _ = self.run_local("release", "192.168.20.50",
                                          runner=runner)
        self.assertEqual(code, 0)
        self.assertEqual(payload["status"], "ok")

    def test_unreadable_verification_is_unknown(self):
        runner = FakeRunner(sets={"banned4": (1, "", "Operation not "
                                              "permitted")})
        code, payload, _ = self.run_local("release", "192.168.20.50",
                                          runner=runner)
        self.assertEqual(code, 4)
        self.assertEqual(payload["status"], "unknown")


class TestCheck(IpExecutorTest):
    def test_check_reports_logical_deadlines(self):
        runner = FakeRunner(sets={
            "banned4": set_json("banned4", [("192.168.20.50", 3900)]),
            "banned6": set_json("banned6", [("fd00:0::50", 600)])})
        code, payload, _ = self.run_local("check", runner=runner)
        self.assertEqual(code, 0)
        self.assertFalse(payload["rebuilt"])
        self.assertEqual(payload["targets"], [
            {"type": "ip", "value": "192.168.20.50",
             "expires_at": NOW + 3600},
            {"type": "ip", "value": "fd00::50",
             "expires_at": NOW + 300}])

    def test_check_unknown_never_fakes_empty(self):
        runner = FakeRunner(sets={"banned4": set_json(
            "banned4", [("192.168.20.50", None)])})  # no expires
        code, payload, _ = self.run_local("check", runner=runner)
        self.assertEqual(code, 4)
        self.assertEqual(payload["status"], "unknown")
        self.assertNotIn("targets", payload)


class TestDryRun(IpExecutorTest):
    def run_dry(self, op, addr=None, ttl=None):
        nft = ip_exec.Nft(dry=True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = ip_exec.local_main(
                op, ipaddress.ip_address(addr) if addr else None, ttl,
                nft=nft, now_fn=lambda: NOW)
        return code, json.loads(buf.getvalue().strip().splitlines()[-1])

    def test_dry_check_shows_structure_rebuild_and_reads(self):
        code, payload = self.run_dry("check")
        self.assertEqual(code, 0)
        self.assertTrue(payload["dry_run"])
        commands = "\n".join(payload["commands"])
        self.assertIn("nft -j list table inet activeban_wan", commands)
        self.assertIn("delete table inet activeban_wan", commands)
        self.assertIn("nft -j list set inet activeban_wan banned4",
                      commands)
        self.assertIn("nft -j list set inet activeban_wan banned6",
                      commands)

    def test_dry_ban_and_release_show_commands(self):
        code, payload = self.run_dry("ban", "192.168.20.50", 3600)
        self.assertEqual(code, 0)
        commands = "\n".join(payload["commands"])
        self.assertIn("nft -j list set inet activeban_wan banned4",
                      commands)
        self.assertIn("add element inet activeban_wan banned4 "
                      "{ 192.168.20.50 timeout 3900s }", commands)
        code, payload = self.run_dry("release", "192.168.20.50")
        self.assertEqual(code, 0)
        commands = "\n".join(payload["commands"])
        self.assertIn("nft delete element inet activeban_wan banned4",
                      commands)


if __name__ == "__main__":
    unittest.main()
