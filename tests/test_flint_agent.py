#!/usr/bin/env python3
"""Tests for fw.d/flint-kick-agent.sh (the OpenWrt AP agent).

The agent is driven under `sh` with its path/budget constants
sed-replaced in a copy: a fake ubus (stateful hostapd bans, call
log), a fake jshn.sh plus fake jshn binary (python3 JSON handling
with real jshn semantics: top level must be an object, array
indices are 1-based), and a temporary config/lock. No production
path is touched and no environment override exists in the agent.

Run: python3 tests/test_flint_agent.py
"""

import fcntl
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
AGENT = REPO / "fw.d" / "flint-kick-agent.sh"
MAC = "aa:bb:cc:dd:ee:01"
MAC2 = "aa:bb:cc:dd:ee:02"

FAKE_UBUS = r'''
import json, sys, time
STATE = __STATE__
LOG = __LOG__

def load():
    with open(STATE) as f:
        return json.load(f)

def save(st):
    with open(STATE, "w") as f:
        json.dump(st, f)

argv = sys.argv[1:]
with open(LOG, "a") as f:
    f.write(json.dumps(argv) + "\n")
st = load()
args = list(argv)
if args[:2] == ["-t", "5"]:
    args = args[2:]
else:
    print("missing -t 5", file=sys.stderr)
    sys.exit(90)
sleep = st.get("sleep", {})
if args == ["list"]:
    time.sleep(sleep.get("list", 0))
    if st.get("list_stdout") is not None:
        sys.stdout.write(st["list_stdout"])
    else:
        objects = st.get("objects")
        if objects is None:
            objects = ["system", "network.wireless"] + \
                ["hostapd." + b for b in st["bans"]]
        sys.stdout.write("\n".join(objects) + "\n")
    sys.exit(st.get("list_rc", 0))
if len(args) >= 3 and args[0] == "call" and args[1].startswith("hostapd."):
    bss = args[1][len("hostapd."):]
    method = args[2]
    if bss not in st["bans"]:
        print("object not found", file=sys.stderr)
        sys.exit(4)
    if method == "list_bans":
        time.sleep(sleep.get("list_bans", 0))
        ov = st.get("list_bans_override", {}).get(bss)
        if ov is not None:
            sys.stdout.write(ov.get("stdout", ""))
            sys.exit(ov.get("rc", 0))
        print(json.dumps({"clients": st["bans"][bss]}))
        sys.exit(0)
    if method == "del_client":
        time.sleep(sleep.get("del_client", 0))
        payload = json.loads(args[3])
        ov = st.get("del_override", {}).get(bss, {})
        if ov.get("apply", True):
            addr = payload["addr"]
            bans = [m for m in st["bans"][bss]
                    if m.lower() != addr.lower()]
            if payload["ban_time"] > 0:
                bans.append(addr)
            st["bans"][bss] = bans
            save(st)
        sys.stdout.write(ov.get("stdout", "{}\n"))
        sys.exit(ov.get("rc", 0))
print("bad fake ubus argv", file=sys.stderr)
sys.exit(91)
'''

JSHN_HELPER = r"""
import json, re, shlex, sys

def san(s):
    return re.sub(r"[^A-Za-z0-9_]", "_", str(s))

def typename(node):
    if isinstance(node, dict):
        return "object"
    if isinstance(node, list):
        return "array"
    if isinstance(node, str):
        return "string"
    if isinstance(node, bool):
        return "boolean"
    if isinstance(node, int):
        return "int"
    if isinstance(node, float):
        return "double"
    return ""

assignments = []
names = []

def emit(name, value):
    assignments.append("%s=%s" % (name, shlex.quote(value)))
    names.append(name)

def walk(node, path):
    suffix = "".join("_" + san(part) for part in path)
    if isinstance(node, dict):
        emit("_JSHN_KEYS" + suffix, " ".join(node.keys()))
        for key, value in node.items():
            emit("_JSHN_TYPE" + suffix + "_" + san(key), typename(value))
            walk(value, path + [key])
    elif isinstance(node, list):
        emit("_JSHN_KEYS" + suffix,
             " ".join(str(i + 1) for i in range(len(node))))
        for i, value in enumerate(node):
            emit("_JSHN_TYPE" + suffix + "_" + str(i + 1),
                 typename(value))
            walk(value, path + [str(i + 1)])
    else:
        if node is None:
            value = ""
        elif isinstance(node, bool):
            value = "1" if node else "0"
        else:
            value = str(node)
        emit("_JSHN_VAL" + suffix, value)

try:
    data = json.loads(sys.argv[1])
except Exception:
    sys.exit(1)
if not isinstance(data, dict):
    sys.exit(1)
walk(data, [])
emit("_JSHN_VARS", " ".join(names))
print("\n".join(assignments))
"""

# Like the real jshn.sh, json_load expands the document into
# shell variables once; the json_get_* functions are then pure
# shell lookups (and array indices are 1-based).
JSHN_SH = r"""
_JSHN_HELPER=__HELPER__
_JSHN_CUR=""
_JSHN_VARS=""
json_init() {
    local _v
    for _v in $_JSHN_VARS; do
        unset "$_v"
    done
    _JSHN_VARS=""
    _JSHN_CUR=""
}
json_load() {
    local _out
    _JSHN_CUR=""
    _out=$(__PYTHON__ "$_JSHN_HELPER" "$1") || return 1
    eval "$_out"
}
_jshn_suffix() {
    # $1: extra key or ""; sets _JSHN_SUFFIX for cur + key.
    local _rest=$_JSHN_CUR _part
    _JSHN_SUFFIX=""
    while [ -n "$_rest" ]; do
        case $_rest in
            *.*) _part=${_rest%%.*}; _rest=${_rest#*.} ;;
            *) _part=$_rest; _rest="" ;;
        esac
        _JSHN_SUFFIX="$_JSHN_SUFFIX"_"$(printf '%s' "$_part" | tr -c 'A-Za-z0-9_' '_')"
    done
    if [ -n "$1" ]; then
        _JSHN_SUFFIX="$_JSHN_SUFFIX"_"$(printf '%s' "$1" | tr -c 'A-Za-z0-9_' '_')"
    fi
}
json_get_keys() {
    local _var
    _jshn_suffix "$2"
    _var="_JSHN_KEYS$_JSHN_SUFFIX"
    eval "$1=\"\${$_var-}\""
}
json_get_type() {
    local _var
    _jshn_suffix "$2"
    _var="_JSHN_TYPE$_JSHN_SUFFIX"
    eval "$1=\"\${$_var-}\""
}
json_get_var() {
    local _var
    _jshn_suffix "$2"
    _var="_JSHN_VAL$_JSHN_SUFFIX"
    eval "$1=\"\${$_var-}\""
}
json_select() {
    local _type
    if [ -z "$1" ]; then
        _JSHN_CUR=""
        return 0
    fi
    if [ "$1" = ".." ]; then
        case $_JSHN_CUR in
            *.*) _JSHN_CUR=${_JSHN_CUR%.*} ;;
            *) _JSHN_CUR="" ;;
        esac
        return 0
    fi
    json_get_type _type "$1"
    case $_type in
        object|array) ;;
        *) return 1 ;;
    esac
    if [ -n "$_JSHN_CUR" ]; then
        _JSHN_CUR="$_JSHN_CUR.$1"
    else
        _JSHN_CUR=$1
    fi
    return 0
}
"""

FAKE_JSHN_BIN = r'''
import json, sys
if len(sys.argv) == 3 and sys.argv[1] == "-r":
    try:
        data = json.loads(sys.argv[2])
    except Exception:
        sys.exit(1)
    sys.exit(0 if isinstance(data, dict) else 1)
sys.exit(2)
'''


class FlintAgentTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.state_path = self.dir / "ubus-state.json"
        self.log_path = self.dir / "ubus.log"
        self.config_path = self.dir / "flint-kick.conf"
        self.write_state({"bans": {"phy0-ap0": [], "phy0-ap1": []}})
        self.config_path.write_text("UNITS=phy0-ap0,phy0-ap1\n")
        self.log_path.write_text("")

        fake_ubus = self.dir / "ubus"
        fake_ubus.write_text(
            "#!%s\n" % sys.executable + FAKE_UBUS
            .replace("__STATE__", repr(str(self.state_path)))
            .replace("__LOG__", repr(str(self.log_path))))
        fake_ubus.chmod(0o755)
        self.fake_ubus = fake_ubus

        helper = self.dir / "jshn_helper.py"
        helper.write_text(JSHN_HELPER)
        jshn_sh = self.dir / "jshn.sh"
        jshn_sh.write_text(JSHN_SH
                           .replace("__HELPER__", shlex.quote(str(helper)))
                           .replace("__PYTHON__",
                                    shlex.quote(sys.executable)))
        self.jshn_sh = jshn_sh

        jshn_bin = self.dir / "jshn"
        jshn_bin.write_text("#!%s\n" % sys.executable + FAKE_JSHN_BIN)
        jshn_bin.chmod(0o755)
        self.jshn_bin = jshn_bin

        self.constants = {
            "CONFIG_FILE": str(self.config_path),
            "UBUS_BIN": str(fake_ubus),
            "JSHN_SH": str(jshn_sh),
            "JSHN_BIN": str(jshn_bin),
            "LOCK_FILE": str(self.dir / "flint-kick.lock"),
        }

    def tearDown(self):
        self.tmp.cleanup()

    # -- harness ----------------------------------------------------

    def write_state(self, state):
        self.state_path.write_text(json.dumps(state))

    def read_state(self):
        return json.loads(self.state_path.read_text())

    def update_state(self, **kw):
        state = self.read_state()
        state.update(kw)
        self.write_state(state)

    def agent_copy(self, extra_constants=None):
        text = AGENT.read_text()
        constants = dict(self.constants)
        if extra_constants:
            constants.update(extra_constants)
        for name, value in constants.items():
            if isinstance(value, int):
                replacement = "%s=%d" % (name, value)
            else:
                replacement = "%s=%s" % (name, shlex.quote(value))
            text, n = re.subn(r"^%s=.*$" % name, replacement, text,
                              count=1, flags=re.M)
            self.assertEqual(n, 1, "constant %s not found" % name)
        path = self.dir / "agent.sh"
        path.write_text(text)
        return path

    def run_agent(self, ssh_command=None, argv=None, extra_constants=None):
        env = dict(os.environ)
        env.pop("SSH_ORIGINAL_COMMAND", None)
        if ssh_command is not None:
            env["SSH_ORIGINAL_COMMAND"] = ssh_command
        proc = subprocess.run(
            ["sh", str(self.agent_copy(extra_constants))] + (argv or []),
            capture_output=True, text=True, env=env, timeout=30)
        lines = proc.stdout.splitlines()
        self.assertEqual(len(lines), 1,
                         "stdout must be one line: %r" % proc.stdout)
        return proc.returncode, json.loads(lines[0]), proc.stderr

    def ubus_log(self):
        return [json.loads(line) for line in
                self.log_path.read_text().splitlines() if line]

    def calls(self, method=None, bss=None):
        out = []
        for argv in self.ubus_log():
            self.assertEqual(argv[:2], ["-t", "5"])
            args = argv[2:]
            if method == "list":
                if args == ["list"]:
                    out.append(args)
            elif len(args) >= 3 and args[0] == "call" \
                    and args[2] == method \
                    and (bss is None or args[1] == "hostapd." + bss):
                out.append(args)
        return out

    # -- check ------------------------------------------------------

    def test_check_empty_bans_ok(self):
        rc, resp, _ = self.run_agent("check")
        self.assertEqual(rc, 0)
        self.assertEqual(resp["status"], "ok")
        self.assertIs(resp["config_ok"], True)
        self.assertEqual(resp["units"], [
            {"unit": "phy0-ap0", "success": True, "targets": []},
            {"unit": "phy0-ap1", "success": True, "targets": []},
        ])
        self.assertEqual(len(self.calls("list")), 1)

    def test_check_reports_bans_normalized_no_expires_at(self):
        self.write_state({"bans": {"phy0-ap0": [MAC.upper(), MAC2],
                                   "phy0-ap1": []}})
        rc, resp, _ = self.run_agent("check")
        self.assertEqual(rc, 0)
        targets = resp["units"][0]["targets"]
        self.assertEqual(targets, [{"type": "mac", "value": MAC},
                                   {"type": "mac", "value": MAC2}])
        for target in targets:
            self.assertNotIn("expires_at", target)

    def check_one_unit_fails(self, override):
        self.update_state(list_bans_override={"phy0-ap0": override})
        rc, resp, _ = self.run_agent("check")
        self.assertEqual(rc, 4)
        self.assertEqual(resp["status"], "unknown")
        self.assertEqual(resp["units"][0],
                         {"unit": "phy0-ap0", "success": False})
        self.assertNotIn("targets", resp["units"][0])
        # The other unit is still observed.
        self.assertEqual(resp["units"][1],
                         {"unit": "phy0-ap1", "success": True,
                          "targets": []})

    def test_check_broken_json(self):
        self.check_one_unit_fails({"stdout": '{"clients": [}'})

    def test_check_truncated_output(self):
        self.check_one_unit_fails(
            {"stdout": '{"clients": ["%s"]' % MAC})

    def test_check_missing_clients_key(self):
        self.check_one_unit_fails({"stdout": "{}"})

    def test_check_mac_in_other_field(self):
        self.check_one_unit_fails(
            {"stdout": json.dumps({"other": [MAC]})})
        self.log_path.write_text("")
        self.check_one_unit_fails(
            {"stdout": json.dumps({"clients": [], "extra": [MAC]})})

    def test_check_type_violations(self):
        for stdout in [
                json.dumps({"clients": {"a": MAC}}),
                json.dumps({"clients": MAC}),
                json.dumps({"clients": [123]}),
                json.dumps({"clients": [None]}),
                json.dumps({"clients": [[MAC]]}),
                json.dumps({"clients": ["not-a-mac"]}),
                json.dumps({"clients": ["01:00:5e:00:00:01"]}),
                json.dumps({"clients": ["00:00:00:00:00:00"]}),
                json.dumps([MAC]),
                "",
                "   \n",
        ]:
            with self.subTest(stdout=stdout):
                self.log_path.write_text("")
                self.check_one_unit_fails({"stdout": stdout})

    def test_check_duplicate_macs_case_insensitive(self):
        self.check_one_unit_fails(
            {"stdout": json.dumps({"clients": [MAC, MAC.upper()]})})

    def test_check_ubus_failure_with_valid_stdout(self):
        self.check_one_unit_fails(
            {"rc": 4, "stdout": json.dumps({"clients": []})})

    def test_check_oversize_output(self):
        macs = ["aa:bb:cc:%02x:%02x:%02x" % (i >> 16, (i >> 8) & 255,
                                              i & 255)
                for i in range(6000)]
        stdout = json.dumps({"clients": macs})
        self.assertGreater(len(stdout), 65536)
        self.check_one_unit_fails({"stdout": stdout})

    # -- ban / release ----------------------------------------------

    def test_ban_success_payload_and_state(self):
        rc, resp, _ = self.run_agent(
            "ban %s 60 phy0-ap0 phy0-ap1" % MAC)
        self.assertEqual(rc, 0)
        self.assertEqual(resp, {
            "status": "ok", "op": "ban", "target_type": "mac",
            "target": MAC,
            "results": [{"unit": "phy0-ap0", "success": True},
                        {"unit": "phy0-ap1", "success": True}]})
        for args in self.calls("del_client"):
            payload = json.loads(args[3])
            self.assertEqual(payload, {"addr": MAC, "reason": 5,
                                       "deauth": True,
                                       "ban_time": 60000})
        state = self.read_state()
        self.assertEqual(state["bans"]["phy0-ap0"], [MAC])
        self.assertEqual(state["bans"]["phy0-ap1"], [MAC])

    def test_ban_refresh_no_release_no_precheck(self):
        self.write_state({"bans": {"phy0-ap0": [MAC], "phy0-ap1": []}})
        rc, resp, _ = self.run_agent("ban %s 1800 phy0-ap0" % MAC)
        self.assertEqual(rc, 0)
        self.assertEqual(resp["status"], "ok")
        seq = [a[2] for a in self.calls("del_client", "phy0-ap0")] + \
              [a[2] for a in self.calls("list_bans", "phy0-ap0")]
        log = [argv[2:] for argv in self.ubus_log()]
        methods = [a[2] for a in log if len(a) >= 3]
        self.assertEqual(methods, ["del_client", "list_bans"])
        self.assertEqual(seq[0], "del_client")
        payload = json.loads(self.calls("del_client")[0][3])
        self.assertEqual(payload["ban_time"], 1800000)

    def test_ban_del_failure_despite_readback_present(self):
        self.update_state(del_override={
            "phy0-ap0": {"rc": 1, "apply": True, "stdout": "{}"}})
        rc, resp, _ = self.run_agent("ban %s 60 phy0-ap0 phy0-ap1" % MAC)
        self.assertEqual(rc, 1)
        self.assertEqual(resp["status"], "partial")
        self.assertEqual([r["success"] for r in resp["results"]],
                         [False, True])

    def test_ban_del_broken_json_despite_applied(self):
        self.update_state(del_override={
            "phy0-ap0": {"rc": 0, "apply": True,
                         "stdout": '{"status":}'}})
        rc, resp, _ = self.run_agent("ban %s 60 phy0-ap0" % MAC)
        self.assertEqual(rc, 1)
        self.assertEqual(resp["status"], "failed")

    # R105: del_client success may carry empty stdout; the
    # verdict still comes from the list_bans read-back.
    def test_ban_del_empty_stdout_applied(self):
        self.update_state(del_override={
            "phy0-ap0": {"rc": 0, "apply": True, "stdout": ""}})
        rc, resp, _ = self.run_agent("ban %s 60 phy0-ap0" % MAC)
        self.assertEqual(rc, 0)
        self.assertEqual(resp["status"], "ok")
        self.assertEqual(resp["results"],
                         [{"unit": "phy0-ap0", "success": True}])
        self.assertEqual(self.read_state()["bans"]["phy0-ap0"], [MAC])
        methods = [a[2] for a in (argv[2:] for argv in self.ubus_log())
                   if len(a) >= 3]
        self.assertEqual(methods, ["del_client", "list_bans"])

    def test_ban_del_empty_stdout_not_applied(self):
        self.update_state(del_override={
            "phy0-ap0": {"rc": 0, "apply": False, "stdout": ""}})
        rc, resp, _ = self.run_agent("ban %s 60 phy0-ap0" % MAC)
        self.assertEqual(rc, 1)
        self.assertEqual(resp["status"], "failed")
        self.assertEqual(resp["results"][0]["success"], False)
        self.assertEqual(self.read_state()["bans"]["phy0-ap0"], [])

    def test_release_del_empty_stdout_applied(self):
        self.write_state({"bans": {"phy0-ap0": [MAC], "phy0-ap1": []}})
        self.update_state(del_override={
            "phy0-ap0": {"rc": 0, "apply": True, "stdout": ""}})
        rc, resp, _ = self.run_agent("release %s phy0-ap0" % MAC)
        self.assertEqual(rc, 0)
        self.assertEqual(resp["status"], "ok")
        self.assertEqual(self.read_state()["bans"]["phy0-ap0"], [])

    def test_release_del_empty_stdout_not_applied(self):
        self.write_state({"bans": {"phy0-ap0": [MAC], "phy0-ap1": []}})
        self.update_state(del_override={
            "phy0-ap0": {"rc": 0, "apply": False, "stdout": ""}})
        rc, resp, _ = self.run_agent("release %s phy0-ap0" % MAC)
        self.assertEqual(rc, 1)
        self.assertEqual(resp["status"], "failed")
        self.assertEqual(resp["results"][0]["success"], False)
        self.assertEqual(self.read_state()["bans"]["phy0-ap0"], [MAC])

    def test_del_empty_stdout_nonzero_rc_still_fails(self):
        # Empty stdout does not rescue a non-zero exit, for
        # either operation, even when the physical state moved.
        self.update_state(del_override={
            "phy0-ap0": {"rc": 1, "apply": True, "stdout": ""}})
        rc, resp, _ = self.run_agent("ban %s 60 phy0-ap0" % MAC)
        self.assertEqual(rc, 1)
        self.assertEqual(resp["results"][0]["success"], False)
        self.assertEqual(self.read_state()["bans"]["phy0-ap0"], [MAC])
        self.log_path.write_text("")
        rc, resp, _ = self.run_agent("release %s phy0-ap0" % MAC)
        self.assertEqual(rc, 1)
        self.assertEqual(resp["results"][0]["success"], False)
        self.assertEqual(self.read_state()["bans"]["phy0-ap0"], [])

    def test_del_whitespace_stdout_rejected(self):
        # Only exactly-empty stdout is the no-data success;
        # whitespace is non-empty non-JSON and stays rejected.
        self.update_state(del_override={
            "phy0-ap0": {"rc": 0, "apply": True, "stdout": "  \n"}})
        rc, resp, _ = self.run_agent("ban %s 60 phy0-ap0" % MAC)
        self.assertEqual(rc, 1)
        self.assertEqual(resp["results"][0]["success"], False)

    def test_ban_not_applied_readback_absent(self):
        self.update_state(del_override={
            "phy0-ap0": {"rc": 0, "apply": False, "stdout": "{}"}})
        rc, resp, _ = self.run_agent("ban %s 60 phy0-ap0" % MAC)
        self.assertEqual(rc, 1)
        self.assertEqual(resp["results"][0]["success"], False)

    def test_release_present(self):
        self.write_state({"bans": {"phy0-ap0": [MAC], "phy0-ap1": [MAC]}})
        rc, resp, _ = self.run_agent("release %s phy0-ap0 phy0-ap1" % MAC)
        self.assertEqual(rc, 0)
        self.assertEqual(resp["status"], "ok")
        for args in self.calls("del_client"):
            payload = json.loads(args[3])
            self.assertEqual(payload["ban_time"], 0)
            self.assertIs(payload["deauth"], False)
        state = self.read_state()
        self.assertEqual(state["bans"], {"phy0-ap0": [], "phy0-ap1": []})

    def test_release_absent_no_del_client(self):
        rc, resp, _ = self.run_agent("release %s phy0-ap0 phy0-ap1" % MAC)
        self.assertEqual(rc, 0)
        self.assertEqual(resp["status"], "ok")
        self.assertEqual(self.calls("del_client"), [])
        self.assertEqual(len(self.calls("list_bans")), 2)

    def test_release_del_failure_despite_absent_after(self):
        self.write_state({"bans": {"phy0-ap0": [MAC], "phy0-ap1": []}})
        self.update_state(del_override={
            "phy0-ap0": {"rc": 1, "apply": True, "stdout": "{}"}})
        rc, resp, _ = self.run_agent("release %s phy0-ap0" % MAC)
        self.assertEqual(rc, 1)
        self.assertEqual(resp["results"][0]["success"], False)
        self.assertEqual(self.read_state()["bans"]["phy0-ap0"], [])

    def test_release_invalid_list_bans_no_del(self):
        self.update_state(list_bans_override={
            "phy0-ap0": {"stdout": '{"clients": "x"}'}})
        rc, resp, _ = self.run_agent("release %s phy0-ap0" % MAC)
        self.assertEqual(rc, 1)
        self.assertEqual(resp["results"][0]["success"], False)
        self.assertEqual(self.calls("del_client"), [])

    def test_unknown_bss_mixed_others_execute(self):
        rc, resp, _ = self.run_agent(
            "ban %s 60 phy0-ap0 phy9-ap9 phy0-ap1" % MAC)
        self.assertEqual(rc, 1)
        self.assertEqual(resp["status"], "partial")
        self.assertEqual(resp["results"], [
            {"unit": "phy0-ap0", "success": True},
            {"unit": "phy9-ap9", "success": False},
            {"unit": "phy0-ap1", "success": True}])
        for argv in self.ubus_log():
            self.assertNotIn("hostapd.phy9-ap9", argv)

    def test_malformed_bss_mixed_others_execute(self):
        rc, resp, _ = self.run_agent(
            "release %s 9bad phy0-ap0" % MAC)
        self.assertEqual(rc, 1)
        self.assertEqual([r["success"] for r in resp["results"]],
                         [False, True])

    def test_ban_does_not_enumerate_ubus_list(self):
        # Even with an excluded BSS on ubus, ban must not let
        # the enumeration falsify the named unit (R83).
        self.update_state(objects=["hostapd.phy0-ap0", "hostapd.phy0-ap1",
                                   "hostapd.phy1-ap0"])
        rc, resp, _ = self.run_agent("ban %s 60 phy0-ap0" % MAC)
        self.assertEqual(rc, 0)
        self.assertEqual(resp["status"], "ok")
        self.assertEqual(self.calls("list"), [])

    # -- input validation -------------------------------------------

    def assert_no_ubus(self):
        self.assertEqual(self.ubus_log(), [])

    def test_input_rejections_no_physical_op(self):
        cases = [
            "check extra",
            "frobnicate",
            "ban %s 60" % MAC,
            "release %s" % MAC,
            "ban %s 1801 phy0-ap0" % MAC,
            "ban %s 0 phy0-ap0" % MAC,
            "ban %s 0000 phy0-ap0" % MAC,
            "ban %s abc phy0-ap0" % MAC,
            "ban %s -5 phy0-ap0" % MAC,
            "ban 01:00:5e:00:00:01 60 phy0-ap0",
            "ban ff:ff:ff:ff:ff:ff 60 phy0-ap0",
            "ban 00:00:00:00:00:00 60 phy0-ap0",
            "ban zz:zz:zz:zz:zz:zz 60 phy0-ap0",
            "ban %s 60 phy0-ap0 phy0-ap0" % MAC,
            "ban %s 60 phy0-*" % MAC,
            "ban %s 60 phy0-ap0;reboot" % MAC,
            "ban %s 60 'phy0-ap0'" % MAC,
            "ban %s 60 phy0-ap0\ncheck" % MAC,
            "ban %s 60\tphy0-ap0" % MAC,
            " ban %s 60 phy0-ap0" % MAC,
            "ban  %s 60 phy0-ap0" % MAC,
            "ban %s 60 phy0-ap0 " % MAC,
            "",
        ]
        for command in cases:
            with self.subTest(command=command):
                self.log_path.write_text("")
                rc, resp, stderr = self.run_agent(command)
                self.assertIn(rc, (1, 4))
                self.assertIn(resp["status"], ("failed", "unknown"))
                self.assert_no_ubus()

    def test_invalid_input_not_echoed(self):
        rc, resp, stderr = self.run_agent(
            "ban zz:zz:zz:zz:zz:zz 60 phy0-ap0")
        self.assertEqual(rc, 1)
        self.assertEqual(resp["status"], "failed")
        self.assertIsNone(resp["target"])
        self.assertNotIn("zz:zz", json.dumps(resp))
        self.assertNotIn("zz:zz", stderr)
        rc, resp, stderr = self.run_agent("frobnicate")
        self.assertNotIn("frobnicate", json.dumps(resp))
        self.assertNotIn("frobnicate", stderr)

    def test_leading_zero_ttl_normalized(self):
        rc, resp, _ = self.run_agent("ban %s 00060 phy0-ap0" % MAC)
        self.assertEqual(rc, 0)
        payload = json.loads(self.calls("del_client")[0][3])
        self.assertEqual(payload["ban_time"], 60000)

    def test_privacy_mac_and_uppercase_accepted(self):
        rc, resp, _ = self.run_agent(
            "ban DA:BB:CC:DD:EE:01 60 phy0-ap0")
        self.assertEqual(rc, 0)
        self.assertEqual(resp["target"], "da:bb:cc:dd:ee:01")
        payload = json.loads(self.calls("del_client")[0][3])
        self.assertEqual(payload["addr"], "da:bb:cc:dd:ee:01")

    def test_argv_mode_and_ssh_command_precedence(self):
        rc, resp, _ = self.run_agent(argv=["check"])
        self.assertEqual(rc, 0)
        self.assertEqual(resp["op"], "check")
        rc, resp, _ = self.run_agent(
            ssh_command="release %s phy0-ap0" % MAC, argv=["check"])
        self.assertEqual(rc, 0)
        self.assertEqual(resp["op"], "release")

    # -- configuration ----------------------------------------------

    def test_config_space_separated_units(self):
        self.config_path.write_text(
            "# comment\n\nUNITS=phy0-ap0 phy0-ap1\n")
        rc, resp, _ = self.run_agent("check")
        self.assertEqual(rc, 0)
        self.assertIs(resp["config_ok"], True)

    def test_config_unknown_key_check_observes_ban_refuses(self):
        self.config_path.write_text(
            "UNITS=phy0-ap0,phy0-ap1\nBOGUS=1\n")
        self.write_state({"bans": {"phy0-ap0": [MAC], "phy0-ap1": []}})
        rc, resp, _ = self.run_agent("check")
        self.assertEqual(rc, 4)
        self.assertEqual(resp["status"], "unknown")
        self.assertIs(resp["config_ok"], False)
        self.assertEqual(resp["units"][0]["targets"],
                         [{"type": "mac", "value": MAC}])
        self.log_path.write_text("")
        rc, resp, _ = self.run_agent("ban %s 60 phy0-ap0" % MAC)
        self.assertEqual(rc, 1)
        self.assertEqual(resp["status"], "failed")
        self.assert_no_ubus()

    def test_config_anomalies_units_unknown(self):
        for content in [
                "UNITS=phy0-ap0\nUNITS=phy0-ap1\n",
                "UNITS=\n",
                "UNITS=phy0-ap0,,phy0-ap1\n",
                "UNITS=phy0-ap0,phy0-ap0\n",
                "UNITS=PHY0-AP0\n",
                "OTHER=phy0-ap0\n",
                "UNITS phy0-ap0\n",
                "",
        ]:
            with self.subTest(content=content):
                self.config_path.write_text(content)
                self.log_path.write_text("")
                rc, resp, _ = self.run_agent("check")
                self.assertEqual(rc, 4)
                self.assertIs(resp["config_ok"], False)
                self.assertEqual(resp["units"], [])
                self.assert_no_ubus()

    def test_config_missing_file(self):
        self.config_path.unlink()
        rc, resp, _ = self.run_agent("check")
        self.assertEqual(rc, 4)
        self.assertIs(resp["config_ok"], False)
        self.assertEqual(resp["units"], [])

    def test_excluded_bss_on_ubus_is_normal_not_observed(self):
        # A BSS registered on ubus but outside UNITS is a
        # deliberately excluded SSID (e.g. management): check is
        # ok, reports only the allowed units, and the excluded
        # BSS is still not operable.
        self.write_state({"bans": {"phy0-ap0": [MAC], "phy0-ap1": []},
                          "objects": ["system", "hostapd.phy0-ap0",
                                      "hostapd.phy0-ap1",
                                      "hostapd.phy1-ap0"]})
        rc, resp, _ = self.run_agent("check")
        self.assertEqual(rc, 0)
        self.assertEqual(resp["status"], "ok")
        self.assertIs(resp["config_ok"], True)
        self.assertEqual([u["unit"] for u in resp["units"]],
                         ["phy0-ap0", "phy0-ap1"])
        self.assertEqual(resp["units"][0]["targets"],
                         [{"type": "mac", "value": MAC}])
        self.assertEqual(resp["units"][1]["success"], True)
        rc, resp, _ = self.run_agent("ban %s 60 phy1-ap0" % MAC)
        self.assertEqual(rc, 1)
        self.assertEqual(resp["results"],
                         [{"unit": "phy1-ap0", "success": False}])
        for argv in self.ubus_log():
            self.assertNotIn("hostapd.phy1-ap0", argv)

    def test_allowed_bss_missing_from_ubus_list(self):
        self.write_state({"bans": {"phy0-ap0": [MAC], "phy0-ap1": []},
                          "objects": ["system", "hostapd.phy0-ap0"]})
        rc, resp, _ = self.run_agent("check")
        self.assertEqual(rc, 4)
        self.assertIs(resp["config_ok"], False)
        self.assertEqual(resp["units"][0]["targets"],
                         [{"type": "mac", "value": MAC}])

    def test_ubus_list_failure_config_not_ok_observation_kept(self):
        self.write_state({"bans": {"phy0-ap0": [MAC], "phy0-ap1": []},
                          "list_rc": 4, "list_stdout": ""})
        rc, resp, _ = self.run_agent("check")
        self.assertEqual(rc, 4)
        self.assertIs(resp["config_ok"], False)
        self.assertEqual(resp["units"][0]["targets"],
                         [{"type": "mac", "value": MAC}])

    def test_jshn_missing_all_units_fail(self):
        missing = {"JSHN_SH": str(self.dir / "no-jshn.sh")}
        rc, resp, _ = self.run_agent("check", extra_constants=missing)
        self.assertEqual(rc, 4)
        self.assertIs(resp["config_ok"], False)
        self.assertEqual(resp["units"], [
            {"unit": "phy0-ap0", "success": False},
            {"unit": "phy0-ap1", "success": False}])
        self.assert_no_ubus()
        self.log_path.write_text("")
        rc, resp, _ = self.run_agent("ban %s 60 phy0-ap0" % MAC,
                                     extra_constants=missing)
        self.assertEqual(rc, 1)
        self.assertEqual(resp["status"], "failed")
        self.assert_no_ubus()

    # -- lock / deadline ----------------------------------------------

    # R106: flock is mandatory. Missing flock, an unopenable
    # lock file, and a wait timeout all fail before any ubus
    # operation; there is no fallback lock.
    def test_flock_missing_no_ubus(self):
        no_flock = {"FLOCK_BIN": str(self.dir / "no-flock")}
        rc, resp, stderr = self.run_agent(
            "ban %s 60 phy0-ap0 phy0-ap1" % MAC,
            extra_constants=no_flock)
        self.assertEqual(rc, 1)
        self.assertEqual(resp["status"], "failed")
        self.assertEqual(resp["error"], "lock_unavailable")
        self.assertIn("lock_unavailable", stderr)
        self.assertEqual([r["success"] for r in resp["results"]],
                         [False, False])
        self.assert_no_ubus()
        self.assertEqual(self.read_state()["bans"],
                         {"phy0-ap0": [], "phy0-ap1": []})
        rc, resp, _ = self.run_agent("check",
                                     extra_constants=no_flock)
        self.assertEqual(rc, 4)
        self.assertEqual(resp["status"], "unknown")
        self.assertEqual(resp["error"], "lock_unavailable")
        self.assertTrue(all(not u["success"] for u in resp["units"]))
        self.assert_no_ubus()

    def test_lock_file_unopenable_no_ubus(self):
        # A directory where the lock file should be cannot be
        # opened for append.
        lock_as_dir = self.dir / "lock-as-dir"
        lock_as_dir.mkdir()
        rc, resp, stderr = self.run_agent(
            "ban %s 60 phy0-ap0" % MAC,
            extra_constants={"LOCK_FILE": str(lock_as_dir)})
        self.assertEqual(rc, 1)
        self.assertEqual(resp["status"], "failed")
        self.assertEqual(resp["error"], "lock_unavailable")
        self.assertIn("lock_unavailable", stderr)
        self.assert_no_ubus()
        self.assertEqual(self.read_state()["bans"]["phy0-ap0"], [])

    def test_flock_timeout_no_ubus(self):
        lock_path = Path(self.constants["LOCK_FILE"])
        with open(lock_path, "a+") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            rc, resp, stderr = self.run_agent(
                "ban %s 60 phy0-ap0 phy0-ap1" % MAC,
                extra_constants={"LOCK_WAIT_SEC": 1})
            self.assertEqual(rc, 1)
            self.assertEqual(resp["status"], "failed")
            self.assertEqual(resp["error"], "lock_timeout")
            self.assertIn("lock_timeout", stderr)
            self.assertEqual([r["success"] for r in resp["results"]],
                             [False, False])
            self.assert_no_ubus()
            self.assertEqual(self.read_state()["bans"],
                             {"phy0-ap0": [], "phy0-ap1": []})
        # Once the holder releases, the same command succeeds:
        # the timeout left no stale lock behind.
        rc, resp, _ = self.run_agent("ban %s 60 phy0-ap0" % MAC)
        self.assertEqual(rc, 0)
        self.assertEqual(resp["status"], "ok")

    def test_busybox_flock_without_w_option(self):
        # Real APs run BusyBox flock: no -w, only -n. A wrapper
        # that rejects -w like BusyBox and delegates -n to the
        # real flock must still let the agent lock and act.
        real_flock = shutil.which("flock")
        if real_flock is None:
            self.skipTest("no flock on test host")
        log = self.dir / "flock-args.log"
        wrapper = self.dir / "busybox-flock"
        wrapper.write_text(
            "#!/bin/sh\n"
            "printf '%%s\\n' \"$*\" >> %s\n"
            "case \" $* \" in *' -w '*) exit 1 ;; esac\n"
            "exec %s \"$@\"\n"
            % (shlex.quote(str(log)), shlex.quote(real_flock)))
        wrapper.chmod(0o755)
        rc, resp, _ = self.run_agent(
            "ban %s 60 phy0-ap0" % MAC,
            extra_constants={"FLOCK_BIN": str(wrapper)})
        self.assertEqual(rc, 0)
        self.assertEqual(resp["status"], "ok")
        args = log.read_text().splitlines()
        self.assertTrue(args)
        self.assertTrue(all(a == "-n 9" for a in args), args)

    def test_flock_retry_acquires_after_holder_releases(self):
        # Bounded wait is the agent's own -n retry loop: a lock
        # released inside LOCK_WAIT_SEC is acquired, not a
        # lock_timeout.
        lock_path = Path(self.constants["LOCK_FILE"])
        holder = open(lock_path, "a+")
        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        timer = threading.Timer(1.2, holder.close)
        timer.start()
        try:
            start = time.monotonic()
            rc, resp, _ = self.run_agent(
                "ban %s 60 phy0-ap0" % MAC,
                extra_constants={"LOCK_WAIT_SEC": 5})
            elapsed = time.monotonic() - start
        finally:
            timer.cancel()
            holder.close()
        self.assertEqual(rc, 0)
        self.assertEqual(resp["status"], "ok")
        self.assertGreaterEqual(elapsed, 1.0)

    def test_deadline_remaining_units_fail(self):
        self.update_state(sleep={"list_bans": 2})
        rc, resp, _ = self.run_agent(
            "check", extra_constants={"DEADLINE_SEC": 1})
        self.assertEqual(rc, 4)
        self.assertEqual(resp["status"], "unknown")
        self.assertEqual(resp["units"][0]["success"], True)
        self.assertEqual(resp["units"][1],
                         {"unit": "phy0-ap1", "success": False})


if __name__ == "__main__":
    unittest.main()
