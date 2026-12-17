#!/usr/bin/env python3
"""Local-prefix lookup failure must not widen neighbor candidates.

`_local_prefixes()` used to return [] on any `ip -j addr` failure
(non-zero exit, timeout, unparseable JSON), and `parse_neigh_json`
read an empty prefix list as "no filtering" — so a lookup failure
silently adopted neighbor entries from outside the directly
connected segments as identification candidates.

Contract under test:
  - success: list of prefixes (possibly [] when the host has no IPv4
    address; that is a normal result, no warning);
  - failure: None plus a warning log, and the neighbor source yields
    no candidates at all (fail-closed, never "unfiltered");
  - parse_neigh_json: None / [] / all-invalid prefixes all adopt
    nothing; a valid prefix still filters to its segment;
  - dropping the neighbor source does not stop unrelated sources
    (DHCP lease / static map still resolve).
"""
import json
import logging
import subprocess
import sys
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import everytrust_resolver as resolver

T0 = 1_800_000_000
MAC_IN = "aa:bb:cc:dd:ee:01"
MAC_OUT = "aa:bb:cc:dd:ee:02"

ADDR_OK = json.dumps([
    {"ifname": "lo", "addr_info": [
        {"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
    {"ifname": "eth0", "addr_info": [
        {"family": "inet", "local": "192.168.50.2", "prefixlen": 24},
        {"family": "inet6", "local": "fd12:3456:789a::2",
         "prefixlen": 64}]},
])
ADDR_NO_V4 = json.dumps([
    {"ifname": "eth0", "addr_info": [
        {"family": "inet6", "local": "fd12:3456:789a::2",
         "prefixlen": 64}]},
])
NEIGH = json.dumps([
    {"dst": "192.168.50.10", "lladdr": MAC_IN, "state": ["REACHABLE"]},
    {"dst": "10.9.9.9", "lladdr": MAC_OUT, "state": ["REACHABLE"]},
])

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
        print("ok   %s" % name)
    else:
        failed += 1
        print("FAIL %s" % name)


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record.getMessage())


capture = _Capture()
resolver.log.addHandler(capture)
resolver.log.setLevel(logging.WARNING)
resolver.log.propagate = False


def run_with(addr=None, neigh=None):
    """Run fn() with `ip` faked; addr/neigh are CompletedProcess or
    an exception instance to raise. Returns (result, calls, warnings)."""
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        outcome = addr if cmd[-1] == "addr" else neigh
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    def invoke(fn):
        capture.records.clear()
        with mock.patch.object(resolver.subprocess, "run", fake_run):
            result = fn()
        return result, list(calls), list(capture.records)

    return invoke


def proc(stdout="", returncode=0, stderr=""):
    return subprocess.CompletedProcess(
        args=["ip"], returncode=returncode, stdout=stdout, stderr=stderr)


# --- normal success ---------------------------------------------------
invoke = run_with(addr=proc(ADDR_OK), neigh=proc(NEIGH))
prefixes, _, warnings = invoke(resolver._local_prefixes)
check("normal: prefixes returned, inet6 ignored",
      prefixes == ["127.0.0.1/8", "192.168.50.2/24"])
check("normal: no warning", warnings == [])
(fresh, stale), _, warnings = invoke(resolver.neigh_tables)
check("normal: in-segment neighbor adopted, off-segment dropped",
      fresh == {"192.168.50.10": MAC_IN} and stale == {})
check("normal: neigh_tables no warning", warnings == [])

# --- non-zero exit (stdout would even parse) ---------------------------
invoke = run_with(addr=proc(ADDR_OK, returncode=1, stderr="boom"),
                  neigh=proc(NEIGH))
prefixes, _, warnings = invoke(resolver._local_prefixes)
check("nonzero: _local_prefixes is None, not []", prefixes is None)
check("nonzero: warning logged", len(warnings) == 1
      and "exited 1" in warnings[0])
tables, calls, warnings = invoke(resolver.neigh_tables)
check("nonzero: no neighbor candidates adopted", tables == ({}, {}))
check("nonzero: warning logged from neigh_tables", len(warnings) == 1)

# --- timeout / command cannot run --------------------------------------
for label, exc in [("timeout", subprocess.TimeoutExpired(["ip"], 30)),
                   ("missing ip", FileNotFoundError("ip"))]:
    invoke = run_with(addr=exc, neigh=proc(NEIGH))
    prefixes, _, warnings = invoke(resolver._local_prefixes)
    check("%s: _local_prefixes is None" % label, prefixes is None)
    check("%s: warning logged" % label, len(warnings) == 1)
    obs, _, _ = invoke(lambda: resolver.neigh_observations(T0))
    check("%s: no neighbor observations" % label, obs == [])

# --- invalid JSON / invalid structure ----------------------------------
for label, stdout in [("invalid JSON", "not json {"),
                      ("JSON object, not list", "{}"),
                      ("bad inet addr_info", json.dumps(
                          [{"addr_info": [{"family": "inet",
                                           "local": "999.1.1.1",
                                           "prefixlen": 24}]}]))]:
    invoke = run_with(addr=proc(stdout), neigh=proc(NEIGH))
    prefixes, _, warnings = invoke(resolver._local_prefixes)
    check("%s: _local_prefixes is None" % label, prefixes is None)
    check("%s: warning logged" % label, len(warnings) == 1)
    tables, _, _ = invoke(resolver.neigh_tables)
    check("%s: no neighbor candidates adopted" % label,
          tables == ({}, {}))

# --- normal empty result is not a failure ------------------------------
for label, stdout in [("no interfaces", "[]"),
                      ("IPv6 only", ADDR_NO_V4)]:
    invoke = run_with(addr=proc(stdout), neigh=proc(NEIGH))
    prefixes, _, warnings = invoke(resolver._local_prefixes)
    check("%s: _local_prefixes is [] (normal empty)" % label,
          prefixes == [])
    check("%s: no warning" % label, warnings == [])
    tables, _, warnings = invoke(resolver.neigh_tables)
    check("%s: no segment, so no candidates, still no warning" % label,
          tables == ({}, {}) and warnings == [])

# --- parse_neigh_json contract ------------------------------------------
check("parse: None prefixes adopt nothing (not unfiltered)",
      resolver.parse_neigh_json(NEIGH, None) == ({}, {}))
check("parse: [] prefixes adopt nothing",
      resolver.parse_neigh_json(NEIGH, []) == ({}, {}))
check("parse: omitted prefixes adopt nothing",
      resolver.parse_neigh_json(NEIGH) == ({}, {}))
check("parse: all-invalid prefixes adopt nothing",
      resolver.parse_neigh_json(NEIGH, ["bogus/99"]) == ({}, {}))
check("parse: valid prefix filters to its segment",
      resolver.parse_neigh_json(NEIGH, ["192.168.50.0/24"])
      == ({"192.168.50.10": MAC_IN}, {}))

# --- neighbor command failure also adopts nothing -----------------------
invoke = run_with(addr=proc(ADDR_OK),
                  neigh=proc(NEIGH, returncode=1, stderr="boom"))
tables, _, warnings = invoke(resolver.neigh_tables)
check("neigh nonzero: no candidates despite parseable stdout",
      tables == ({}, {}))
check("neigh nonzero: warning logged", len(warnings) == 1)

# --- unrelated identification sources keep working ----------------------
invoke = run_with(addr=proc(ADDR_OK, returncode=1), neigh=proc(NEIGH))
neigh_obs, _, _ = invoke(lambda: resolver.neigh_observations(T0))
lease_obs = [resolver.AddressBindingObservation(
    "", "192.168.50.20", "aa:bb:cc:dd:ee:20", "dhcp_lease",
    T0, None, "test")]
res = resolver.Resolver(
    observations=neigh_obs + lease_obs,
    static_map={"192.168.50.30": "aa:bb:cc:dd:ee:30"})
check("prefix failure: neighbor source empty", neigh_obs == [])
check("prefix failure: DHCP lease still resolves",
      res.resolve("192.168.50.20", T0) == "aa:bb:cc:dd:ee:20")
check("prefix failure: static map still resolves",
      res.resolve("192.168.50.30", T0) == "aa:bb:cc:dd:ee:30")
check("prefix failure: off-segment neighbor does not resolve",
      res.resolve("10.9.9.9", T0) is None)

print("%d/%d passed" % (passed, passed + failed))
sys.exit(1 if failed else 0)
