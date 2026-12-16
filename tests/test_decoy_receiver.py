#!/usr/bin/env python3
"""daemon-side decoy SSH receiver validation (S05/M21)."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

_PATH = (Path(__file__).resolve().parent.parent
         / "examples" / "activeban-decoy-ssh")
_spec = importlib.util.spec_from_loader(
    "decoy_receiver",
    importlib.machinery.SourceFileLoader("decoy_receiver", str(_PATH)))
rx = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rx)


def evidence(**over):
    ev = {"source_ip": "192.168.200.100",
          "destination_ip": "192.168.200.10",
          "interface": "wlan0", "protocol": "tcp",
          "first_seen": 1700000000, "last_seen": 1700000010,
          "destination_ports": [22, 80],
          "warn_ports": [80], "record_ports": [],
          "syn_count": 3, "distinct_ports": 2,
          "ports_truncated": 0,
          "connection_established": False}
    ev.update(over)
    return ev


def event(**over):
    ev = {"ip": "192.168.200.100", "report_id": "evt-1",
          "evidence": evidence()}
    ev.update(over)
    return json.dumps(ev).encode()


class ReceiverTest(unittest.TestCase):
    def test_valid_event_rebuilt_with_fixed_trigger_ttl(self):
        out = rx.validate(event(report_id="evt-1"))
        self.assertEqual(out["trigger"], "decoy")
        self.assertEqual(out["ttl"], 21600)
        self.assertEqual(out["report_id"], "evt-1")
        self.assertNotIn("executors", out)
        self.assertNotIn("mac", out)

    def test_caller_chosen_fields_rejected(self):
        for extra in ({"trigger": "intel"}, {"ttl": 604800},
                      {"executors": ["nft-wan"]},
                      {"mac": "AA:BB:CC:DD:EE:FF"},
                      {"report_id": "x" * 129},
                      {"report_id": 42}):
            with self.assertRaises(ValueError):
                rx.validate(event(**extra))

    def test_out_of_scope_and_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            rx.validate(event(ip="192.168.150.14"))
        bad = json.loads(event())
        bad["evidence"]["destination_ip"] = "192.168.100.10"
        with self.assertRaises(ValueError):
            rx.validate(json.dumps(bad).encode())

    def test_evidence_validation_r58(self):
        bad_evidences = [
            evidence(interface="wlan1"),       # wrong face for VLAN
            evidence(interface=7),             # type
            evidence(first_seen="soon"),       # type
            evidence(first_seen=float("inf")),  # not finite
            evidence(first_seen=1700000100,
                     last_seen=1700000000),    # order
            evidence(syn_count=0),
            evidence(syn_count=1),             # < distinct ports
            evidence(syn_count=True),
            evidence(distinct_ports=1),        # mismatch
            evidence(destination_ports=[22, 22],
                     distinct_ports=1),
            evidence(warn_ports=[443]),        # not in port list
            evidence(connection_established=True),
        ]
        for ev in bad_evidences:
            with self.assertRaises(ValueError, msg=str(ev)):
                rx.validate(event(evidence=ev))
        # missing evidence key / missing report_id
        ev = evidence()
        del ev["syn_count"]
        with self.assertRaises(ValueError):
            rx.validate(event(evidence=ev))
        obj = json.loads(event())
        del obj["report_id"]
        with self.assertRaises(ValueError):
            rx.validate(json.dumps(obj).encode())
        # gateway / network / broadcast / decoy sources
        for ip in ("192.168.200.1", "192.168.200.0",
                   "192.168.200.255", "192.168.200.10"):
            with self.assertRaises(ValueError, msg=ip):
                rx.validate(event(
                    ip=ip, evidence=evidence(source_ip=ip)))

    def test_oversize_and_garbage_rejected(self):
        with self.assertRaises(ValueError):
            rx.validate(b"x" * (rx.MAX_INPUT_BYTES + 1))
        with self.assertRaises(ValueError):
            rx.validate(b"not json")


if __name__ == "__main__":
    unittest.main()
