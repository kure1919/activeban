#!/usr/bin/env python3
"""Silent-failure alerting (todo 64a/64d).

- executor check failing (reconcile status unknown) for 3 consecutive
  cycles notifies once; recovery notifies once. A single transient
  unknown stays silent.
- load_json_required dies loudly with the path instead of returning
  an empty config (policy.json permission incident 2026-12-19/20).
"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import activeban

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print(f"FAIL: {name}")


class FakeDaemon:
    """Only the fields _notify_reconcile_transition touches."""
    _notify_reconcile_transition = \
        activeban.Daemon._notify_reconcile_transition

    def __init__(self):
        import threading
        self._recon_results_lock = threading.Lock()
        self._recon_status = {}
        self._recon_unknown_streak = {}
        self.msg = activeban.MESSAGES["en"]
        self.notes = []

    def _notify(self, text):
        self.notes.append(text)


d = FakeDaemon()
d._notify_reconcile_transition("pihole", "unknown")
d._notify_reconcile_transition("pihole", "unknown")
check("two unknowns stay silent", d.notes == [])
d._notify_reconcile_transition("pihole", "unknown")
check("third unknown notifies once", len(d.notes) == 1
      and "pihole" in d.notes[0] and "3" in d.notes[0])
d._notify_reconcile_transition("pihole", "unknown")
d._notify_reconcile_transition("pihole", "unknown")
check("further unknowns do not re-notify", len(d.notes) == 1)
d._notify_reconcile_transition("pihole", "applied")
check("recovery notifies", len(d.notes) == 2
      and "recovered" in d.notes[1])
d._notify_reconcile_transition("pihole", "applied")
check("steady applied stays silent", len(d.notes) == 2)

# transient unknown then applied: no noise either way
d2 = FakeDaemon()
d2._notify_reconcile_transition("flint", "unknown")
d2._notify_reconcile_transition("flint", "applied")
check("transient unknown is silent", d2.notes == [])

# partial/failed behaviour unchanged
d3 = FakeDaemon()
d3._notify_reconcile_transition("flint", "partial")
d3._notify_reconcile_transition("flint", "partial")
check("partial notifies once", len(d3.notes) == 1)
d3._notify_reconcile_transition("flint", "applied")
check("partial recovery notifies", len(d3.notes) == 2)

with tempfile.TemporaryDirectory() as td:
    good = Path(td) / "good.json"
    good.write_text('{"a": 1}')
    check("required loads valid json",
          activeban.load_json_required(str(good)) == {"a": 1})
    bad = Path(td) / "bad.json"
    bad.write_text("{not json")
    try:
        activeban.load_json_required(str(bad))
        check("required dies on invalid json", False)
    except SystemExit as e:
        check("required dies on invalid json", str(bad) in str(e))
    try:
        activeban.load_json_required(str(Path(td) / "missing.json"))
        check("required dies on missing file", False)
    except SystemExit as e:
        check("required dies on missing file", "missing.json" in str(e))

print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
