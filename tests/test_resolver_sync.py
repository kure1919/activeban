#!/usr/bin/env python3
"""Vendored resolver bodies must stay byte-identical across repositories.

drift2alert ``resolver.py`` and activeban ``everytrust_resolver.py``
are two copies of the same IP->MAC identification code, deployed
independently.  Only the header (shebang + module docstring) may
differ; the body below it must be byte-identical, or detection and
enforcement can disagree about which MAC an IP belongs to.

The sibling checkout is looked up next to this repository (or via the
``EVERYTRUST_RESOLVER_PEER`` environment variable pointing at the peer
file).  Without a sibling this test skips the comparison -- a lone
clone must still pass its suite -- but the local invariants are always
checked: ``Resolver.resolve_current`` is present, the removed
router-neighbor history helpers stay removed, and the header carries
no stale provenance commit.
"""
import ast
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LOCAL = REPO / "everytrust_resolver.py"
PEER_CANDIDATES = (("lanlookout", "resolver.py"),
                   ("drift2alert", "resolver.py"))
STALE_REFS = ("8e5f7c9", "006182c")
FORBIDDEN = ("router_neigh_history_observations",
             "merge_router_neigh_history",
             "router_neighbor_history",
             "ROUTER_NEIGH_HISTORY_SECONDS")

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
        print("ok   %s" % name)
    else:
        failed += 1
        print("FAIL %s" % name)


def split_header(text):
    tree = ast.parse(text)
    assert tree.body and isinstance(tree.body[0], ast.Expr) \
        and isinstance(tree.body[0].value, ast.Constant) \
        and isinstance(tree.body[0].value.value, str), "no module docstring"
    lines = text.splitlines(keepends=True)
    end = tree.body[0].end_lineno
    return "".join(lines[:end]), "".join(lines[end:])


local_text = LOCAL.read_text(encoding="utf-8")
local_header, local_body = split_header(local_text)
check("local body has resolve_current", "def resolve_current" in local_body)
for needle in FORBIDDEN:
    check("local body lacks removed %s" % needle, needle not in local_body)
for needle in STALE_REFS:
    check("local header lacks stale ref %s" % needle,
          needle not in local_header)

peer_env = os.environ.get("EVERYTRUST_RESOLVER_PEER")
if peer_env:
    peer = Path(peer_env)
    check("EVERYTRUST_RESOLVER_PEER exists", peer.is_file())
    candidates = [peer] if peer.is_file() else []
else:
    candidates = [REPO.parent / name / fname
                  for name, fname in PEER_CANDIDATES]
    candidates = [c for c in candidates if c.is_file()]

if not candidates:
    print("skip peer comparison: no sibling checkout found "
          "(looked for %s)" % ", ".join(
              str(REPO.parent / n / f) for n, f in PEER_CANDIDATES))
else:
    peer = candidates[0]
    peer_header, peer_body = split_header(peer.read_text(encoding="utf-8"))
    check("peer body has resolve_current",
          "def resolve_current" in peer_body)
    check("resolver bodies byte-identical (%s)" % peer,
          local_body == peer_body)
    if local_body != peer_body:
        a, b = local_body.splitlines(), peer_body.splitlines()
        for i, (x, y) in enumerate(zip(a, b), 1):
            if x != y:
                print("     first difference, body line %d:\n"
                      "       local: %s\n       peer:  %s" % (i, x, y))
                break
        print("     run drift2alert tools/sync_resolver.py to sync")

    # Exercise the sync script itself on temp copies, when reachable:
    # it lives in the drift2alert checkout (this repo or the peer's).
    script = None
    for cand in (REPO / "tools" / "sync_resolver.py",
                 peer.parent / "tools" / "sync_resolver.py"):
        if cand.is_file():
            script = cand
            break
    if script is None:
        print("skip sync-script exercise: tools/sync_resolver.py not found")
    else:
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src = td / "src_resolver.py"
            dst = td / "dst_resolver.py"
            src.write_text(local_text, encoding="utf-8")
            # Dest: peer header + a deliberately drifted body.
            dst.write_text(peer_header + local_body + "\n# drifted\n",
                           encoding="utf-8")
            r = subprocess.run(
                [sys.executable, str(script), "--check",
                 "--source", str(src), "--dest", str(dst)],
                capture_output=True, text=True)
            check("sync --check rejects drifted body", r.returncode == 1)
            r = subprocess.run(
                [sys.executable, str(script),
                 "--source", str(src), "--dest", str(dst)],
                capture_output=True, text=True)
            check("sync runs", r.returncode == 0)
            new_header, new_body = split_header(
                dst.read_text(encoding="utf-8"))
            check("sync preserves dest header", new_header == peer_header)
            check("sync makes bodies identical", new_body == local_body)
            r = subprocess.run(
                [sys.executable, str(script), "--check",
                 "--source", str(src), "--dest", str(dst)],
                capture_output=True, text=True)
            check("sync --check passes after sync", r.returncode == 0)
            # A body resurrecting the removed history helpers is refused.
            src.write_text(local_header + local_body
                           + "\nrouter_neighbor_history = 1\n",
                           encoding="utf-8")
            r = subprocess.run(
                [sys.executable, str(script),
                 "--source", str(src), "--dest", str(dst)],
                capture_output=True, text=True)
            check("sync refuses removed-history body", r.returncode != 0)

print("%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
