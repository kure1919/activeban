#!/usr/bin/env python3
"""Stub-based tests for the Pi-hole enforcement pair
(fw.d/activeban-{ban,release}-pihole).

Spins up fake Pi-hole v6 API servers (in-memory state, real HTTP on
localhost) and runs the actual pair scripts as subprocesses against
them. The fake mimics the documented FTL v6 behaviour that the pair
depends on, including the quirk that a wrong password can be answered
with HTTP 200, "valid": true and a null sid.

Run: python3 test_pihole_pair.py   (exit 0 = all passed)
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
BAN = os.path.join(HERE, "..", "activeban-ban-pihole")
RELEASE = os.path.join(HERE, "..", "activeban-release-pihole")
MAC = "AA:BB:CC:DD:EE:01"
IP = "192.168.50.99"
PASSWORD = "test-password"
GROUP = "activeban-banned"


# ---------------------------------------------------------------- fake
class FakePihole:
    def __init__(self, password=PASSWORD):
        self.password = password
        self.sids = set()
        self.groups = [{"id": 0, "name": "Default", "comment": "",
                        "enabled": True}]
        self.next_group_id = 1
        self.domains = []          # deny/regex entries
        self.clients = []          # {"client","comment","groups"}
        self.fail = set()          # {(method, path_prefix)} -> HTTP 500
        self.httpd = None
        self.port = None

    # -- state helpers used by tests --------------------------------
    def group_id(self, name):
        for g in self.groups:
            if g["name"] == name:
                return g["id"]
        return None

    def client_entry(self, mac):
        for c in self.clients:
            if c["client"].lower() == mac.lower():
                return c
        return None

    def add_group(self, name):
        gid = self.next_group_id
        self.next_group_id += 1
        self.groups.append({"id": gid, "name": name, "comment": "",
                            "enabled": True})
        return gid

    # -- HTTP plumbing ------------------------------------------------
    def start(self):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, code, obj):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _error(self, code, message):
                self._send(code, {"error": {"key": "bad_request",
                                            "message": message,
                                            "hint": ""}})

            def _body(self):
                length = int(self.headers.get("Content-Length") or 0)
                if not length:
                    return {}
                return json.loads(self.rfile.read(length).decode())

            def _authed(self):
                return self.headers.get("X-FTL-SID") in fake.sids

            def _handle(self, method):
                parsed = urllib.parse.urlparse(self.path)
                path = parsed.path
                for (m, prefix) in list(fake.fail):
                    if m == method and path.startswith(prefix):
                        return self._error(500, "injected failure")
                if path == "/api/auth" and method == "POST":
                    body = self._body()
                    if body.get("password") == fake.password:
                        sid = "SID-%d" % (len(fake.sids) + 1)
                        fake.sids.add(sid)
                        return self._send(200, {"session": {
                            "valid": True, "totp": False, "sid": sid,
                            "validity": 300}})
                    # documented v6 quirk: bad password, null sid
                    return self._send(200, {"session": {
                        "valid": True, "totp": False, "sid": None}})
                if not self._authed():
                    return self._error(401, "Unauthorized")
                if path == "/api/auth" and method == "DELETE":
                    fake.sids.discard(self.headers.get("X-FTL-SID"))
                    return self._send(200, {})
                if path == "/api/groups":
                    if method == "GET":
                        return self._send(200, {"groups": fake.groups})
                    if method == "POST":
                        body = self._body()
                        if fake.group_id(body.get("name")) is not None:
                            return self._error(400, "group already exists")
                        gid = fake.add_group(body["name"])
                        created = [g for g in fake.groups
                                   if g["id"] == gid]
                        return self._send(201, {"groups": created})
                if path.startswith("/api/groups/") and method == "PUT":
                    name = urllib.parse.unquote(path[len("/api/groups/"):])
                    body = self._body()
                    for g in fake.groups:
                        if g["name"] == name:
                            g["comment"] = body.get("comment",
                                                    g["comment"])
                            g["enabled"] = body.get("enabled",
                                                    g["enabled"])
                            return self._send(200, {"groups": [g]})
                    return self._error(404, "no such group")
                if path == "/api/domains/deny/regex":
                    if method == "GET":
                        return self._send(200, {"domains": fake.domains})
                    if method == "POST":
                        body = self._body()
                        for d in fake.domains:
                            if d["domain"] == body.get("domain"):
                                return self._error(400,
                                                   "domain already exists")
                        entry = {"domain": body["domain"],
                                 "comment": body.get("comment", ""),
                                 "groups": body.get("groups", [0]),
                                 "enabled": body.get("enabled", True),
                                 "id": len(fake.domains) + 1,
                                 "type": "deny", "kind": "regex"}
                        fake.domains.append(entry)
                        return self._send(201, {"domains": [entry]})
                if path.startswith("/api/domains/deny/regex/") \
                        and method == "PUT":
                    dom = urllib.parse.unquote(
                        path[len("/api/domains/deny/regex/"):])
                    body = self._body()
                    for d in fake.domains:
                        if d["domain"] == dom:
                            d["comment"] = body.get("comment",
                                                    d["comment"])
                            d["groups"] = body.get("groups", d["groups"])
                            d["enabled"] = body.get("enabled",
                                                    d["enabled"])
                            return self._send(200, {"domains": [d]})
                    return self._error(404, "no such domain")
                if path == "/api/clients":
                    if method == "GET":
                        return self._send(200, {"clients": fake.clients})
                    if method == "POST":
                        body = self._body()
                        if fake.client_entry(body.get("client", "")):
                            return self._error(400,
                                               "client already exists")
                        entry = {"client": body["client"],
                                 "comment": body.get("comment", ""),
                                 "groups": body.get("groups", [0])}
                        fake.clients.append(entry)
                        return self._send(201, {"clients": [entry]})
                if path.startswith("/api/clients/"):
                    client = urllib.parse.unquote(
                        path[len("/api/clients/"):])
                    entry = fake.client_entry(client)
                    if method == "PUT":
                        if entry is None:
                            return self._error(404, "no such client")
                        body = self._body()
                        entry["comment"] = body.get("comment",
                                                    entry["comment"])
                        entry["groups"] = body.get("groups",
                                                   entry["groups"])
                        return self._send(200, {"clients": [entry]})
                    if method == "DELETE":
                        if entry is None:
                            return self._error(404, "no such client")
                        fake.clients.remove(entry)
                        return self._send(200, {})
                return self._error(404, "no such endpoint: " + path)

            do_GET = lambda self: self._handle("GET")
            do_POST = lambda self: self._handle("POST")
            do_PUT = lambda self: self._handle("PUT")
            do_DELETE = lambda self: self._handle("DELETE")

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever,
                         daemon=True).start()
        return self

    def stop(self):
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None

    @property
    def url(self):
        return "http://127.0.0.1:%d" % self.port


# ---------------------------------------------------------------- driver
class Ctx:
    def __init__(self, password=PASSWORD, nfakes=2):
        self.fakes = [FakePihole(password).start()
                      for _ in range(nfakes)]
        self.tmp = tempfile.mkdtemp(prefix="pihole-pair-test-")
        self.conf = os.path.join(self.tmp, "fw-target.conf")
        self.write_conf(password)

    def write_conf(self, password):
        urls = " ".join(f.url for f in self.fakes)
        with open(self.conf, "w", encoding="utf-8") as fh:
            fh.write('PIHOLE_URLS="%s"\n' % urls)
            fh.write('PIHOLE_PASSWORD="%s"\n' % password)
            fh.write('UNRELATED_KEY="ignored"\n')

    def run(self, script, *args):
        env = dict(os.environ)
        env["ACTIVEBAN_TARGET_CONF"] = self.conf
        proc = subprocess.run([sys.executable, script] + list(args),
                              capture_output=True, text=True, env=env,
                              timeout=60)
        return proc.returncode, proc.stderr

    def ban(self):
        return self.run(BAN, MAC, IP, "21600")

    def release(self):
        return self.run(RELEASE, MAC, IP)

    def close(self):
        for f in self.fakes:
            f.stop()


RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print("%s %s%s" % ("PASS" if cond else "FAIL", name,
                       (" -- " + detail) if (detail and not cond) else ""))


def banned_state(fake):
    gid = fake.group_id(GROUP)
    entry = fake.client_entry(MAC)
    return gid, entry


# ---------------------------------------------------------------- tests
def test_release_before_ban_is_success():
    ctx = Ctx()
    try:
        rc, err = ctx.release()
        check("release-before-ban rc=0", rc == 0, err)
        check("release-before-ban creates nothing",
              all(f.client_entry(MAC) is None for f in ctx.fakes))
    finally:
        ctx.close()


def test_ban_applies_to_both_and_verifies():
    ctx = Ctx()
    try:
        rc, err = ctx.ban()
        check("ban rc=0", rc == 0, err)
        for i, f in enumerate(ctx.fakes):
            gid, entry = banned_state(f)
            check("ban instance %d: group created" % i, gid is not None)
            check("ban instance %d: client exclusively in group" % i,
                  entry is not None and entry["groups"] == [gid])
            regex = [d for d in f.domains if d["domain"] == ".*"]
            check("ban instance %d: deny-all regex in group" % i,
                  len(regex) == 1 and regex[0]["groups"] == [gid]
                  and regex[0]["enabled"])
    finally:
        ctx.close()


def test_ban_idempotent():
    ctx = Ctx()
    try:
        rc1, _ = ctx.ban()
        rc2, err = ctx.ban()
        check("ban twice rc=0", rc1 == 0 and rc2 == 0, err)
        check("ban twice: still one client entry",
              all(len(f.clients) == 1 for f in ctx.fakes))
    finally:
        ctx.close()


def test_release_removes_from_both_and_idempotent():
    ctx = Ctx()
    try:
        ctx.ban()
        rc, err = ctx.release()
        check("release rc=0", rc == 0, err)
        check("release: client entry gone on both",
              all(f.client_entry(MAC) is None for f in ctx.fakes))
        rc2, err2 = ctx.release()
        check("release twice rc=0", rc2 == 0, err2)
    finally:
        ctx.close()


def test_ban_one_instance_down_fails_and_rolls_back():
    ctx = Ctx()
    try:
        ctx.fakes[1].stop()
        rc, err = ctx.ban()
        check("ban one-down rc!=0", rc != 0)
        check("ban one-down: survivor rolled back",
              ctx.fakes[0].client_entry(MAC) is None)
        check("ban one-down: stderr names the failure", "failed" in err)
    finally:
        ctx.close()


def test_ban_write_failure_rolls_back():
    ctx = Ctx()
    try:
        ctx.fakes[1].fail.add(("POST", "/api/clients"))
        rc, _err = ctx.ban()
        check("ban write-failure rc!=0", rc != 0)
        check("ban write-failure: survivor rolled back",
              ctx.fakes[0].client_entry(MAC) is None)
        check("ban write-failure: failing instance untouched",
              ctx.fakes[1].client_entry(MAC) is None)
    finally:
        ctx.close()


def test_release_one_down_rerolls_ban():
    ctx = Ctx()
    try:
        rc, _ = ctx.ban()
        assert rc == 0
        ctx.fakes[1].stop()
        rc, _err = ctx.release()
        check("release one-down rc!=0", rc != 0)
        gid, entry = banned_state(ctx.fakes[0])
        check("release one-down: survivor re-banned by rollback",
              entry is not None and entry["groups"] == [gid])
    finally:
        ctx.close()


def test_bad_password_fails_cleanly():
    ctx = Ctx()
    try:
        ctx.write_conf("wrong-password")
        rc, err = ctx.ban()
        check("bad password rc!=0", rc != 0)
        check("bad password: no state anywhere",
              all(f.client_entry(MAC) is None for f in ctx.fakes))
        check("bad password: password not leaked to stderr",
              "wrong-password" not in err)
    finally:
        ctx.close()


def test_preexisting_client_entry_is_taken_over():
    ctx = Ctx()
    try:
        for f in ctx.fakes:
            f.clients.append({"client": MAC, "comment": "hand note",
                              "groups": [0]})
        rc, err = ctx.ban()
        check("takeover ban rc=0", rc == 0, err)
        ok = True
        for f in ctx.fakes:
            gid, entry = banned_state(f)
            ok = ok and entry is not None \
                and entry["groups"] == [gid] \
                and entry["comment"] == "hand note"
        check("takeover: exclusive group, comment preserved", ok)
        rc, err = ctx.release()
        check("takeover release rc=0", rc == 0, err)
        check("takeover release: entry deleted",
              all(f.client_entry(MAC) is None for f in ctx.fakes))
    finally:
        ctx.close()


def test_release_preserves_other_groups():
    ctx = Ctx()
    try:
        for f in ctx.fakes:
            gid = f.add_group(GROUP)
            other = f.add_group("other")
            f.domains.append({"domain": ".*", "comment": "activeban",
                              "groups": [gid], "enabled": True, "id": 1,
                              "type": "deny", "kind": "regex"})
            f.clients.append({"client": MAC, "comment": "",
                              "groups": [gid, other]})
        rc, err = ctx.release()
        check("mixed-groups release rc=0", rc == 0, err)
        ok = True
        for f in ctx.fakes:
            entry = f.client_entry(MAC)
            ok = ok and entry is not None \
                and entry["groups"] == [f.group_id("other")]
        check("mixed-groups release: other group preserved", ok)
    finally:
        ctx.close()


def test_bad_arguments():
    ctx = Ctx()
    try:
        rc, _ = ctx.run(BAN, "not-a-mac", IP, "21600")
        check("bad mac rc=64", rc == 64)
        rc, _ = ctx.run(BAN, MAC, IP)
        check("ban missing ttl rc=64", rc == 64)
        rc, _ = ctx.run(BAN, MAC, IP, "abc")
        check("ban non-numeric ttl rc=64", rc == 64)
        rc, _ = ctx.run(RELEASE, MAC, IP, "extra")
        check("release extra arg rc=64", rc == 64)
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
