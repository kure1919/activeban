#!/usr/bin/env python3
"""Stub-based tests for the Pi-hole Unit executor
(fw.d/activeban-pihole).

Each configured Pi-hole instance is one independent Unit (unit id =
its stable PIHOLE_INSTANCES name, separated from the URL). These tests spin up fake Pi-hole v6 API
servers (in-memory state, real HTTP on localhost) and run the actual
executor as a subprocess against them. The fake mimics the
documented FTL v6 behaviour the executor depends on, including the
quirk that a wrong password can be answered with HTTP 200,
"valid": true and a null sid.

Covered Unit-interface behaviour: per-unit ban/release/check,
partial success reported as-is (no cross-instance rollback),
unknown unit ids failing only themselves, zero/duplicate units as
configuration errors, effective:false for non-exclusive ban-group
membership, other-type clients kept out of targets, opt-in IP
targets (not_applicable when disabled, release never gated), and
R94 strict list-response validation (malformed groups/domains/
clients replies make only that unit unobservable, never a
successful empty set or a mistaken create/release success),
instance-URL validation at configuration load (invalid scheme/
host/userinfo is a configuration error and no credential is sent),
redirect refusal (R101: a 3xx reply, cross-instance or
same-origin, fails that unit and no follow-up request carries the
password or X-FTL-SID to the Location),
and TLS verification (OS trust store by default, PIHOLE_CACERT for
a named CA, PIHOLE_TLS_VERIFY=off only as an explicit warned
opt-out, never an automatic fallback).

Run: python3 test_pihole_executor.py   (exit 0 = all passed)
"""
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
EXECUTOR = os.path.join(HERE, "..", "activeban-pihole")
MAC = "AA:BB:CC:DD:EE:01"
OTHER_MAC = "AA:BB:CC:DD:EE:02"
IP_TARGET = "192.168.200.216"
PASSWORD = "test-password"
GROUP = "activeban-banned"
UNKNOWN_UNIT = "no-such-unit"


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
        self.redirects = {}        # (method, path) -> (code, Location)
        self.seen = []             # (method, path, X-FTL-SID) received
        self.override = {}         # GET path -> raw JSON-able reply
                                   # (R94 malformed-response tests);
                                   # bytes are sent as the raw body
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
        self.requests = 0    # HTTP requests actually received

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
                fake.requests += 1
                parsed = urllib.parse.urlparse(self.path)
                path = parsed.path
                fake.seen.append(
                    (method, path, self.headers.get("X-FTL-SID")))
                redir = fake.redirects.get((method, path))
                if redir is not None:
                    code, location = redir
                    length = int(
                        self.headers.get("Content-Length") or 0)
                    if length:
                        self.rfile.read(length)
                    self.send_response(code)
                    self.send_header("Location", location)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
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
                if method == "GET" and path in fake.override:
                    reply = fake.override[path]
                    if isinstance(reply, bytes):
                        self.send_response(200)
                        self.send_header("Content-Type",
                                         "application/json")
                        self.send_header("Content-Length",
                                         str(len(reply)))
                        self.end_headers()
                        self.wfile.write(reply)
                        return
                    return self._send(200, reply)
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
        tls_cert = getattr(self, "tls_cert", None)
        if tls_cert:    # (certfile, keyfile): serve https instead
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(tls_cert[0], tls_cert[1])
            self.httpd.socket = ctx.wrap_socket(
                self.httpd.socket, server_side=True)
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
        scheme = "https" if getattr(self, "tls_cert", None) \
            else "http"
        return "%s://127.0.0.1:%d" % (scheme, self.port)


# ---------------------------------------------------------------- driver
class Ctx:
    def __init__(self, ip_targets=False, password=PASSWORD, nfakes=2):
        self.fakes = [FakePihole(password).start()
                      for _ in range(nfakes)]
        self.tmp = tempfile.mkdtemp(prefix="pihole-executor-test-")
        self.conf = os.path.join(self.tmp, "fw-target.conf")
        self.write_conf(ip_targets, password)

    @property
    def units(self):
        return ["pihole-%d" % i for i in range(len(self.fakes))]

    @property
    def instances(self):
        return list(zip(self.units, [f.url for f in self.fakes]))

    def write_conf(self, ip_targets=False, password=PASSWORD,
                   instances=None, include_password=True, raw=None):
        if raw is None:
            if instances is None:
                instances = self.instances
            raw = " ".join("%s=%s" % pair for pair in instances)
        with open(self.conf, "w", encoding="utf-8") as fh:
            fh.write('PIHOLE_INSTANCES="%s"\n' % raw)
            if include_password:
                fh.write('PIHOLE_PASSWORD="%s"\n' % password)
            if ip_targets:
                fh.write('PIHOLE_IP_TARGETS=1\n')
            fh.write('UNRELATED_KEY="ignored"\n')

    def run(self, *args):
        env = dict(os.environ)
        env["ACTIVEBAN_TARGET_CONF"] = self.conf
        # The executor's opener honours proxy variables; the fake
        # instances are local and must be reached directly.
        env["no_proxy"] = env["NO_PROXY"] = "127.0.0.1"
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

    def ban(self, units=None, target_type="mac", target=MAC,
            ttl="21600"):
        if units is None:
            units = self.units
        return self.run("ban", target_type, target, ttl,
                        "--units", json.dumps(units))

    def release(self, units=None, target_type="mac", target=MAC):
        if units is None:
            units = self.units
        return self.run("release", target_type, target,
                        "--units", json.dumps(units))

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


def results_of(payload):
    return [(r["unit"], r["success"]) for r in payload.get("results", [])]


def unit_of(payload, url):
    for u in payload.get("units", []):
        if u["unit"] == url:
            return u
    return None


def targets_of(unit):
    return {(t["type"], t["value"], t["effective"])
            for t in unit.get("targets", [])}


def banned(fake, client=MAC):
    gid = fake.group_id(GROUP)
    entry = fake.client_entry(client)
    return gid is not None and entry is not None \
        and entry["groups"] == [gid]


# ------------------------------------------------------------- ban/release
def test_release_before_ban_is_success():
    ctx = Ctx()
    try:
        rc, payload, _o, err = ctx.release()
        check("release-before-ban rc=0 ok", rc == 0
              and payload["status"] == "ok", err)
        check("release-before-ban results both true",
              results_of(payload) == [(u, True) for u in ctx.units])
        check("release-before-ban creates nothing",
              all(f.client_entry(MAC) is None for f in ctx.fakes))
    finally:
        ctx.close()


def test_ban_applies_to_both_units_and_verifies():
    ctx = Ctx()
    try:
        rc, payload, _o, err = ctx.ban()
        check("ban rc=0 ok", rc == 0 and payload["status"] == "ok",
              err)
        check("ban payload names op/target",
              payload["op"] == "ban"
              and payload["target_type"] == "mac"
              and payload["target"] == MAC)
        check("ban results both true in request order",
              results_of(payload) == [(u, True) for u in ctx.units])
        for i, f in enumerate(ctx.fakes):
            gid = f.group_id(GROUP)
            check("ban unit %d: group created" % i, gid is not None)
            check("ban unit %d: client exclusively in group" % i,
                  banned(f))
            regex = [d for d in f.domains if d["domain"] == ".*"]
            check("ban unit %d: deny-all regex in group" % i,
                  len(regex) == 1 and regex[0]["groups"] == [gid]
                  and regex[0]["enabled"])
    finally:
        ctx.close()


def test_ban_single_unit_leaves_other_untouched():
    ctx = Ctx()
    try:
        rc, payload, _o, err = ctx.ban(units=[ctx.units[0]])
        check("ban one unit rc=0", rc == 0, err)
        check("ban one unit: only that unit in results",
              results_of(payload) == [(ctx.units[0], True)])
        check("ban one unit: banned there, untouched elsewhere",
              banned(ctx.fakes[0])
              and ctx.fakes[1].client_entry(MAC) is None
              and ctx.fakes[1].group_id(GROUP) is None)
        rc, payload, _o, err = ctx.check()
        check("check after one-unit ban rc=0 ok",
              rc == 0 and payload["status"] == "ok", err)
        check("check: target only on the banned unit",
              targets_of(unit_of(payload, ctx.units[0]))
              == {("mac", MAC, True)}
              and targets_of(unit_of(payload, ctx.units[1])) == set())
    finally:
        ctx.close()


def test_ban_idempotent():
    ctx = Ctx()
    try:
        rc1, _p, _o, _e = ctx.ban()
        rc2, _p, _o, err = ctx.ban()
        check("ban twice rc=0", rc1 == 0 and rc2 == 0, err)
        check("ban twice: still one client entry per unit",
              all(len(f.clients) == 1 for f in ctx.fakes))
    finally:
        ctx.close()


def test_release_removes_from_both_and_idempotent():
    ctx = Ctx()
    try:
        ctx.ban()
        rc, payload, _o, err = ctx.release()
        check("release rc=0 ok", rc == 0
              and payload["status"] == "ok", err)
        check("release: client entry gone on both",
              all(f.client_entry(MAC) is None for f in ctx.fakes))
        rc2, _p, _o, err2 = ctx.release()
        check("release twice rc=0", rc2 == 0, err2)
    finally:
        ctx.close()


def test_ban_partial_one_unit_down_no_rollback():
    ctx = Ctx()
    try:
        ctx.fakes[1].stop()
        rc, payload, _o, _e = ctx.ban()
        check("ban one-down rc=1 partial",
              rc == 1 and payload["status"] == "partial")
        check("ban one-down: survivor true, down unit false",
              results_of(payload) == [(ctx.units[0], True),
                                      (ctx.units[1], False)])
        check("ban one-down: survivor NOT rolled back",
              banned(ctx.fakes[0]))
    finally:
        ctx.close()


def test_ban_partial_write_failure_no_rollback():
    ctx = Ctx()
    try:
        ctx.fakes[1].fail.add(("POST", "/api/clients"))
        rc, payload, _o, _e = ctx.ban()
        check("ban write-failure rc=1 partial",
              rc == 1 and payload["status"] == "partial")
        check("ban write-failure: results split per unit",
              results_of(payload) == [(ctx.units[0], True),
                                      (ctx.units[1], False)])
        check("ban write-failure: survivor stays banned",
              banned(ctx.fakes[0]))
        check("ban write-failure: failing unit has no client",
              ctx.fakes[1].client_entry(MAC) is None)
    finally:
        ctx.close()


def test_release_partial_one_unit_down_no_reroll():
    ctx = Ctx()
    try:
        rc, _p, _o, err = ctx.ban()
        assert rc == 0, err
        ctx.fakes[1].stop()
        rc, payload, _o, _e = ctx.release()
        check("release one-down rc=1 partial",
              rc == 1 and payload["status"] == "partial")
        check("release one-down: survivor true, down unit false",
              results_of(payload) == [(ctx.units[0], True),
                                      (ctx.units[1], False)])
        check("release one-down: survivor stays released",
              ctx.fakes[0].client_entry(MAC) is None)
    finally:
        ctx.close()


def test_unknown_unit_fails_only_itself():
    ctx = Ctx()
    try:
        rc, payload, _o, _e = ctx.ban(
            units=[ctx.units[0], UNKNOWN_UNIT, ctx.units[1]])
        check("ban unknown-unit mix rc=1 partial",
              rc == 1 and payload["status"] == "partial")
        check("ban unknown-unit mix: only the unknown is false",
              results_of(payload) == [(ctx.units[0], True),
                                      (UNKNOWN_UNIT, False),
                                      (ctx.units[1], True)])
        check("ban unknown-unit mix: known units still banned",
              all(banned(f) for f in ctx.fakes))
        rc, payload, _o, _e = ctx.release(units=[UNKNOWN_UNIT])
        check("release unknown-unit only rc=1 failed",
              rc == 1 and payload["status"] == "failed"
              and results_of(payload) == [(UNKNOWN_UNIT, False)])
        check("release unknown-unit only: bans untouched",
              all(banned(f) for f in ctx.fakes))
    finally:
        ctx.close()


def test_bad_password_fails_per_unit_cleanly():
    ctx = Ctx()
    try:
        ctx.write_conf(password="wrong-password")
        rc, payload, out, err = ctx.ban()
        check("bad password rc=1 failed",
              rc == 1 and payload["status"] == "failed")
        check("bad password: both units false",
              results_of(payload) == [(u, False) for u in ctx.units])
        check("bad password: no state anywhere",
              all(f.client_entry(MAC) is None for f in ctx.fakes))
        check("bad password: password not leaked",
              "wrong-password" not in out
              and "wrong-password" not in err)
    finally:
        ctx.close()


def test_preexisting_client_entry_is_taken_over():
    ctx = Ctx()
    try:
        for f in ctx.fakes:
            f.clients.append({"client": MAC, "comment": "hand note",
                              "groups": [0]})
        rc, _p, _o, err = ctx.ban()
        check("takeover ban rc=0", rc == 0, err)
        ok = True
        for f in ctx.fakes:
            entry = f.client_entry(MAC)
            ok = ok and banned(f) and entry["comment"] == "hand note"
        check("takeover: exclusive group, comment preserved", ok)
        rc, _p, _o, err = ctx.release()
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
        rc, _p, _o, err = ctx.release()
        check("mixed-groups release rc=0", rc == 0, err)
        ok = True
        for f in ctx.fakes:
            entry = f.client_entry(MAC)
            ok = ok and entry is not None \
                and entry["groups"] == [f.group_id("other")]
        check("mixed-groups release: other group preserved", ok)
    finally:
        ctx.close()


# ------------------------------------------------------- argument handling
def test_bad_arguments_no_physical_operation():
    ctx = Ctx()
    try:
        units = json.dumps(ctx.units)
        cases = [
            ("bad mac", ("ban", "mac", "not-a-mac", "21600",
                         "--units", units)),
            ("ban missing ttl", ("ban", "mac", MAC,
                                 "--units", units)),
            ("ban non-numeric ttl", ("ban", "mac", MAC, "abc",
                                     "--units", units)),
            ("ban zero ttl", ("ban", "mac", MAC, "0",
                              "--units", units)),
            ("ban missing --units", ("ban", "mac", MAC, "21600")),
            ("release extra arg", ("release", "mac", MAC, "21600",
                                   "--units", units)),
            ("release missing --units", ("release", "mac", MAC)),
            ("bad target type", ("ban", "host", MAC, "21600",
                                 "--units", units)),
            ("unknown operation", ("frobnicate",)),
            ("check extra arg", ("check", "extra")),
            ("no arguments", ()),
        ]
        for name, args in cases:
            rc, payload, _o, _e = ctx.run(*args)
            check("%s rc=64 failed JSON" % name,
                  rc == 64 and payload is not None
                  and payload["status"] == "failed")
        check("bad arguments: nothing created on either unit",
              all(f.client_entry(MAC) is None
                  and f.group_id(GROUP) is None for f in ctx.fakes))
    finally:
        ctx.close()


def test_bad_units_no_physical_operation():
    ctx = Ctx()
    try:
        bad = ["[]", json.dumps([ctx.units[0], ctx.units[0]]),
               "not-json", json.dumps(ctx.units[0]),
               json.dumps([ctx.units[0], 42]), json.dumps([""]),
               json.dumps([None])]
        for raw in bad:
            rc, payload, _o, _e = ctx.run(
                "ban", "mac", MAC, "21600", "--units", raw)
            check("ban --units %r rc=64 failed" % raw,
                  rc == 64 and payload["status"] == "failed"
                  and payload["results"] == [])
            rc, payload, _o, _e = ctx.run(
                "release", "mac", MAC, "--units", raw)
            check("release --units %r rc=64 failed" % raw,
                  rc == 64 and payload["status"] == "failed")
        check("bad --units: nothing created on either unit",
              all(f.client_entry(MAC) is None
                  and f.group_id(GROUP) is None for f in ctx.fakes))
    finally:
        ctx.close()


def test_unit_id_is_stable_name_not_url():
    # R92: changing the URL (here a trailing slash; in production an
    # IP/port change) keeps the same unit id, and the URL itself is
    # not a unit id.
    ctx = Ctx()
    try:
        instances = [(name, url + "/")
                     for name, url in ctx.instances]
        ctx.write_conf(instances=instances)
        rc, payload, _o, err = ctx.ban()
        check("stable-name ban rc=0", rc == 0, err)
        check("stable names echoed in results",
              results_of(payload) == [(u, True) for u in ctx.units])
        rc, payload, _o, err = ctx.check()
        check("stable names echoed in check",
              rc == 0
              and [u["unit"] for u in payload["units"]] == ctx.units,
              err)
        rc, payload, _o, _e = ctx.release(
            units=[ctx.fakes[0].url])
        check("url is not a unit id, ban untouched",
              rc == 1 and payload["status"] == "failed"
              and banned(ctx.fakes[0]))
    finally:
        ctx.close()


# ------------------------------------------------------------ configuration
def test_zero_units_is_configuration_error():
    ctx = Ctx()
    try:
        ctx.write_conf(instances=[])
        rc, payload, _o, _e = ctx.check()
        check("zero units check rc=4 unknown, units empty",
              rc == 4 and payload["status"] == "unknown"
              and payload["op"] == "check"
              and payload["units"] == [])
        rc, payload, _o, _e = ctx.ban()
        check("zero units ban rc=1 failed, requested units false",
              rc == 1 and payload["status"] == "failed"
              and results_of(payload) == [(u, False)
                                          for u in ctx.units])
        check("zero units ban: nothing created",
              all(f.client_entry(MAC) is None for f in ctx.fakes))
        # Old PIHOLE_URLS-only config is rejected, not silently used.
        with open(ctx.conf, "w", encoding="utf-8") as fh:
            fh.write('PIHOLE_URLS="%s"\n'
                     % " ".join(f.url for f in ctx.fakes))
            fh.write('PIHOLE_PASSWORD="%s"\n' % PASSWORD)
        rc, payload, _o, err = ctx.check()
        check("old PIHOLE_URLS config rejected with rename hint",
              rc == 4 and payload["status"] == "unknown"
              and "PIHOLE_INSTANCES" in payload.get("error", ""), err)
    finally:
        ctx.close()


def test_duplicate_name_or_url_is_configuration_error():
    ctx = Ctx()
    try:
        url0, url1 = ctx.fakes[0].url, ctx.fakes[1].url
        cases = [
            [("a", url0), ("a", url1)],          # duplicate name
            [("a", url0), ("b", url0)],          # duplicate url
            [("a", url0), ("b", url0 + "/")],    # slash variant
            [("bad/name", url0)],                # bad name
            [("a", "ftp://example")],            # bad url
        ]
        for instances in cases:
            ctx.write_conf(instances=instances)
            rc, payload, _o, _e = ctx.check()
            check("bad instances %r check rc=4 unknown"
                  % (instances,),
                  rc == 4 and payload["status"] == "unknown")
            rc, payload, _o, _e = ctx.ban(units=["a"])
            check("bad instances ban rc=1 failed, no operation",
                  rc == 1 and payload["status"] == "failed"
                  and ctx.fakes[0].client_entry(MAC) is None
                  and ctx.fakes[0].group_id(GROUP) is None)
    finally:
        ctx.close()


def test_missing_password_and_missing_config():
    ctx = Ctx()
    try:
        ctx.write_conf(include_password=False)
        rc, payload, _o, _e = ctx.check()
        check("missing password check rc=4 unknown, units named false",
              rc == 4 and payload["status"] == "unknown"
              and [(u["unit"], u["success"])
                   for u in payload["units"]]
              == [(u, False) for u in ctx.units])
        rc, payload, _o, _e = ctx.ban()
        check("missing password ban rc=1 failed",
              rc == 1 and payload["status"] == "failed"
              and all(f.client_entry(MAC) is None
                      for f in ctx.fakes))
        os.unlink(ctx.conf)
        rc, payload, _o, _e = ctx.check()
        check("missing config check rc=4 unknown, units empty",
              rc == 4 and payload["status"] == "unknown"
              and payload["units"] == [])
    finally:
        ctx.close()


# ------------------------------------------------------------------- check
def test_check_no_group_is_empty_ok():
    ctx = Ctx()
    try:
        for f in ctx.fakes:
            f.clients.append({"client": OTHER_MAC, "comment": "",
                              "groups": [0]})
        rc, payload, _o, err = ctx.check()
        check("check no-group rc=0 ok", rc == 0
              and payload["status"] == "ok"
              and payload["op"] == "check", err)
        check("check no-group: both units success, empty targets",
              [(u["unit"], u["success"], u["targets"])
               for u in payload["units"]]
              == [(u, True, []) for u in ctx.units])
    finally:
        ctx.close()


def test_check_both_units_consistent():
    ctx = Ctx()
    try:
        rc, _p, _o, err = ctx.ban()
        assert rc == 0, err
        for f in ctx.fakes:
            f.clients.append({"client": OTHER_MAC, "comment": "",
                              "groups": [0]})
        rc, payload, _o, err = ctx.check()
        check("check consistent rc=0 ok", rc == 0
              and payload["status"] == "ok", err)
        check("check consistent: banned mac effective on both units, "
              "unmanaged client not reported",
              all(targets_of(unit_of(payload, u))
                  == {("mac", MAC, True)} for u in ctx.units))
    finally:
        ctx.close()


def test_check_split_state_reported_per_unit():
    ctx = Ctx()
    try:
        rc, _p, _o, err = ctx.ban()
        assert rc == 0, err
        ctx.fakes[1].clients = [
            c for c in ctx.fakes[1].clients
            if c["client"].lower() != MAC.lower()]
        rc, payload, _o, err = ctx.check()
        check("check split rc=0 ok (both units read)",
              rc == 0 and payload["status"] == "ok", err)
        check("check split: present on unit 0, absent on unit 1",
              targets_of(unit_of(payload, ctx.units[0]))
              == {("mac", MAC, True)}
              and targets_of(unit_of(payload, ctx.units[1])) == set())
    finally:
        ctx.close()


def test_check_non_exclusive_is_effective_false():
    ctx = Ctx()
    try:
        rc, _p, _o, err = ctx.ban()
        assert rc == 0, err
        f = ctx.fakes[1]
        other = f.add_group("other")
        f.client_entry(MAC)["groups"].append(other)
        rc, payload, _o, err = ctx.check()
        check("check non-exclusive rc=0 ok", rc == 0, err)
        check("check non-exclusive: effective true/false per unit",
              targets_of(unit_of(payload, ctx.units[0]))
              == {("mac", MAC, True)}
              and targets_of(unit_of(payload, ctx.units[1]))
              == {("mac", MAC, False)})
    finally:
        ctx.close()


def test_check_other_type_client_not_a_target():
    ctx = Ctx()
    try:
        rc, _p, _o, err = ctx.ban()
        assert rc == 0, err
        f = ctx.fakes[0]
        gid = f.group_id(GROUP)
        f.clients.append({"client": "hand-placed-host", "comment": "",
                          "groups": [gid]})
        rc, payload, _o, err = ctx.check()
        check("check other-type rc=0 ok", rc == 0, err)
        unit = unit_of(payload, ctx.units[0])
        check("check other-type: not in targets",
              targets_of(unit) == {("mac", MAC, True)})
        check("check other-type: kept as other_targets diagnostic",
              unit["other_targets"] == [
                  {"type": "other", "value": "hand-placed-host",
                   "effective": True}])
    finally:
        ctx.close()


def test_check_one_unit_unreachable_is_unknown_partial():
    ctx = Ctx()
    try:
        rc, _p, _o, err = ctx.ban()
        assert rc == 0, err
        down_url = ctx.units[1]
        ctx.fakes[1].stop()
        rc, payload, out, err = ctx.check()
        check("check unreachable rc=4 unknown",
              rc == 4 and payload["status"] == "unknown")
        up = unit_of(payload, ctx.units[0])
        down = unit_of(payload, down_url)
        check("check unreachable: readable unit still reports target",
              up["success"] is True
              and targets_of(up) == {("mac", MAC, True)})
        check("check unreachable: down unit success false, no targets",
              down["success"] is False and "targets" not in down)
        check("check unreachable: password not leaked",
              PASSWORD not in out and PASSWORD not in err)
    finally:
        ctx.close()


def test_check_bad_password_is_unknown_not_empty():
    ctx = Ctx()
    try:
        ctx.write_conf(password="wrong-password")
        rc, payload, out, err = ctx.check()
        check("check bad-password rc=4 unknown, both units false",
              rc == 4 and payload["status"] == "unknown"
              and [(u["unit"], u["success"])
                   for u in payload["units"]]
              == [(u, False) for u in ctx.units])
        check("check bad-password: password not leaked",
              "wrong-password" not in out
              and "wrong-password" not in err)
    finally:
        ctx.close()


# --------------------------------------------------------------- ip targets
def test_ip_disabled_ban_not_applicable_release_ungated():
    ctx = Ctx(ip_targets=True)
    try:
        rc, _p, _o, err = ctx.ban(target_type="ip", target=IP_TARGET)
        assert rc == 0, err
        ctx.write_conf(ip_targets=False)
        rc, payload, _o, _e = ctx.ban(target_type="ip",
                                      target=IP_TARGET)
        check("ip ban disabled rc=3 not_applicable, no results",
              rc == 3 and payload["status"] == "not_applicable"
              and "results" not in payload)
        # Release is never gated: disabling the flag must not strand
        # the existing IP ban.
        rc, payload, _o, err = ctx.release(target_type="ip",
                                           target=IP_TARGET)
        check("ip release works while flag disabled",
              rc == 0 and payload["status"] == "ok", err)
        check("ip release while disabled: entry gone on both",
              all(f.client_entry(IP_TARGET) is None
                  for f in ctx.fakes))
        rc, payload, _o, _e = ctx.ban(target_type="ip",
                                      target=IP_TARGET)
        check("ip ban disabled creates nothing",
              rc == 3 and all(f.client_entry(IP_TARGET) is None
                              for f in ctx.fakes))
    finally:
        ctx.close()


def test_ip_enabled_ban_release_and_check():
    ctx = Ctx(ip_targets=True)
    try:
        rc, payload, _o, err = ctx.ban(target_type="ip",
                                       target=IP_TARGET)
        check("ip ban enabled rc=0 ok", rc == 0
              and payload["status"] == "ok", err)
        check("ip ban: ip client exclusively in ban group on both",
              all(banned(f, IP_TARGET) for f in ctx.fakes))
        rc, _p, _o, err = ctx.ban(target_type="ip", target=IP_TARGET)
        check("ip ban idempotent rc=0", rc == 0, err)

        rc, payload, _o, err = ctx.check()
        check("check reports ip target effective on both units",
              rc == 0 and all(
                  targets_of(unit_of(payload, u))
                  == {("ip", IP_TARGET, True)} for u in ctx.units),
              err)

        ctx.write_conf(ip_targets=False)
        rc, payload, _o, err = ctx.check()
        check("check still reports ip target while disabled",
              rc == 0 and all(
                  targets_of(unit_of(payload, u))
                  == {("ip", IP_TARGET, True)} for u in ctx.units),
              err)
        ctx.write_conf(ip_targets=True)

        rc, _p, _o, err = ctx.release(target_type="ip",
                                      target=IP_TARGET)
        check("ip release enabled rc=0", rc == 0, err)
        check("ip release: entry gone on both",
              all(f.client_entry(IP_TARGET) is None
                  for f in ctx.fakes))
        rc, payload, _o, err = ctx.check()
        check("check empty after ip release",
              rc == 0 and all(unit_of(payload, u)["targets"] == []
                              for u in ctx.units))
    finally:
        ctx.close()


def test_ip_bad_values_rejected():
    ctx = Ctx(ip_targets=True)
    try:
        for bad in ("192.168.200.0/24", "not-an-ip", "127.0.0.1",
                    "169.254.1.1"):
            rc, payload, _o, _e = ctx.ban(target_type="ip",
                                          target=bad)
            check("ip ban %r rc=64 failed" % bad,
                  rc == 64 and payload["status"] == "failed")
        check("ip bad values: nothing created",
              all(f.group_id(GROUP) is None for f in ctx.fakes))
    finally:
        ctx.close()


def test_check_mechanism_broken_is_effective_false():
    # R90: membership alone is not a block. Disabled group, and
    # disabled / deleted / reassigned deny-all regex, must report
    # effective:false; a re-ban repairs the mechanism.
    breakers = [
        ("group disabled",
         lambda f, gid: [g.update(enabled=False) for g in f.groups
                         if g["id"] == gid]),
        ("regex disabled",
         lambda f, gid: [d.update(enabled=False) for d in f.domains]),
        ("regex deleted",
         lambda f, gid: f.domains.clear()),
        ("regex reassigned",
         lambda f, gid: [d.update(groups=[0]) for d in f.domains]),
    ]
    for label, break_it in breakers:
        ctx = Ctx()
        try:
            rc, _p, _o, err = ctx.ban()
            assert rc == 0, err
            f = ctx.fakes[1]
            break_it(f, f.group_id(GROUP))
            rc, payload, _o, err = ctx.check()
            check("R90 %s: check rc=0, effective false on broken "
                  "unit only" % label,
                  rc == 0
                  and targets_of(unit_of(payload, ctx.units[0]))
                  == {("mac", MAC, True)}
                  and targets_of(unit_of(payload, ctx.units[1]))
                  == {("mac", MAC, False)}, err)
            rc, _p, _o, err = ctx.ban(units=[ctx.units[1]])
            check("R90 %s: re-ban repairs mechanism" % label,
                  rc == 0, err)
            rc, payload, _o, err = ctx.check()
            check("R90 %s: effective again after repair" % label,
                  targets_of(unit_of(payload, ctx.units[1]))
                  == {("mac", MAC, True)}, err)
        finally:
            ctx.close()


# ------------------------------------------------- R94 malformed replies
def _r94_valid(gid):
    return {
        "/api/groups": ("groups", [
            {"id": 0, "name": "Default", "comment": None,
             "enabled": True},
            {"id": gid, "name": GROUP, "comment": "",
             "enabled": True}]),
        "/api/domains/deny/regex": ("domains", [
            {"domain": ".*", "comment": "activeban",
             "groups": [gid], "enabled": True}]),
        "/api/clients": ("clients", [
            {"client": MAC, "comment": "", "groups": [gid]}]),
    }


def _r94_broken_elements(gid):
    """One broken element per required field/type, per endpoint.
    Each is appended after the valid elements: silently dropping
    it and reporting the rest as a complete observation is the
    R94 failure mode."""
    return {
        "/api/groups": [
            {"name": "x", "enabled": True},               # no id
            {"id": "9", "name": "x", "enabled": True},
            {"id": True, "name": "x", "enabled": True},
            {"id": -1, "name": "x", "enabled": True},
            {"id": 9.5, "name": "x", "enabled": True},
            {"id": 9, "enabled": True},                   # no name
            {"id": 9, "name": "", "enabled": True},
            {"id": 9, "name": 42, "enabled": True},
            {"id": 9, "name": "x"},                       # no enabled
            {"id": 9, "name": "x", "enabled": 1},
            {"id": 9, "name": "x", "enabled": "true"},
            {"id": 9, "name": "x", "enabled": True, "comment": 42},
            {"id": gid, "name": "other", "enabled": True},  # dup id
            {"id": 9, "name": GROUP, "enabled": True},      # dup name
        ],
        "/api/domains/deny/regex": [
            {"groups": [gid], "enabled": True},           # no domain
            {"domain": "", "groups": [gid], "enabled": True},
            {"domain": 42, "groups": [gid], "enabled": True},
            {"domain": "x", "enabled": True},             # no groups
            {"domain": "x", "groups": None, "enabled": True},
            {"domain": "x", "groups": "1", "enabled": True},
            {"domain": "x", "groups": ["1"], "enabled": True},
            {"domain": "x", "groups": [True], "enabled": True},
            {"domain": "x", "groups": [-1], "enabled": True},
            {"domain": "x", "groups": [gid]},             # no enabled
            {"domain": "x", "groups": [gid], "enabled": 0},
            {"domain": "x", "groups": [gid], "enabled": True,
             "comment": []},
            {"domain": ".*", "groups": [gid], "enabled": True},  # dup
        ],
        "/api/clients": [
            {"groups": [gid]},                            # no client
            {"client": "", "groups": [gid]},
            {"client": "  ", "groups": [gid]},
            {"client": 42, "groups": [gid]},
            {"client": OTHER_MAC},                        # no groups
            {"client": OTHER_MAC, "groups": None},
            {"client": OTHER_MAC, "groups": 42},
            {"client": OTHER_MAC, "groups": [None]},
            {"client": OTHER_MAC, "groups": [gid], "comment": 42},
            {"client": MAC.lower(), "groups": [gid]},     # dup client
        ],
    }


def _r94_variants(gid):
    """(label, path, payload) malformed replies for every list
    endpoint: top-level shape, missing/null/non-array value,
    non-object and broken/duplicate elements."""
    variants = []
    for path, (key, valid) in _r94_valid(gid).items():
        for label, payload in [
                ("top-level array", []),
                ("top-level null", None),
                ("empty body", b""),
                ("missing key", {}),
                ("null value", {key: None}),
                ("non-array value", {key: {}}),
                ("non-object element", {key: valid + ["junk"]}),
                ("null element", {key: valid + [None]})]:
            variants.append(("%s %s" % (key, label), path, payload))
        for i, broken in enumerate(_r94_broken_elements(gid)[path]):
            variants.append(("%s broken element %d" % (key, i), path,
                             {key: valid + [broken]}))
    return variants


def test_r94_check_malformed_is_unknown_not_empty():
    ctx = Ctx()
    try:
        rc, _p, _o, err = ctx.ban()
        assert rc == 0, err
        gid = ctx.fakes[0].group_id(GROUP)
        for label, path, payload in _r94_variants(gid):
            ctx.fakes[0].override = {path: payload}
            rc, payload_out, _o, _e = ctx.check()
            bad = unit_of(payload_out, ctx.units[0])
            good = unit_of(payload_out, ctx.units[1])
            check("R94 check %s: unit unknown, other unit kept"
                  % label,
                  rc == 4 and payload_out["status"] == "unknown"
                  and bad["success"] is False
                  and "targets" not in bad and bad.get("error")
                  and good["success"] is True
                  and targets_of(good) == {("mac", MAC, True)})
        ctx.fakes[0].override = {}
        rc, payload, _o, err = ctx.check()
        check("R94 check recovers once replies are valid again",
              rc == 0 and payload["status"] == "ok"
              and all(targets_of(unit_of(payload, u))
                      == {("mac", MAC, True)} for u in ctx.units),
              err)
    finally:
        ctx.close()


def test_r94_normal_empty_and_absent_group_still_ok():
    ctx = Ctx()
    try:
        # Genuinely empty arrays are a normal zero observation.
        ctx.fakes[0].override = {"/api/groups": {"groups": []},
                                 "/api/domains/deny/regex":
                                     {"domains": []},
                                 "/api/clients": {"clients": []}}
        rc, payload, _o, err = ctx.check()
        check("R94 normal empty arrays: check ok, empty targets",
              rc == 0 and payload["status"] == "ok"
              and all(u["success"] is True and u["targets"] == []
                      for u in payload["units"]), err)
        # Valid groups list without the ban group: zero managed
        # targets, even with clients/domains present.
        ctx.fakes[0].override = {
            "/api/groups": {"groups": [
                {"id": 0, "name": "Default", "comment": None,
                 "enabled": True}]},
            "/api/domains/deny/regex": {"domains": [
                {"domain": ".*", "comment": "", "groups": [7],
                 "enabled": True}]},
            "/api/clients": {"clients": [
                {"client": MAC, "comment": "", "groups": [7]}]}}
        rc, payload, _o, err = ctx.check()
        check("R94 ban group absent from valid list: ok, empty",
              rc == 0 and payload["status"] == "ok"
              and unit_of(payload, ctx.units[0])["targets"] == [],
              err)
        # But a malformed reply with no ban group is still
        # unobservable, never a successful empty set.
        for path in ("/api/groups", "/api/domains/deny/regex",
                     "/api/clients"):
            ctx.fakes[0].override = {path: {}}
            rc, payload, _o, _e = ctx.check()
            bad = unit_of(payload, ctx.units[0])
            good = unit_of(payload, ctx.units[1])
            check("R94 no-group malformed %s: unknown, other kept"
                  % path,
                  rc == 4 and payload["status"] == "unknown"
                  and bad["success"] is False
                  and "targets" not in bad
                  and good["success"] is True
                  and good["targets"] == [])
    finally:
        ctx.close()


def test_r94_extra_fields_and_null_comment_accepted():
    ctx = Ctx()
    try:
        rc, _p, _o, err = ctx.ban()
        assert rc == 0, err
        gid = ctx.fakes[0].group_id(GROUP)
        # Unrelated API fields and a null comment must not make a
        # valid observation unobservable.
        ctx.fakes[0].override = {
            "/api/groups": {"groups": [
                {"id": 0, "name": "Default", "comment": None,
                 "enabled": True, "date_added": 1},
                {"id": gid, "name": GROUP, "comment": None,
                 "enabled": True, "date_modified": 2}],
                "took": 0.1},
            "/api/domains/deny/regex": {"domains": [
                {"id": 1, "domain": ".*", "unicode": None,
                 "type": "deny", "kind": "regex", "comment": None,
                 "groups": [gid], "enabled": True}]},
            "/api/clients": {"clients": [
                {"id": 1, "client": MAC, "name": None,
                 "comment": None, "groups": [gid],
                 "date_added": 1}]}}
        rc, payload, _o, err = ctx.check()
        check("R94 extra fields/null comment: check ok effective",
              rc == 0
              and targets_of(unit_of(payload, ctx.units[0]))
              == {("mac", MAC, True)}, err)
    finally:
        ctx.close()


def test_r94_ban_malformed_creates_nothing_on_that_unit():
    ctx = Ctx()
    try:
        fake = ctx.fakes[0]
        for label, path, payload in _r94_variants(1):
            if "broken element" in label \
                    and not label.endswith(" 0"):
                continue  # check matrix covers every element kind
            fake.groups = [{"id": 0, "name": "Default",
                            "comment": "", "enabled": True}]
            fake.next_group_id = 1
            fake.domains = []
            fake.clients = []
            fake.override = {path: payload}
            rc, payload_out, _o, _e = ctx.ban()
            check("R94 ban %s: partial, that unit false" % label,
                  rc == 1 and payload_out["status"] == "partial"
                  and results_of(payload_out)
                  == [(ctx.units[0], False), (ctx.units[1], True)])
            check("R94 ban %s: nothing created on that unit, "
                  "other unit banned" % label,
                  fake.group_id(GROUP) is None
                  and fake.domains == [] and fake.clients == []
                  and banned(ctx.fakes[1]))
        fake.override = {}
        rc, _p, _o, err = ctx.ban()
        check("R94 ban recovers once replies are valid again",
              rc == 0 and banned(fake), err)
        # Re-ban over a malformed reply is a failure, not an
        # idempotent success, and leaves the ban untouched.
        fake.override = {"/api/clients": {}}
        rc, payload, _o, _e = ctx.ban()
        check("R94 re-ban malformed clients: partial, ban intact",
              rc == 1 and payload["status"] == "partial"
              and results_of(payload)
              == [(ctx.units[0], False), (ctx.units[1], True)]
              and banned(fake))
    finally:
        ctx.close()


def test_r94_release_malformed_is_not_a_success():
    ctx = Ctx()
    try:
        rc, _p, _o, err = ctx.ban()
        assert rc == 0, err
        gid = ctx.fakes[0].group_id(GROUP)
        for label, path, payload in _r94_variants(gid):
            if "broken element" in label \
                    and not label.endswith(" 0"):
                continue
            ctx.fakes[0].override = {path: payload}
            rc, payload_out, _o, _e = ctx.release()
            check("R94 release %s: partial, that unit false, "
                  "ban intact there" % label,
                  rc == 1 and payload_out["status"] == "partial"
                  and results_of(payload_out)
                  == [(ctx.units[0], False), (ctx.units[1], True)]
                  and banned(ctx.fakes[0])
                  and ctx.fakes[1].client_entry(MAC) is None)
        ctx.fakes[0].override = {}
        rc, _p, _o, err = ctx.release()
        check("R94 release recovers once replies are valid again",
              rc == 0
              and all(f.client_entry(MAC) is None
                      for f in ctx.fakes), err)
    finally:
        ctx.close()


# ------------------------------------------- URL validation and TLS
def _set_conf(ctx, instances=None, extra=()):
    ctx.write_conf(instances=instances)
    if extra:
        with open(ctx.conf, "a", encoding="utf-8") as fh:
            for line in extra:
                fh.write(line + "\n")


def test_invalid_instance_url_is_configuration_error():
    ctx = Ctx()
    try:
        fake_url = ctx.fakes[0].url     # http://127.0.0.1:<port>
        hostport = fake_url.split("://", 1)[1]
        # The first three point at the fake: a configuration error
        # must mean the fake receives nothing (no credential sent).
        bad_urls = [
            "http://user:url-secret@%s" % hostport,   # userinfo
            fake_url + "/?x=1",                       # query
            fake_url + "/#frag",                      # fragment
            "https://",                               # no host
            "https:///path",
            "https://:8443",
            "file:///etc/passwd",
            "ftp://127.0.0.1",
            "//127.0.0.1",
            "127.0.0.1",
            "https://127.0.0.1:0",
            "https://127.0.0.1:65536",
            "https://127.0.0.1:",
            "https://999.1.1.1",
            "https://127.1",                          # inet_aton form
            "https://2130706433",
            "https://exa_mple.lan",
            "https://bad..lan",
            "https://-bad.lan",
        ]
        for bad in bad_urls:
            before = [f.requests for f in ctx.fakes]
            _set_conf(ctx, instances=[("a", bad)])
            rc, payload, out, err = ctx.check()
            check("bad instance url %r check rc=4 unknown" % bad,
                  rc == 4 and payload["status"] == "unknown")
            rc, payload, out, err = ctx.ban(units=["a"])
            check("bad instance url %r ban rc=1 failed" % bad,
                  rc == 1 and payload["status"] == "failed"
                  and results_of(payload) == [("a", False)])
            check("bad instance url %r: nothing sent/created" % bad,
                  [f.requests for f in ctx.fakes] == before
                  and all(f.client_entry(MAC) is None
                          and f.group_id(GROUP) is None
                          for f in ctx.fakes))
            check("bad instance url %r: url secret not echoed" % bad,
                  "url-secret" not in out and "url-secret" not in err)
        # One bad instance poisons the whole configuration: the
        # good unit is not operated either (no partial credential
        # use under a broken config).
        before = [f.requests for f in ctx.fakes]
        _set_conf(ctx, instances=[("good", ctx.fakes[0].url),
                                  ("bad", "https://")])
        rc, payload, _o, _e = ctx.ban(units=["good", "bad"])
        check("mixed good/bad instances: ban fails, good untouched",
              rc == 1 and payload["status"] == "failed"
              and [f.requests for f in ctx.fakes] == before
              and ctx.fakes[0].client_entry(MAC) is None)
    finally:
        ctx.close()


def test_redirect_refused_no_followup_request():
    # R101: a 3xx reply is a unit failure, never followed. The
    # Location (another instance here; an https->http downgrade
    # is the same mechanism) receives no request, so neither the
    # login password nor the X-FTL-SID can leak to it, and the
    # redirect target's reply is never read as this unit's result.
    ctx = Ctx(nfakes=2)
    try:
        origin, target = ctx.fakes
        # Login redirect: ban fails that unit, target untouched.
        origin.redirects[("POST", "/api/auth")] = (
            302, target.url + "/api/auth")
        rc, payload, _o, _e = ctx.ban(units=[ctx.units[0]])
        check("redirect login: ban rc=1 failed",
              rc == 1 and payload["status"] == "failed"
              and results_of(payload) == [(ctx.units[0], False)])
        check("redirect login: error names redirect refusal",
              "redirect refused"
              in payload["results"][0].get("error", ""))
        check("redirect login: no follow-up to Location",
              target.requests == 0
              and target.client_entry(MAC) is None
              and target.group_id(GROUP) is None)
        check("redirect login: nothing created on origin either",
              origin.client_entry(MAC) is None
              and origin.group_id(GROUP) is None)
        # Authenticated-read redirect: login succeeds, the GET
        # carrying X-FTL-SID is answered 307 to the other
        # instance. check must report the unit unknown (never a
        # successful empty observation from the target's reply).
        origin.redirects.clear()
        origin.redirects[("GET", "/api/groups")] = (
            307, target.url + "/api/groups")
        # check covers every configured unit, so configure only
        # the origin: any request to target can then only be a
        # followed redirect.
        _set_conf(ctx, instances=[(ctx.units[0], origin.url)])
        rc, payload, _o, _e = ctx.check()
        unit = unit_of(payload, ctx.units[0])
        check("redirect read: check rc=4, unit unknown",
              rc == 4 and payload["status"] == "unknown"
              and unit["success"] is False
              and "redirect refused" in unit.get("error", ""))
        check("redirect read: sid sent to origin only",
              any(m == "GET" and p == "/api/groups" and sid
                  for m, p, sid in origin.seen)
              and target.requests == 0)
        # Same-origin redirect is refused too (final-URL
        # contract): login + groups + logout only, no follow-up
        # to the redirected path.
        origin.redirects[("GET", "/api/groups")] = (
            302, origin.url + "/api/groups-elsewhere")
        before = origin.requests
        rc, payload, _o, _e = ctx.run("check")
        check("redirect same-origin: refused, no follow-up",
              rc == 4 and origin.requests == before + 3
              and not any(p == "/api/groups-elsewhere"
                          for _m, p, _sid in origin.seen))
        # Recovery: with the redirect gone the unit works again
        # (existing failure handling, no state poisoned).
        origin.redirects.clear()
        rc, payload, _o, err = ctx.ban(units=[ctx.units[0]])
        check("redirect cleared: ban succeeds again",
              rc == 0 and payload["status"] == "ok"
              and banned(origin), err)
    finally:
        ctx.close()


def _load_executor_module():
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader(
        "activeban_pihole", EXECUTOR)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def test_tls_context_modes_at_load():
    # Pin the mode decision itself, independent of any server:
    # default/system = verified, off = unverified, CA = verified.
    module = _load_executor_module()
    instances = {"a": "https://127.0.0.1:8443"}
    ctx = module.tls_context({}, instances, "conf")
    check("tls default: system store, verification on",
          ctx.verify_mode == ssl.CERT_REQUIRED
          and ctx.check_hostname)
    ctx = module.tls_context({"PIHOLE_TLS_VERIFY": "system"},
                             instances, "conf")
    check("tls system: verification on",
          ctx.verify_mode == ssl.CERT_REQUIRED
          and ctx.check_hostname)
    import contextlib
    import io
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        ctx = module.tls_context({"PIHOLE_TLS_VERIFY": "off"},
                                 instances, "conf")
    check("tls off: verification disabled, warning printed",
          ctx.verify_mode == ssl.CERT_NONE
          and not ctx.check_hostname
          and "WARNING" in stderr.getvalue()
          and "PIHOLE_TLS_VERIFY=off" in stderr.getvalue())
    for label, conf in [
            ("bogus mode", {"PIHOLE_TLS_VERIFY": "sometimes"}),
            ("off+cacert", {"PIHOLE_TLS_VERIFY": "off",
                            "PIHOLE_CACERT": "/etc/ssl/cert.pem"}),
            ("system+cacert", {"PIHOLE_TLS_VERIFY": "system",
                               "PIHOLE_CACERT": "/etc/ssl/cert.pem"}),
            ("missing cacert",
             {"PIHOLE_CACERT": "/nonexistent/pihole-ca.pem"})]:
        try:
            module.tls_context(conf, instances, "conf")
            raised = False
        except module.PiholeError:
            raised = True
        check("tls %s: configuration error at load" % label, raised)


def _self_signed_cert(tmp):
    """(cert, key) for 127.0.0.1 via openssl, or None to skip."""
    if not shutil.which("openssl"):
        return None
    cert = os.path.join(tmp, "cert.pem")
    key = os.path.join(tmp, "key.pem")
    proc = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", key, "-out", cert, "-days", "1",
         "-subj", "/CN=127.0.0.1",
         "-addext", "subjectAltName=IP:127.0.0.1"],
        capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        return None
    return cert, key


def test_tls_https_verification_and_explicit_off():
    tmp = tempfile.mkdtemp(prefix="pihole-tls-test-")
    made = _self_signed_cert(tmp)
    if made is None:
        print("SKIP tls https tests (openssl unavailable)")
        return
    cert, key = made
    ctx = Ctx(nfakes=1)
    try:
        ctx.fakes[0].stop()
        fake = FakePihole()
        fake.tls_cert = (cert, key)
        fake.start()
        ctx.fakes = [fake]

        # Default (no CA, no opt-out): OS trust store rejects the
        # self-signed certificate, the password is never sent
        # (zero HTTP requests), and there is no fallback retry.
        _set_conf(ctx)
        rc, payload, _o, err = ctx.check()
        check("tls default self-signed check rc=4 unknown",
              rc == 4 and payload["status"] == "unknown"
              and payload["units"][0]["success"] is False)
        check("tls default: error names verification failure",
              "TLS certificate verification failed"
              in payload["units"][0].get("error", ""))
        rc, payload, _o, _e = ctx.ban()
        check("tls default self-signed ban rc=1 failed",
              rc == 1 and payload["status"] == "failed")
        check("tls default: no request reached the server",
              fake.requests == 0
              and fake.client_entry(MAC) is None)

        # PIHOLE_TLS_VERIFY=system is the same verified default.
        _set_conf(ctx, extra=['PIHOLE_TLS_VERIFY="system"'])
        rc, payload, _o, _e = ctx.check()
        check("tls system self-signed check rc=4, still no request",
              rc == 4 and fake.requests == 0)

        # Named CA (the self-signed cert itself, SAN matches the
        # IP URL): verified and works.
        _set_conf(ctx, extra=['PIHOLE_CACERT="%s"' % cert])
        rc, payload, _o, err = ctx.check()
        check("tls cacert check rc=0 ok",
              rc == 0 and payload["status"] == "ok", err)
        rc, payload, _o, err = ctx.ban()
        check("tls cacert ban rc=0 and banned",
              rc == 0 and banned(fake), err)
        rc, payload, _o, err = ctx.release()
        check("tls cacert release rc=0", rc == 0, err)

        # Same CA but a URL host the certificate is not valid for:
        # verification still fails (a CA file does not waive the
        # hostname check), and nothing is sent.
        before = fake.requests
        _set_conf(ctx,
                  instances=[("pihole-0",
                              "https://localhost:%d" % fake.port)],
                  extra=['PIHOLE_CACERT="%s"' % cert])
        rc, payload, _o, _e = ctx.check()
        check("tls cacert hostname mismatch rc=4, no request",
              rc == 4 and fake.requests == before)

        # Explicit off: works unverified, warns on stderr.
        _set_conf(ctx, extra=['PIHOLE_TLS_VERIFY="off"'])
        rc, payload, _o, err = ctx.check()
        check("tls off check rc=0 ok with WARNING",
              rc == 0 and payload["status"] == "ok"
              and "WARNING" in err
              and "PIHOLE_TLS_VERIFY=off" in err, err)

        # Contradictory / invalid TLS settings: configuration
        # error, nothing sent.
        for label, extra in [
                ("off+cacert",
                 ['PIHOLE_TLS_VERIFY="off"',
                  'PIHOLE_CACERT="%s"' % cert]),
                ("system+cacert",
                 ['PIHOLE_TLS_VERIFY="system"',
                  'PIHOLE_CACERT="%s"' % cert]),
                ("bogus mode", ['PIHOLE_TLS_VERIFY="sometimes"']),
                ("missing cacert file",
                 ['PIHOLE_CACERT="/nonexistent/pihole-ca.pem"'])]:
            before = fake.requests
            _set_conf(ctx, extra=extra)
            rc, payload, _o, _e = ctx.check()
            check("tls %s check rc=4 unknown, no request" % label,
                  rc == 4 and payload["status"] == "unknown"
                  and fake.requests == before)
            rc, payload, _o, _e = ctx.ban()
            check("tls %s ban rc=1 failed, no request" % label,
                  rc == 1 and payload["status"] == "failed"
                  and fake.requests == before)
    finally:
        ctx.close()


def test_tls_off_on_http_only_does_not_warn():
    # http stays allowed (existing contract) and TLS settings do
    # not affect it; the off warning is for https instances.
    ctx = Ctx(nfakes=1)
    try:
        _set_conf(ctx, extra=['PIHOLE_TLS_VERIFY="off"'])
        rc, payload, _o, err = ctx.check()
        check("http with tls off: check ok, no warning",
              rc == 0 and payload["status"] == "ok"
              and "WARNING" not in err, err)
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
