#!/usr/bin/env python3
"""Nextcloud Talk destination validation at configuration load.

base_url must be https with a valid host (the existing contract is
HTTPS only; http is not silently accepted, and file/ftp/hostless/
userinfo URLs never receive the Basic-auth credential). An invalid
config is a configuration error: talk_config_error is logged, no
request is attempted, and notifications spool. An absent file is
still just "notifications disabled" with no error. A valid https
config (including a subdirectory path) posts as before.

Redirects are never followed (R101): a 3xx reply from the
configured destination is a delivery failure, no follow-up request
reaches the Location (another host/port, an http downgrade, or
even the same origin), and the notification spools. Verified
against local stub servers; the Talker stub case injects the
local http base_url after construction because configuration
validation (https only) is covered separately above it.
"""
import base64
import json
import os
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
        print("FAIL:", name)


class FakeLog:
    def __init__(self):
        self.records = []

    def write(self, kind, **fields):
        self.records.append((kind, fields))

    def kinds(self):
        return [k for k, _f in self.records]

    def text(self):
        return json.dumps(self.records)


class FakeResp:
    status = 201

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


CALLS = []
_real_open = activeban.open_no_redirect


def fake_open(req, timeout=None):
    CALLS.append(req)
    return FakeResp()


def make_talker(tmp, conf):
    """Talker with nextcloud.json = conf (dict/str/None=absent)."""
    activeban.NC_CONF = os.path.join(tmp, "nextcloud.json")
    activeban.SPOOL_PATH = os.path.join(tmp, "spool.jsonl")
    activeban.NOTE_PATH = os.path.join(tmp, "no-note.txt")
    if conf is not None:
        with open(activeban.NC_CONF, "w", encoding="utf-8") as f:
            f.write(conf if isinstance(conf, str)
                    else json.dumps(conf))
    log = FakeLog()
    return activeban.Talker(log, "en"), log


GOOD = {"base_url": "https://nextcloud.example.com",
        "user": "activeban", "password": "secret-pw",
        "token": "room-token"}

activeban.open_no_redirect = fake_open
try:
    # --- valid https posts, credential goes to that host only ---
    with tempfile.TemporaryDirectory() as tmp:
        CALLS.clear()
        talker, log = make_talker(tmp, dict(
            GOOD, base_url="HTTPS://NextCloud.Example.COM:8443/nc/"))
        check("valid https conf loaded, URL normalised",
              talker.conf is not None
              and talker.conf["base_url"]
              == "https://nextcloud.example.com:8443/nc")
        check("valid https: no config error logged",
              "talk_config_error" not in log.kinds())
        talker.notify("hello")
        check("valid https: one POST to the Talk endpoint",
              len(CALLS) == 1
              and CALLS[0].full_url == (
                  "https://nextcloud.example.com:8443/nc"
                  "/ocs/v2.php/apps/spreed/api/v1/chat/room-token"))
        expect = "Basic " + base64.b64encode(
            b"activeban:secret-pw").decode()
        check("valid https: Basic credential sent",
              CALLS[0].get_header("Authorization") == expect)
        check("valid https: nothing spooled",
              not os.path.exists(activeban.SPOOL_PATH))

    # --- invalid destinations: config error, zero requests ---
    bad_urls = [
        "http://nextcloud.example.com",        # https-only contract
        "file:///etc/passwd",
        "ftp://nextcloud.example.com",
        "https://",                            # no host
        "https:///path",
        "https://:8443",
        "//nextcloud.example.com",             # no scheme
        "nextcloud.example.com",
        "https://user:url-secret@nextcloud.example.com",
        "https://nextcloud.example.com:0",
        "https://nextcloud.example.com:65536",
        "https://nextcloud.example.com:",
        "https://999.1.1.1",
        "https://2130706433",                  # inet_aton form
        "https://exa_mple.lan",
        "https://bad..lan",
        "https://nextcloud.example.com/?x=1",
        "https://nextcloud.example.com/#frag",
        "https://nextcloud.example.com\\@evil.example",
        "",
        42,
        None,
    ]
    for bad in bad_urls:
        with tempfile.TemporaryDirectory() as tmp:
            CALLS.clear()
            talker, log = make_talker(tmp, dict(GOOD, base_url=bad))
            talker.notify("hello")
            check("bad base_url %r: config error, disabled" % (bad,),
                  talker.conf is None
                  and "talk_config_error" in log.kinds())
            check("bad base_url %r: no credential request" % (bad,),
                  CALLS == [])
            check("bad base_url %r: notification spooled" % (bad,),
                  os.path.exists(activeban.SPOOL_PATH))
            check("bad base_url %r: URL secret not logged" % (bad,),
                  "url-secret" not in log.text()
                  and "secret-pw" not in log.text())

    # --- other malformed configs are config errors too ---
    for label, conf in [
            ("malformed json", "{not json"),
            ("non-object", json.dumps(["https://x.example"])),
            ("missing token",
             {k: v for k, v in GOOD.items() if k != "token"}),
            ("non-string password", dict(GOOD, password=42)),
            ("empty user", dict(GOOD, user="")),
            ("control char in password",
             dict(GOOD, password="a\r\nb"))]:
        with tempfile.TemporaryDirectory() as tmp:
            CALLS.clear()
            talker, log = make_talker(tmp, conf)
            talker.notify("hello")
            check("%s: config error, no request, spooled" % label,
                  talker.conf is None
                  and "talk_config_error" in log.kinds()
                  and CALLS == []
                  and os.path.exists(activeban.SPOOL_PATH))

    # --- absent file: disabled, but not an error ---
    with tempfile.TemporaryDirectory() as tmp:
        CALLS.clear()
        talker, log = make_talker(tmp, None)
        talker.notify("hello")
        check("absent nextcloud.json: disabled, no config error",
              talker.conf is None
              and "talk_config_error" not in log.kinds()
              and CALLS == []
              and os.path.exists(activeban.SPOOL_PATH))
finally:
    activeban.open_no_redirect = _real_open


# --- R101: redirects refused, verified against local stubs ---
class Stub:
    """Local HTTP stub. mode: ("status", code) or
    ("redirect", code, location). Records (method, path,
    Authorization) for every request actually received."""

    def __init__(self):
        self.mode = ("status", 201)
        self.hits = []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                stub.hits.append((self.command, self.path,
                                  self.headers.get("Authorization")))
                if stub.mode[0] == "redirect":
                    self.send_response(stub.mode[1])
                    self.send_header("Location", stub.mode[2])
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    self.send_response(stub.mode[1])
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            do_GET = _handle
            do_POST = _handle

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever,
                         daemon=True).start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


# The opener honours proxy environment variables; the stubs are
# local and must be reached directly.
_saved_no_proxy = {k: os.environ.get(k)
                   for k in ("no_proxy", "NO_PROXY")}
os.environ["no_proxy"] = os.environ["NO_PROXY"] = "127.0.0.1"
origin, target = Stub(), Stub()
try:
    for code in (301, 302, 303, 307, 308):
        origin.mode = ("redirect", code, target.url + "/steal")
        origin.hits.clear()
        target.hits.clear()
        req = urllib.request.Request(
            origin.url + "/ocs/chat", data=b"{}", method="POST")
        req.add_header("Authorization", "Basic dummy-credential")
        try:
            activeban.open_no_redirect(req, timeout=5)
            raised = None
        except urllib.error.HTTPError as e:
            raised = e.code
        check("redirect %d: HTTPError, no follow-up request" % code,
              raised == code and len(origin.hits) == 1
              and target.hits == [])
    # Same-origin redirect is refused too (final-URL contract).
    origin.mode = ("redirect", 302, origin.url + "/elsewhere")
    origin.hits.clear()
    req = urllib.request.Request(origin.url + "/ocs/chat",
                                 data=b"{}", method="POST")
    try:
        activeban.open_no_redirect(req, timeout=5)
        raised = None
    except urllib.error.HTTPError as e:
        raised = e.code
    check("same-origin redirect: refused, exactly one request",
          raised == 302 and len(origin.hits) == 1)

    # Talker end to end: a cross-host downgrade redirect spools
    # the notification and never reaches the Location.
    with tempfile.TemporaryDirectory() as tmp:
        talker, log = make_talker(tmp, dict(GOOD))
        # Inject the local stub base after construction: the
        # https-only configuration validation is covered above,
        # and a local stub cannot present a trusted certificate.
        talker.conf = dict(talker.conf, base_url=origin.url)
        origin.mode = ("redirect", 302, target.url + "/steal")
        origin.hits.clear()
        target.hits.clear()
        talker.notify("hello")
        check("talker redirect: notification spooled",
              os.path.exists(activeban.SPOOL_PATH))
        check("talker redirect: no request to Location, "
              "credential not leaked", target.hits == []
              and len(origin.hits) == 1)
        check("talker redirect: failure logged as redirect refused",
              "talk_fail" in log.kinds()
              and "redirect refused" in log.text()
              and target.url not in log.text())
        # Normal delivery to the stub still works and flushes
        # the spool (existing failure handling preserved).
        origin.mode = ("status", 201)
        talker.notify("again")
        check("talker recovery: spool flushed after 201",
              not os.path.exists(activeban.SPOOL_PATH))
finally:
    origin.stop()
    target.stop()
    for key, value in _saved_no_proxy.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value

print("passed %d failed %d" % (passed, failed))
sys.exit(1 if failed else 0)
