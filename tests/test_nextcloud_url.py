#!/usr/bin/env python3
"""Nextcloud Talk destination validation at configuration load.

base_url must be https with a valid host (the existing contract is
HTTPS only; http is not silently accepted, and file/ftp/hostless/
userinfo URLs never receive the Basic-auth credential). An invalid
config is a configuration error: talk_config_error is logged, no
request is attempted, and notifications spool. An absent file is
still just "notifications disabled" with no error. A valid https
config (including a subdirectory path) posts as before.
"""
import base64
import json
import os
import sys
import tempfile
import urllib.request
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
_real_urlopen = urllib.request.urlopen


def fake_urlopen(req, timeout=None):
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

urllib.request.urlopen = fake_urlopen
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
    urllib.request.urlopen = _real_urlopen

print("passed %d failed %d" % (passed, failed))
sys.exit(1 if failed else 0)
