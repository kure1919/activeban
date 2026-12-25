# activeban

**activeban — SOCは備えだ** (*a SOC is something you build before you need it*)

An **AI-driven active ban system** for home, SOHO, and small-business
networks run by one or a few administrators: **machine detection bans
a device immediately, an LLM reviews the ban afterwards and releases
false positives, and a human has the final say.**

The direction is the opposite of the usual perimeter tool. An IPS asks
*which outside address should be refused*; activeban asks *which of
our own devices has lost trust, and who may give that trust back*. The
LLM is not a gatekeeper before the block — it is the cleanup crew
after it, releasing false positives while nobody is awake.

In industry terms this is a **SOAR** system scaled down to a small
LAN. Enterprise SOAR assumes a staffed SOC working a queue; activeban
assumes nobody is watching at 3 a.m., so the response happens first,
the review afterwards, and the human judges the outcome instead of
approving each action in advance.

## Why this exists

Home and small-business networks are full of devices whose firmware is
rarely updated and whose vendor clouds are mass targets — IoT gear,
printers, cameras, POS terminals. The person responsible cannot staff
an overnight SOC, and an alert that needs manual action at 3 a.m. is
an alert that gets ignored. So the response is automatic, and the
safety engineering lives in the *authority structure* — who may ban,
who may release, what stops the automation flapping — not in hoping
the detector is accurate. Full reasoning:
[`docs/design.md`](docs/design.md#why-this-exists).

## What it is not

- **Not an IDS.** Detection is external and pluggable — a DNS monitor,
  Suricata, Zeek, a log watcher. Anything that can call the CLI or
  pipe one JSON object works.
- **Not a WAF or inbound IPS.** Those are IP-keyed and face outward;
  activeban is MAC-keyed and faces inward, at devices you own.
- **Not a guarantee against a targeted attacker** already inside the
  LAN. It is a first-response system for commodity device compromise.

Details: [`docs/design.md`](docs/design.md#what-activeban-is-not).

## How it works

```
detector ──report──▶ activeban daemon ──▶ executor commands ──▶ router/AP
                          │  ▲
              LLM review ─┘  └── verdict: release (false positive)
              (separate user)     or keep (with reason, notified)
                          │
                     notifications (Nextcloud Talk, with offline spool)
                          │
                     human can ban / release / override at any time
                     every ban carries a logical TTL
```

- **Detection** is external. A published detector speaking this
  contract: [drift2alert](https://github.com/kure1919/drift2alert), a
  LAN baseline anomaly monitor. One detector among possible ones, not
  a required part.
- **Enforcement** is delegated to executor commands speaking one
  **Unit interface** (`check` / `ban` / `release` over named units),
  reconciled independently — partial failure keeps the successful
  defences and repairs the rest. Included, with their limits:
  Pi-hole v6 DNS ban (one unit per server; stops name resolution for
  wired and wireless clients alike, not direct-IP traffic or outside
  DoH; no physical TTL, so a ban can outlive a stopped daemon until
  released), nft WAN drop on the gateway (stops WAN traffic, not
  same-segment device-to-device traffic), Wi-Fi kick (hostapd deny +
  deauthenticate, one unit per AP × BSS; enabled on the author's
  network — see `docs/flint-kick.md`). Anything scriptable to the
  Unit interface is just another executor.

> **Status: v0.1 — in stable operation** since December 2026 on the
> author's own network, with two enforcement kinds live (Pi-hole and
> Wi-Fi kick) and a decoy sensor reporting in. Built for a small,
> thinly staffed network and published for anyone running one like
> it. Issues and reports from real deployments are welcome; support
> is best-effort.
>
> **Stability:** only `main` is supported; there are no backports to
> old tags. Patch releases (0.1.x) keep compatibility. Breaking
> changes are reserved for the next minor version (0.2) and are
> documented with their update procedure instead of migrated.

### Who this is for

A household, a SOHO network, or a small business where IT is one
person — or a few people who also have other jobs — and there is no
overnight monitoring desk. The design assumes a manageable LAN whose
devices can be inventoried by MAC, detectors and executors the
administrator controls, and a human who reviews outcomes later rather
than approving every ban in advance.

## The authority model, in brief

Authority comes from the **Unix UID** connecting to the daemon's
socket (`SO_PEERCRED`), never from a CLI flag: the detector account
may only `report`, the LLM account may only submit verdicts (direct
`release` is refused; human bans and forced-KEEP bans are beyond its
reach), root may do everything. Releasing a normal machine ban
normally starts a **cooldown** so the same trigger cannot immediately
re-ban, and repeated releases **flap-damp** into human escalation
(exceptions — provisional, test-class, TTL expiry — are in the full
rules); a **do-not-block list** is refused for every role; every ban
carries a **logical TTL**, with physical release confirmed by
reconcile; if the LLM API is unreachable, bans stay until that TTL. Detector-observed strings are treated
as data, never instructions, and judgement rules live in
administrator-installed prompt files a report cannot select.
Full rules: [`docs/design.md`](docs/design.md#authority-rules-in-full).

## Device identity, in brief

Bans are keyed by **MAC**. A detector that knows the MAC sends it;
for an IP-only report the daemon identifies the device from the
latest valid collector data (router neighbor table and DHCP leases
over SSH) at acceptance time. A detector that needs attribution as
of an earlier observation should send the MAC it identified then.
An event whose MAC cannot be determined is reported for human
judgement, never banned on a guess (a strictly-scoped provisional
IP ban is the one exception, where an executor supports it).
Full detail: [`docs/design.md`](docs/design.md#device-identity-in-full).

## Canary probe, in brief

The whole loop can be tested without opening a hole: a DNS query for
`canary.activeban.invalid` (RFC 2606, never resolves) is reported as
a test-class ban with a 300 s TTL, runs enforcement, notification and
LLM review, and sets no cooldown on release.
Full detail: [`docs/design.md`](docs/design.md#canary-probe-in-full).

## Layout

- `activeban.py` — daemon + CLI + LLM verification loop (single file, stdlib only)
- `everytrust_resolver.py` — the IP→MAC resolver library (current
  and event-time attribution; the daemon uses current attribution);
  vendored copy of drift2alert's
  `resolver.py` body (byte-identical below the header; sync via
  drift2alert's `tools/sync_resolver.py`, guarded by
  `tests/test_resolver_sync.py`)
- `collector/` — `activeban-collect.sh`: pulls router neighbor table
  and DHCP leases into the resolver's feeds
- `deploy.sh` — idempotent installer (users, files, systemd units, executors, collector; never touches state, never edits policy on its own)
- `fw.d/` — executor commands speaking the Unit interface
  (`activeban-pihole`, `activeban-ip`, `activeban-flint`), the
  AP-side Wi-Fi kick agent (`flint-kick-agent.sh`, installed by hand
  on each AP, not by deploy.sh), with a stub-based test suite
  for the Pi-hole executor in `fw.d/pihole-tests/`
- `examples/` — sample configuration files (`policy.example.json`,
  `nextcloud.example.json`, `llm.example.json`, `openai.key.example`,
  `pihole.example.conf`, `flint.example.conf`,
  `detector-prompt.example.txt`)
  and integration helpers, including the SSH forced-command receiver
  for a detector on another host
- `systemd/` — `activeban.service` (daemon, unprivileged user) and
  `activeban-verify.service` (LLM loop, separate user)
- `docs/design.md` — design notes and the reasoning behind the authority model
- `docs/integration.md` — the implementation contract: detector CLI/JSON,
  remote-detector SSH bridge, local socket protocol, enforcement-command
  arguments and exit status, configuration, and a staged first-run checklist
- `docs/flint-kick.md` — Wi-Fi kick deployment and acceptance guide:
  per-AP keys and pinned host keys, forced-command (R78) tests,
  dummy-MAC canary, enabling and retirement
- `docs/review-history.md` — what the `R78`-style identifiers cited
  in code, tests, and commit messages mean: the external-review
  finding behind each number, the response, and its current status

## Quick start

1. Users and groups (`activeban`, `quarantine`, `qllm`, `qdetect`) are
   created by `deploy.sh`; map the role accounts in `policy.json`
   (`role_users`).
2. Keep every executor `enabled: false` in policy until its own
   configuration is ready. With no permitted executor, a ban is
   **not** accepted: the reply is `warn_only` and no command is
   recorded. Note `enabled: false` stops new bans only — a
   registered executor's `check` and release responsibility continue.
   This state is a policy smoke test, not a dry run of enforcement.
3. Prepare the configuration in the repository root (real files are
   covered by `.gitignore` and cannot be committed by accident):
   - `policy.json`: copy `examples/policy.example.json` and edit
   - `nextcloud.json`: copy `examples/nextcloud.example.json` (Talk credentials)
   - `llm.json`: copy `examples/llm.example.json`
   - `openai.key`: the API key itself, one line (see `examples/openai.key.example`)
   - `device_profiles.json` (optional): the device table the LLM review
     compares against — copy `examples/device_profiles.example.json`,
     or generate a skeleton from a MAC→name registry with
     `examples/make_device_profiles.py`, then fill in each device's
     `expected` summary
   Decide `do_not_block`, each executor's targets and
   `release_unowned` before enabling anything.
4. Run `sudo ./deploy.sh`. It creates the users/groups and installs
   files and units (secret files `root:<reader>`, mode `640`); it
   does not configure executor targets (`fw-target.conf`), the
   collector's keys and schedule, or the detector prompt files named
   in `llm.json` — see [`docs/integration.md`](docs/integration.md).
   Then `systemctl enable --now activeban activeban-verify`.
   Editing `policy.json` afterwards does not change a running
   daemon: re-run `deploy.sh` to install it and restart the
   services.
5. Smoke-test the policy (as root = human), executors still disabled:
   - `activeban.py ban <a protected MAC>` → refused
   - `activeban.py ban <a test device MAC> --ttl 60` → `warn_only`,
     no command recorded
   - `activeban.py status`
   Then configure and enable one executor against a test device and
   verify command acceptance, physical effect and release separately
   (checklist in `docs/integration.md` §6).

Before connecting a production detector or router, follow the staged
first-run checklist in [`docs/integration.md`](docs/integration.md). It
defines the detector CLI/JSON event format, the SSH forced-command bridge
for a detector on another host, and the exact enforcement-command contract
(argument order, idempotence, timeout, and exit status).

Then enable an executor for your router/AP in policy and let your detector call
`activeban.py report <MAC> --ip <IP> --trigger <name> --reason <text>` as the
`qdetect` user — or pipe an event as JSON:

```sh
echo '{"mac":"AA:BB:CC:DD:EE:FF","ip":"192.168.1.50","trigger":"intel",
       "reason":"threat-intel match","evidence":{"domain":"example.org"}}' \
  | activeban.py report --json-stdin
```

## Roadmap

Direction only — no dates, no promises. Roughly in the order they
are likely to land:

- **Port-scan tripwires on the gateway and servers** — hosts forward
  their firewall drop logs to one classifier, so scan attempts that
  die at a VLAN boundary or inside the server segment still report.
- **Pluggable notification backends** — Talk today; SMTP, webhook
  and a generic command backend next, all sending the same notices.
- **Quarantine for wired and virtual machines** — Wi-Fi kick and
  DNS ban cover wireless clients; a hypervisor-side executor would
  cover wired and VM hosts the same way.
- **Suricata detector adapter** — with warning-level escalation:
  repeated low-severity signals combine into a ban, still reviewed
  by the LLM afterwards.
- **Gateway WAN drop enforcement** — enable and prove the nft WAN
  executor, including provisional IP bans before a MAC is known.

## License

MIT — see `LICENSE`.
