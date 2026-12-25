# activeban

**activeban — SOCは備えだ** (*a SOC is something you build before you need it*)

An **AI-driven active ban system** for home, SOHO, and small-business
networks run by one or a few administrators: **machine detection bans
a device immediately, an LLM reviews the ban afterwards and releases false
positives, and a human has the final say.** The common constraint is not the
building; it is that nobody can staff an overnight SOC, so an alert that
needs immediate manual action at 3 a.m. is an alert that gets ignored.

In industry terms, activeban is a **SOAR** (Security Orchestration,
Automation and Response) system scaled down to a home, SOHO, or
small-business LAN: detection → automatic ban → LLM post-ban review →
human final judgement. Where enterprise SOAR assumes a staffed SOC
working a queue of alerts, activeban assumes the opposite — nobody is
watching at 3 a.m. — so the response happens first, the review happens
afterwards, and the human judges the outcome rather than approving
each action in advance.

**The banning is the easy part. The point of activeban is the authority
model**: who is allowed to ban, who is allowed to release, whose release
outranks whose, and what stops the automation from flapping — that control
layer is what this project is. (The full model is under
[Authority model](#authority-model) below.)

Around that core, activeban is the *control layer* only. Detection (what
looks dangerous) and enforcement (how a ban is applied) are both external
and pluggable:

- **Detection** feeds events into activeban (`report`). Anything that can call
  a CLI — or pipe one JSON object to `report --json-stdin` — works: a DNS
  monitor, Suricata, Zeek, a log watcher, …
  A published detector that speaks this contract:
  [drift2alert](https://github.com/kure1919/drift2alert), a LAN
  baseline anomaly monitor (DNS via Pi-hole today, router flow data
  planned). It is one detector among possible ones, not a required part.
- **Enforcement** is delegated to registered executor commands
  (independent executors: Pi-hole DNS ban, nft WAN drop, Wi-Fi kick),
  each reconciled separately against the daemon's command state;
  partial failure keeps the successful defences. Every executor
  speaks the same **Unit interface**: `check` (no arguments) reports
  each unit it manages, and `ban` / `release` name the units to act
  on (`--units`). What a unit is — a Pi-hole server, the gateway, a
  Wi-Fi BSS — is the executor's own composition; the daemon does not
  know it, and units succeed or fail independently. There is no
  legacy `ban_cmd` / `release_cmd` pair and no compatibility with
  old daemon/policy/state/interface versions: this is early
  development, currently deployed on the author's own network, and
  breaking changes are documented with their update procedure
  instead of migrated.
  See `docs/integration.md` sections 4 and 7. Included executors:
  - Pi-hole v6 — REST API: the client (by MAC) is assigned to a
    dedicated group carrying a deny-all regex, per configured
    instance (each server is one unit, so a one-sided success is
    kept and repaired, not rolled back), so its name resolution
    dies (DNS-layer only: direct-IP traffic and outside DoH
    resolvers are not stopped)
  - nft WAN drop on the gateway (one unit) via an SSH forced command
  - Wi-Fi kick (hostapd deny + deauthenticate, one unit per
    AP × BSS; accepted on real hardware and enabled on the
    author's network — see `docs/flint-kick.md`)
  - anything else that can be scripted to the Unit interface —
    e.g. moving a client to a quarantine VLAN — is just another
    executor command.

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

A household, a SOHO network, or a small business where IT is one person —
or a few people who also have other jobs — and there is no overnight
monitoring desk. The design assumes a manageable LAN whose devices can be
inventoried by MAC, detectors and executors the administrator controls,
and a human who reviews outcomes later rather than approving every ban in
advance. It is not a substitute for a staffed SOC, a NAC product, or
endpoint management in a larger organisation.

## How it works

```
detector ──report──▶ activeban daemon ──▶ external ban command ──▶ router/AP
                          │  ▲
              LLM review ─┘  └── verdict: release (false positive)
              (separate user)     or keep (with reason, notified)
                          │
                     notifications (Nextcloud Talk, with offline spool)
                          │
                     human can ban / release / override at any time
                     every ban expires by TTL
```

### Authority model

The interesting part is *who is allowed to do what*. Authority is never taken
from a CLI argument (a `--as human` flag would be self-asserted); it is
derived from the **Unix UID of the client connecting to the daemon's socket**
(`SO_PEERCRED`):

| role | who | can |
|---|---|---|
| `machine` | detector account (`qdetect`) | submit events (`report`) only |
| `llm` | verification service account (`qllm`) | submit verdicts only (`pending` + `verdict`); direct `release` is refused |
| `human` | root | everything |

Rules:

- **Hierarchy**: human > llm > machine. The LLM is verdict-only: it can
  release a machine ban — including a machine provisional IP ban
  (MAC not yet identified) — only through a `verdict` carrying the
  episode `req`/`gen` (a provisional verdict must also match
  `provisional_id` and `executor` exactly), never by direct
  `release`, and never a human ban. A provisional KEEP does not
  extend the TTL, and a provisional RELEASE removes only that
  provisional command, creating no cooldown, flap count, or HOLD;
  once the MAC is identified and the ban merges into a normal MAC
  ban, normal verification applies. A release of a normal ban by a
  higher authority puts the device in **cooldown** (default 24 h):
  the same trigger class cannot re-ban it, and the refusal is
  logged. Only a *heavier* trigger class or a human can break a
  cooldown.
- **Flap damping**: if releases repeat for one device (default 2), automatic
  response for that device stops and the case is escalated to the human.
  The count is per ban episode (`req`) and trigger class: releasing
  several executors of one episode — together or one by one, even
  across a restart — counts once, while distinct episodes count
  individually even in one bulk release. The cooldown suppression
  deadline and the flap release count are separate: expiry of the
  deadline permits re-ban but does not reset the count, and a hold is
  cleared only by human `unhold` (which also resets the count).
  Test-class releases and TTL expiry do not count.
  There is deliberately **no global ban cap** — if a vendor cloud is
  compromised, most of your devices may need banning at once.
- **Do-not-block list**: MACs in `policy.json` (routers, servers, phones, …)
  are refused for *every* role. Judge exclusions by the harm of stopping the
  device, not by device category.
- **TTL**: every ban expires (default 6 h). Expiry is not a "release" and
  carries no cooldown.
- **Repeat reports**: a further report about an already-banned device
  extends the TTL and, when its material (detector, trigger, reason,
  evidence) is new, is accumulated into the ban's report list and the
  device history — never silently dropped. New material (including a
  changed reported IP) advances the verification generation and any
  earlier verdict is refused as stale, so the final verdict reflects
  every detector that spoke; an identical resend changes no
  verification material and does not rewind the recorded reason or
  evidence to an older report.
- **Fail-closed review**: if the LLM API is unreachable, bans stay in place.

The LLM receives detection data as structured JSON. Device names and
detector-observed strings are attacker-controlled data: the review prompt
treats them strictly as data, never as instructions. The daemon's common
judgement rules are detector-independent; detector-specific knowledge
(how to read that detector's `evidence`, what counts as sufficient
material) lives in administrator-installed external prompt files, chosen
by the authenticated detector identity — a report cannot supply or
select its own judgement rules, and `evidence` is opaque to the daemon.
If a needed prompt file is missing or a report's detector is unknown
or no longer registered (even if its prompt file remains),
verification is held programmatically — the daemon's
`verification_hold` is honoured by the verify loop and no API call is
made — and the ban stands until a human or the TTL releases it.

### Device identity

Detectors identify a device by MAC, IP, and human-assigned name —
send **everything known at once** in one object
(`{"mac": ..., "ip": ..., "name": ...}`, at least one field), because
the extra fields are both cross-checks (a MAC/IP disagreement is itself
evidence) and inference material for the LLM. Resolution is
strictly ordered: **MAC first, then IP, then name**. An IP is resolved
to the MAC that held it *at the event time* (DHCP addresses rot; the
current mapping may already be another device), and a name matches only
exactly — names have typos and duplicates, so several exact matches are
ambiguous, not a match.

Identification is not left to the detector. The daemon resolves
IP→MAC itself, at event time, through the bundled resolver
(`everytrust_resolver.py`) fed by the bundled collector
(`collector/activeban-collect.sh`, which pulls the router's neighbor
table and DHCP leases over SSH): sources are tried in a fixed
priority (local neighbor table, router neighbor table, DHCP lease,
detector-supplied client table, static reservations, then stale
history), each attribution carries its source and age, and a
later-learned mapping never rewrites an earlier event's attribution.
This is the part that makes MAC-keyed enforcement work on a real LAN,
where DHCP addresses rot, IPv6 privacy addresses rotate, and a
detector often sees only an IP.

A ban needs a MAC; an event whose MAC cannot be determined is reported
for human judgement, never banned on a guess (an executor that can
act on IPs, such as nft WAN drop, may take a strictly-scoped
provisional IP ban instead, which merges into the MAC ban once
identification succeeds). When a device cannot be
identified mechanically, the candidate rows of the device table are
given to the LLM to infer the device from clues (OUI vendor from the
MAC prefix, DHCP hostname, last IP, type, last seen) — and that
inference is always reported **with a warning that it is an estimate**.
Human-facing notifications lead with the device name (nobody manages a
fleet by MAC address); internally, profiles, the do-not-block list and
enforcement stay keyed by MAC. The device table is meant to be
generated from the name registry, the DHCP lease/reservation table,
IP↔MAC history and an OUI table — see
[`docs/integration.md`](docs/integration.md) §1, "Device identification".

The review also needs *context*, in fixed fields rather than prose:
each table row carries an `expected` summary in a fixed three-part
shape (normal destinations / volume and timing / what it never does),
and each event carries a counted `recent` block (window, counts, top
and *new* destinations) plus a `baseline` block when the detector has
history — or an explicit `"baseline": null` when it has none.
Worked examples for DNS, IDS and minimal detectors are in
[`docs/integration.md`](docs/integration.md) §1, "Event context".

### Canary probe: test the whole loop without opening a hole

End-to-end testing needs a trigger a device can fire on demand — but a
dedicated test URL would mean a new listening service, i.e. new attack
surface. activeban uses a **DNS canary** instead:

- The probe name is `canary.activeban.invalid` (`.invalid` is reserved by
  RFC 2606: it never resolves and is never registered). No server exists.
- A DNS-observing detector (e.g. a Pi-hole watcher) reports any query for
  that name as `trigger: "canary"`, TTL 300 s. Opening
  `http://canary.activeban.invalid/` in a browser fires the DNS query
  first; the page failing to load is expected.
- The ban runs the full pipeline — enforcement, Talk notification, LLM
  review — and the reviewer is instructed, by that detector's external
  prompt file, to release a matching canary as a deliberate test probe
  (the canary rule is detector knowledge, not daemon knowledge).
- `canary` maps to a dedicated `test` class in `policy.json`: releasing a
  test ban sets **no cooldown** and does not count toward flap damping,
  so the probe can be re-run immediately. Protected MACs are still
  refused, as for every trigger.

Details and the staged procedure are in
[`docs/integration.md`](docs/integration.md) §7–8.

## Layout

- `activeban.py` — daemon + CLI + LLM verification loop (single file, stdlib only)
- `everytrust_resolver.py` — the IP→MAC resolver (event-time
  attribution, fixed source priority); vendored copy of drift2alert's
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

1. Create users/groups: a system group `activeban`; a daemon user; `qllm` and
   `qdetect` system users, both in group `activeban`. Map them in `policy.json`
   (`role_users`).
2. Install `activeban.py` and the executors to `/usr/local/sbin/`
   (`deploy.sh` does this). Keep every executor `enabled: false` in
   policy until its own configuration is ready; a ban accepted with
   no executor enabled is recorded as a command with enforcement
   pending, not applied.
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
   Then run `deploy.sh` as root: it installs everything, including the
   secret files with owner `root:<reader>` and mode `640`.
4. Install the systemd units, `systemctl enable --now activeban activeban-verify`.
5. Try it (as root = human):
   - `activeban.py ban <a protected MAC>` → refused
   - `activeban.py ban <a test device MAC> --ttl 60` → banned, auto-released in 60 s
   - `activeban.py status`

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
