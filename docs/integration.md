# activeban integration guide

This document is the implementation contract for connecting three things to
activeban:

1. a **detector**, which submits an event;
2. an **executor command**, which applies and removes bans per unit;
3. a detector on **another host**, which reaches activeban through SSH.

The design rationale is in [`design.md`](design.md). This guide is about the
exact interfaces an implementer needs.

## Integration map

```text
same host:
  detector process (qdetect)
      │  activeban.py report ...
      ▼
  CLI ── Unix socket / SO_PEERCRED ──▶ activeban daemon
                                           │
                                           ├─▶ executor commands (Unit interface)
                                           ├─▶ Nextcloud Talk API (HTTPS)
                                           └─▶ state + append-only log

another host:
  detector ── SSH forced command ──▶ activeban-report-ssh (qdetect)
                                           │
                                           └─▶ same CLI and Unix socket

verification:
  activeban-verify (qllm) ── Unix socket ──▶ daemon
      └──▶ configured LLM API (HTTPS)
```

activeban deliberately has **no TCP listener**. Remote detectors do not
connect to the daemon socket over the network.

---

## 1. Detector integration (same host)

### Supported interface

Use the `activeban.py` CLI on the activeban host. The CLI connects to the
daemon's Unix socket; the daemon determines the caller's role from the CLI
process's UID (`SO_PEERCRED`). A request does **not** carry a role field.

For machine detection, the CLI process must run as the account mapped to
`machine` in `policy.json` (`qdetect` in the example policy).

> Do not run a detector as root and expect it to be treated as a machine
> event. Root is the human role, so its bans become human bans and the LLM
> cannot release them. An unmapped account is rejected as an unknown caller.

The detector account must also be able to connect to the socket: the socket
is mode `0660`, owned by the daemon user and the group named by
`socket_group` in the policy (`activeban` by default).

### CLI form

```sh
activeban.py report AA:BB:CC:DD:EE:FF \
  --ip 192.168.1.50 \
  --trigger behavior \
  --reason "unusual outbound burst" \
  --ttl 21600 \
  --evidence '{"queries": 1200, "window_seconds": 300}'
```

| Item | Meaning |
|---|---|
| positional `MAC` | Required. Colon-separated MAC; case-insensitive on input and normalized to uppercase. |
| `--ip` | Optional but strongly recommended: the IP observed for that MAC at detection time. |
| `--trigger` | Optional event name; default `behavior`. Define its class in `trigger_classes` in the policy. Unknown names fall back to class `normal`. |
| `--reason` | Human-readable detection reason. It is logged and sent to the reviewer and notification channel. |
| `--ttl` | Optional ban lifetime in seconds. If omitted, `default_ttl_seconds` from the policy is used. |
| `--evidence` | Optional JSON text. By contract this should be a JSON object containing detector-specific evidence. |

### JSON-stdin form

A detector or format converter can pipe exactly one JSON object:

```sh
printf '%s\n' '{
  "mac": "AA:BB:CC:DD:EE:FF",
  "ip": "192.168.1.50",
  "trigger": "intel",
  "reason": "threat-intel match",
  "ttl": 21600,
  "evidence": {"domain": "example.org", "feed": "example-feed"}
}' | activeban.py report --json-stdin
```

Fields have the same names and meanings as the CLI options above. `mac` is
required; all other fields are optional. Keep the event compact: the local
socket request is read as one message of at most 65,536 bytes.

### Event semantics

- Send the **MAC observed at detection time**, not only an IP address. If
  DHCP later gives the IP to another device, the MAC is still the identity
  activeban enforces.
- `report` asks for an immediate machine ban. It is not a passive alert API.
- A report for a MAC in `do_not_block` is refused for every role.
- A report for a device in a higher-or-equal-class cooldown, or under a
  human hold, is refused and logged.
- Reporting an already-banned MAC extends its daemon-side expiry to at
  least `now + ttl`; it does not call the ban command again. If the
  enforcement layer has its own independent expiry, account for that in the
  enforcement implementation.
- A detector should submit an event once. It should not retry blindly after
  an ambiguous transport failure without checking `activeban.py status` or
  the daemon log, because a retry can extend a ban.

### Device identification

A detector may know a device by its MAC, by its IP, or by a
human-assigned name — and for LLM inference it is best to send
**everything known at once**, not one chosen identifier. Send a
`device` object with any subset of the three fields (at least one is
required):

```json
{"device": {"mac": "AA:BB:CC:DD:EE:FF", "ip": "192.168.1.50", "name": "Living room bulb"}}
```

Enforcement identity is resolved **MAC first, then IP**. An explicit
MAC always wins; the reported IP and name are kept as evidence and
review material. There is no automatic MAC/IP disagreement check or
warning — a detector that can cross-check should say so in its
evidence.

1. **MAC** — exact match (normalized to uppercase). Always wins.
2. **IP only** — the daemon resolves the current owner from the
   latest valid collector data at acceptance time (router neighbor
   table, then DHCP lease, then static reservations). This is
   current attribution, not event-time history: a detector that
   needs attribution as of an earlier observation must identify the
   MAC then and send it. The one exception to "no MAC, no ban" is a
   strictly-scoped provisional IP ban where an executor supports it
   (section 7b).
3. **Name** — never decides the enforcement MAC. It is profile
   material for the LLM review only.

Keep two kinds of identification separate:

- **Enforcement identity**: a ban can only be applied to a MAC. An event
  whose MAC cannot be determined must not be banned on a guessed MAC;
  report it as a notification for human judgement instead.
- **Profile identity** (context for the LLM review): if the enforcement
  MAC is known but no device profile matches, or resolution above was
  ambiguous, pass the candidate rows of the device table to the LLM and
  let it infer the device from the clues available — the OUI vendor
  implied by the MAC prefix, the DHCP hostname, the last IP, the device
  type, the last-seen time, name similarity. An inferred identity is an
  **estimate, not a fact**: notifications and logs must carry a warning
  (for example `identity: inferred, unverified`), the review reason must
  state the basis of the inference, and an inferred profile's "normal
  behaviour" summary is weak evidence — a mismatch against it alone is
  not a reason to keep a ban.

Human-facing output (notifications, status displays) leads with the
device **name** and shows MAC/IP secondarily: people cannot manage a
fleet by MAC address. Internally nothing changes — profiles,
`do_not_block`, cooldowns and enforcement all stay keyed by MAC.

The device table itself is meant to be generated, not hand-maintained
row by row: human-assigned names (authoritative), the operator's device
classification, the router's DHCP reservation/lease table (a useful
MAC↔IP↔hostname clue source, but stale, mistyped and duplicated entries
do occur — a clue, not the truth), IP↔MAC history, and an OUI vendor
table for the MAC prefix.

### Event context: the device table, "normal", and "just now"

The LLM review can only compare. It needs three things, and none of
them works as free prose — an open-ended "describe the behaviour"
field leaves every detector implementer guessing what to write. Use
the fixed fields below and copy the closest worked example.

**1. The device table ("who is this, normally").** One row per device,
keyed by MAC, generated as described above. The free-text field is
`expected`, and it has a fixed three-part shape — (a) normal
destinations, (b) volume and timing, (c) what it never does:

```json
{"mac": "30:30:F9:00:00:01", "name": "Living room bulb", "type": "bulb",
 "vendor": "SwitchBot",
 "expected": "Destinations: vendor cloud (AWS) and NTP only. Volume: a few dozen queries/day, periodic traffic at night too. Never: connects to other LAN devices, long tunnel-like DNS names."}
{"mac": "84:FC:E6:00:00:02", "name": "Entrance hub", "type": "hub",
 "vendor": "SwitchBot",
 "expected": "Destinations: vendor cloud, NTP. Volume: a few hundred queries/day including BLE relay traffic for child devices. Never: LAN scans, direct uploads to unknown hosts."}
{"mac": "10:2C:B1:00:00:03", "name": "Camera base station", "type": "camera",
 "vendor": "Eufy",
 "expected": "Destinations: vendor cloud (video upload, also at night), NTP. Volume: bursty, large uploads on motion events. Never: connects to other LAN devices."}
```

**2. `recent` ("what just happened") — fixed fields, counted, not
narrated.** Put it in `evidence`:

| Field | Meaning |
|---|---|
| `window_seconds` | The observation window the counts cover. |
| `counts` | Per-kind counts (queries, NX responses, connections, alerts…). |
| `top_peers` | Top destinations (domains and/or IPs), at most 10, with counts. |
| `new_peers` | Destinations **not** in the device's baseline. This is the field the review mostly judges by. |
| `first_seen_peer_at` | When the newest destination was first seen, if known. |

**3. `baseline` ("what is usual for this device")** — only a detector
with history can compute this (a DNS monitor can; most others cannot).
If you have none, send `"baseline": null` and say why in `reason`:
an explicit "none" is not the same as a missing field, and the review
treats insufficient context conservatively.

Worked examples — copy the closest one and replace the numbers:

DNS detector (with baseline):

```json
{"device": {"mac": "30:30:F9:00:00:01", "ip": "192.168.1.151", "name": "Living room bulb"},
 "trigger": "behavior", "reason": "NX burst far above baseline",
 "evidence": {
   "recent": {"window_seconds": 1800, "counts": {"queries": 4120, "nx": 3980},
     "top_peers": [{"domain": "a1b2.example-dyndns.net", "count": 3900}],
     "new_peers": ["a1b2.example-dyndns.net"], "first_seen_peer_at": "2026-01-01T02:14:00+09:00"},
   "baseline": {"period_days": 30, "queries_per_day_median": 48,
     "top_domains": ["api.switch-bot.com", "pool.ntp.org"], "nx_rate": 0.01}}}
```

IDS detector (no baseline — stated explicitly):

```json
{"device": {"mac": "10:2C:B1:00:00:03", "ip": "192.168.1.60"},
 "trigger": "behavior", "reason": "IDS signature matched; this detector keeps no per-device history, baseline: none",
 "evidence": {
   "recent": {"window_seconds": 60, "counts": {"alerts": 3},
     "top_peers": [{"ip": "203.0.113.9", "port": 4444, "protocol": "tcp"}],
     "new_peers": ["203.0.113.9"]},
   "baseline": null,
   "signature": "ET MALWARE Possible C2 Heartbeat"}}
```

Minimal event (log watcher, manual-style report — the floor, not the goal):

```json
{"device": {"ip": "192.168.1.77", "name": "garage plug"},
 "trigger": "behavior", "reason": "repeated outbound connection attempts to a single new IP in the firewall log; no baseline available",
 "evidence": {"recent": {"window_seconds": 600, "counts": {"connections": 240},
   "top_peers": [{"ip": "198.51.100.23", "port": 8888, "protocol": "tcp"}],
   "new_peers": ["198.51.100.23"]}, "baseline": null}}
```

A `reason` string alone, with no `recent`, is treated by the review as
insufficient context: the ban stays and the case effectively waits for
a human. Numbers and destination comparisons are what a verdict can
be based on; a calm-sounding sentence is not.

### Reading the result

The CLI prints one JSON object to stdout. **Check `ok`; do not rely only on
the CLI process exit code.** A daemon refusal is a normal JSON response and
the current CLI exits `0` after printing it. A socket connection failure is
different: the CLI raises an error and exits non-zero.

Successful new ban:

```json
{"ok": true, "result": "banned", "expires_at": 1790000000, "req": "0123456789ab"}
```

Duplicate report:

```json
{"ok": true, "result": "extended", "expires_at": 1790000000}
```

Refusal:

```json
{"ok": false, "error": "protected mac (do_not_block)"}
```

Possible refusal errors include `bad mac`, `unknown caller`,
`protected mac (do_not_block)`, `held for human judgement`, and
`cooldown (<class>) until <unix-time>`.

---

## 2. Detector integration (another host)

Use SSH as a narrow, forced-command bridge. This adds no listening service
to activeban.

### Activeban-host side

1. Install the included receiver:

   ```text
   examples/activeban-report-ssh
     → /usr/local/sbin/activeban-report-ssh
   ```

2. Make it owned by root and executable.
3. Add the detector's dedicated public key to `qdetect`'s
   `authorized_keys`, with the requested SSH command ignored and replaced
   by the receiver:

   ```text
   command="/usr/local/sbin/activeban-report-ssh",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding ssh-ed25519 AAAA... detector-host
   ```

4. The `qdetect` account needs a shell that can execute the forced command
   (for example `/bin/sh`); keep the password locked and rely on the key
   restrictions above. A `nologin` shell prevents the forced command from
   running.

The receiver ignores `SSH_ORIGINAL_COMMAND`, reads one JSON event from
stdin, and executes:

```sh
/usr/bin/python3 /usr/local/sbin/activeban.py report --json-stdin
```

Because the receiver and CLI run as `qdetect`, the daemon sees the machine
role through `SO_PEERCRED`.

### Detector-host side

Send one event on stdin:

```sh
ssh -T \
  -i /path/to/detector_key \
  -o BatchMode=yes \
  -o StrictHostKeyChecking=yes \
  qdetect@activeban-host \
  < event.json
```

The response is the same JSON result described above; check `ok` on the
detector side. Protect the detector's private key as a credential that can
cause bans, even though the forced command cannot obtain a shell or release
a ban.

---

## 3. Local socket protocol (advanced)

The supported public interface is the CLI. The socket protocol below is
documented so operators and alternative local clients can understand what
the CLI does; it is not a network protocol.

| Property | Value |
|---|---|
| Transport | `AF_UNIX`, `SOCK_STREAM` |
| Default path | `/run/activeban/activeban.sock` (override: `ACTIVEBAN_SOCK`) |
| Permissions | Socket mode `0660`; group from policy `socket_group` |
| Framing | Send one UTF-8 JSON object in one write; the daemon performs one read of at most 65,536 bytes |
| Response | One UTF-8 JSON object followed by `\n`, then the daemon closes its side after the client closes |
| Authentication | Peer UID via `SO_PEERCRED`; no role field and no bearer token |

Example request:

```json
{"cmd":"report","mac":"AA:BB:CC:DD:EE:FF","ip":"192.168.1.50","trigger":"behavior","reason":"unusual outbound burst","ttl":21600,"evidence":{}}
```

Commands implemented by the daemon are:

| `cmd` | Allowed roles | Purpose |
|---|---|---|
| `report` | intended for `machine` | Submit a detection event for immediate ban. |
| `ban` | `human` | Manual ban. |
| `release` | `human` | Release a ban. The LLM is verdict-only and cannot release directly (IPC contract change, R34). |
| `verdict` | `llm` | Submit the post-ban LLM verdict (normal or machine provisional ban). |
| `pending` | `llm`, `human` | List machine bans awaiting verification, including machine provisional IP bans. |
| `status` | any recognized role | Return bans, cooldowns, and holds. |
| `unhold` | `human` | Clear a hold and cooldowns for a MAC. |
| `reverify` | `human` | Return a judged machine ban to `pending` so the verify loop judges it again (e.g. after a prompt or profile fix). |

Including `"role":"human"` in a request has no effect. Authority comes only
from the connecting process's UID.

---

## 4. Executor command contract (Unit interface)

Every executor speaks the same Unit interface. There is no legacy
`ban_cmd` / `release_cmd` pair, no interface-selection key, and no
compatibility with old daemon/policy/state/interface versions:
unknown policy keys (including `ban_cmd`, `release_cmd`,
`legacy_executor`, `interface`, `units`) are a startup error, and a
state file whose schema is not the current version (3) fails to
start. Breaking changes are documented with their update procedure
(section 7b) instead of migrated.

### Configuration

Executors are registered in `policy.json` (section 7b):

```json
{
  "executors": {
    "pihole":     {"enabled": true,  "command": "/usr/local/sbin/activeban-pihole",
                   "release_unowned": true},
    "nft-wan":    {"enabled": false, "target_type": "ip",
                   "command": "/usr/local/sbin/activeban-ip",
                   "release_unowned": true},
    "flint-kick": {"enabled": false, "command": "/usr/local/sbin/activeban-flint",
                   "target_type": "mac", "timeout_seconds": 60,
                   "release_unowned": false,
                   "refresh_ban_on_reconcile": true}
  }
}
```

`command` is an executable path, not a shell command line; the daemon
never invokes a shell. The unit composition is **not** in policy:
the executor is the source of truth for which units it manages, and
the daemon does not know what a unit is. Shipped unit assignments:
Pi-hole — one unit per configured server (unit id is the stable
instance name, separated from the URL); nft-wan — one unit (the
gateway); flint-kick — one unit per AP × BSS (unit id
`"<ap-name>/<bss>"`).

`release_unowned` (boolean, default `false`) decides whether an
observed ban with no self-applied record is released when no desired
ban exists for it. With `true`, such unowned bans are release
targets — including bans that already existed before daemon startup
and bans left behind when a ban response was lost. Only set it
`true` when the executor's `check` reports exclusively an
enforcement area dedicated to activeban (the shipped setting is
`true` for Pi-hole and nft-wan, `false` for flint-kick). Joint
management of one enforcement area by multiple controllers is not
supported. With `false`, an unowned ban is left alone; if the
executor has no physical TTL, a ban whose result was unknown can
then remain indefinitely. Observing an unowned ban never creates an
applied record, and no history of unknown results is kept.

`refresh_ban_on_reconcile` (boolean, default `false`) makes the
daemon re-execute a self-applied ban on every reconcile cycle even
when desired, observed and applied already agree, passing the
remaining logical TTL through the existing ban path (desired is
revalidated immediately before execution, so a human release or
logical-TTL expiry still wins). Unowned bans are never refreshed
or adopted, and a unit whose check is unknown is not operated on.
This exists for executors whose physical ban lifetime is shorter
than the logical TTL: the executor caps each physical ban and the
existing reconcile cycle keeps extending it, with no new timer, no
physical-expiry record and no scheduler in the daemon, which does
not know the physical cap or refresh interval. The shipped setting
is `true` for flint-kick only: hostapd on the bench hardware
(OpenWrt 25.12.6, wpad-mbedtls 2025.08.26) wraps `ban_time`
multiplication at 32 bits, so the flint executor must cap the
final physical TTL, grace included, at 1,800 seconds
(`min(remaining logical TTL + grace, 1800)`), extend an existing
ban by re-banning without an intervening release, and omit
`expires_at` from check targets (the physical expiry is not the
logical expiry). That extension behaviour was verified on both APs
of the reference deployment on 2026-12-16, together with the
32-bit `ban_time` wrap. The executor and its AP-side agent are
accepted and enabled on the reference deployment (2026-12-19, 11
units); sysupgrade survival is the one unverified item there. A new
deployment must still pass its own acceptance gates before enabling
— keep flint-kick registered `enabled: false` until they pass. See
[`flint-kick.md`](flint-kick.md) for the deployment and acceptance
procedure. If a refresh cannot run before
the physical expiry — communication failure, daemon stopped — a
gap in enforcement can occur; uninterrupted enforcement is not
guaranteed. Keep the reconcile interval plus executor timeouts
well below the executor's physical cap.

### Invocation

The daemon runs the command as its own service user (`quarantine` in
the included systemd unit), captures stdout and stderr, and applies
the executor's timeout (`timeout_seconds`, per-executor over common
over the 30-second default). The default exceeds the shipped
executors' internal budgets (Pi-hole 24 s, nft-wan SSH 25 s) so
partial-success results are reported instead of being cut off by
the daemon (R91); a shorter configured timeout loses that.

```text
<command> check
<command> ban     <mac|ip> <target> <ttl_seconds> --units '["<unit>",...]'
<command> release <mac|ip> <target>               --units '["<unit>",...]'
```

- `check` takes no arguments and reports **every unit the executor
  manages**, including units it currently cannot observe
  (`success: false`). A unit missing from the response is unknown to
  the daemon; if the daemon holds applied records for it, they are
  kept, not deleted.
- `ban` / `release` act only on the named units. An unknown or
  deliberately stopped unit fails as that unit only
  (`success: false`); the other named units still run. Units are
  independent: partial success is kept and recorded per unit, never
  rolled back.
- `ttl_seconds` is the remaining logical ban lifetime. Re-banning
  with a new TTL updates the expiry through the same call.
- `release` of a target confirmed absent on a unit succeeds without
  physical action.
- A target type the executor does not handle is a whole-command
  `not_applicable` (rc 3, no per-unit results, nothing recorded);
  `target_type` routing means this does not normally occur.

### Response and exit status

The last stdout line is machine-readable JSON; stderr is diagnostics
only.

```json
{"status":"partial","op":"ban","target_type":"mac","target":"aa:bb:cc:dd:ee:01",
 "results":[{"unit":"<unit-a>","success":true},
            {"unit":"<unit-b>","success":false}]}
{"status":"unknown","op":"check",
 "units":[{"unit":"<unit-a>","success":true,
           "targets":[{"type":"mac","value":"aa:bb:cc:dd:ee:01"}]},
          {"unit":"<unit-b>","success":false}]}
```

| rc | status | Meaning |
|---:|---|---|
| 0 | `ok` | Every named unit succeeded / every managed unit observed, no configuration anomaly |
| 1 | `partial` / `failed` | Some or all named units could not be confirmed |
| 3 | `not_applicable` | Target type not handled by this executor |
| 4 | `unknown` | Observation impossible (failed unit or configuration anomaly in `check`), or result unknown |

Per-unit `success` is a boolean only. `ban` success means this call
applied the ban on that unit — discovering a pre-existing ban is not
success. In `check`, `success: true` with an empty `targets` list is
the only confirmed-empty observation; a failed unit carries no
`targets` key, and an overall `unknown` is never upgraded to `ok`
from individual unit successes. Managing zero units is a
configuration anomaly: report `check` as overall `unknown`, never
`ok` with empty units.

### Implementation requirements

An executor must:

- be executable by the daemon user, finish within its timeout, and
  never wait for interactive input;
- use absolute paths and not depend on the current working directory
  or a login shell environment;
- be idempotent per unit in both directions;
- validate its arguments strictly (argument count and order,
  `--units` JSON, target and TTL form) and refuse empty, duplicated,
  or malformed unit lists without acting on everything by default;
- guarantee its own configuration completeness: a configuration it
  cannot load, or an anomaly such as an unregistered unit appearing,
  is reported as overall `unknown` in `check` (known units'
  observations are kept), never silently dropped;
- keep router/AP credentials outside `policy.json` and preferably
  outside the command body.

Executor-specific configuration lives in:

```text
/etc/activeban/fw-target.conf
```

for example the Pi-hole instances (`PIHOLE_*`; see
`examples/pihole.example.conf` and the script header) and the
flint-kick APs/units/keys (`FLINT_*`; see
`examples/flint.example.conf` and [`flint-kick.md`](flint-kick.md)).
The Pi-hole
executor only *parses* this file for its `PIHOLE_*` keys; it never
executes it. Because `PIHOLE_PASSWORD` is a credential, keep
`fw-target.conf` owned by root and readable only by the daemon user
(mode `640`) once the Pi-hole executor is in use.

Pi-hole instance URLs are validated at configuration load: `http` or
`https` (the existing contract; `http` sends the password in
cleartext), a valid hostname or IP literal, no userinfo, query, or
fragment. An invalid URL is a configuration error — nothing executes
and no credential is sent to any instance. Redirects are never
followed (a `Location` would bypass that validation and could carry
the password or session id to another host, or downgrade `https` to
`http`): configure the final instance URL, and a 3xx reply fails
that unit like any other request failure. For `https`, TLS
verification is on by default against the OS standard trust store.
Exactly one verification choice applies: the OS store (default, or
spelled `PIHOLE_TLS_VERIFY="system"`), a named CA file
(`PIHOLE_CACERT`, which replaces the OS store), or the explicit
opt-out `PIHOLE_TLS_VERIFY="off"` (unverified; a `WARNING` is printed
on every run). Combining `PIHOLE_TLS_VERIFY` with `PIHOLE_CACERT`, or
any other value, is a configuration error, as is an unreadable CA
file when an `https` instance is configured. There is no automatic fallback: a certificate that fails
verification fails that unit and the password is not sent.
**Upgrade impact:** Pi-hole's built-in certificate is self-signed for
`pi.hole`, so an existing `https://<IP>:8443` setup with no
`PIHOLE_CACERT` — previously encrypted but unverified — now fails
verification until the operator either sets `PIHOLE_CACERT` to the
issuing CA *and* uses a URL host the certificate is valid for (a name
resolving to the instance, or a certificate with an IP SAN),
installs a publicly trusted certificate, or explicitly sets
`PIHOLE_TLS_VERIFY="off"` to restore the old unverified behaviour.
Existing `PIHOLE_CACERT` and `http` setups are unchanged.

### Included executors

| Executor | Units | Behaviour | TTL / persistence notes |
|---|---|---|---|
| `fw.d/activeban-pihole` | one per configured Pi-hole server (unit id = stable instance name from `PIHOLE_INSTANCES`, separated from the URL) | Assigns the client, keyed by MAC, exclusively to a dedicated group whose only list entry is a deny-all regex (`.*`); release removes the assignment (deleting the client entry when the ban group was its only group). Success is judged by re-reading the client entry and verifying the blocking mechanism (ban group enabled, deny-all regex present/enabled/assigned to exactly that group) on that server; `check` reports `effective: false` when the mechanism is broken so reconcile re-bans to repair it. A one-sided success is kept as that unit's applied record and the other unit is repaired by reconcile — there is no cross-unit rollback. | The group and regex entry persist on each Pi-hole; membership is daemon-driven via release/TTL. DNS-layer only: it stops name resolution for devices that use Pi-hole, not direct-IP traffic or DNS-over-HTTPS to an outside resolver. The executor owns the Pi-hole client entry of any MAC it bans. |
| `fw.d/activeban-ip` (nft-wan) | one (the gateway) | nft forward drop on the gateway via an SSH forced command, with CIDR/protected-IP guards. | Passes TTL to nft as an element timeout (daemon TTL + grace) as well. **Not yet verified on real hardware**; bench it (offload, fw4 priority, NAT matching) and use `ACTIVEBAN_DRY_RUN=1` first. See the script header. |
| `fw.d/activeban-flint` (flint-kick) + `fw.d/flint-kick-agent.sh` (on each AP) | one per AP × BSS (unit id `"<ap-name>/<bss>"`) | hostapd deny + deauthenticate via ubus `del_client` / `list_bans`, reached over SSH with a per-AP key pinned to a per-AP `known_hosts`, executing only the root-owned agent as a forced command. Accepted and enabled on the reference deployment (2026-12-19); a new deployment keeps it registered `enabled: false` until its own gates in [`flint-kick.md`](flint-kick.md) pass. | Bench-verified 2026-12-16 on both APs: hostapd `ban_time` wraps at 32 bits, and re-banning without an intervening release extends the existing ban. The executor therefore caps the final physical TTL (grace included) at 1,800 s and relies on `refresh_ban_on_reconcile: true` (60 s reconcile) to extend it every cycle. A refresh missed past the physical expiry leaves an enforcement gap. `release_unowned: false`: externally applied hostapd bans are neither adopted nor released. |

---

## 5. Configuration reference

### `policy.json`

| Key | Meaning |
|---|---|
| `do_not_block` | MAC addresses refused for every role. |
| `cooldown_hours` | Cooldown after an LLM or human release. |
| `default_ttl_seconds` | Ban lifetime when an event/manual ban does not supply one. |
| `min_ttl_seconds`, `max_ttl_seconds` | Clamp applied to every supplied TTL (defaults 60 and 604800). A detector cannot create a near-zero or effectively permanent ban. |
| `flap_threshold` | Number of releases after which a device is held for human judgement. |
| `executors` | Executor registry: per executor `enabled`, `command` (absolute path), `target_type`, `target_all`, `include`, `exclude`, `timeout_seconds`, `release_unowned` and `refresh_ban_on_reconcile` (booleans, default `false`; see section 4). Unit composition is not configured here; the executor owns it (section 4/7). Old `ban_cmd` / `release_cmd` keys are rejected. |
| `role_users` | Map of local usernames to `machine` or `llm`. Root is always `human`. |
| `detectors` | Map of local usernames to detector IDs, e.g. `{"qdetect": "drift2alert"}`. The daemon stamps each report with the detector ID of the authenticated UID (`SO_PEERCRED`); a `detector_id` field in the report body is ignored. Registration alone grants no role — `machine` still comes only from `role_users`. Different detectors that need different judgement rules need different UIDs. An unregistered machine can still ban, but LLM auto-release is held. |
| `reconcile_interval_seconds` | Period of the Reconcile thread's overall reconciliation (default 60). Command saves also wake it early; the period is not replaced by the wake. |
| `tick_interval_seconds` | Period of the Tick thread's TTL/cooldown/merge/revocation sweep (default 5). |
| `ident_interval_seconds` | Period at which Tick force-refreshes the identification snapshot (default 300, matching the collector period; file changes are also picked up by mtime). |
| `socket_group` | Group allowed to connect to the Unix socket. |
| `trigger_classes` | Map of detector trigger names to severity classes: `test` (canary only), `normal`, `high`, or `manual`. |
| `lang` | Language of human-facing notification texts, and of the `reason` field the LLM returns: `"ja"` or `"en"` (default `"en"`; may also be set in `llm.json`). The review prompt itself is maintained in English only — the configured language is passed to the LLM as the output language for `reason`, instead of translating the instructions. Machine-readable log events and keys stay English either way. |

### Notification and LLM files

`nextcloud.json`:

```json
{"base_url": "https://nextcloud.example", "user": "...", "password": "...", "token": "talk-room-token"}
```

Example files are included under `examples/` (`policy.example.json`,
`nextcloud.example.json`, `llm.example.json`, `openai.key.example`). Copy each to its real name in the repository root, fill it
in, and run `deploy.sh`: real filenames are listed in `.gitignore`, and
the deploy script installs the secret files to `/etc/activeban/` with
owner `root:<reader>` and mode `640` (`nextcloud.json` is read by the
daemon user, the other two by the verification user).

If this file is absent, Talk notification is disabled. If delivery fails,
messages are appended to the spool (`/var/lib/activeban/spool.jsonl` by
default) and retried on a later notification/flush. `base_url` is
validated when the configuration is loaded: it must be an `https` URL
(the Talk contract is HTTPS only; `http` is rejected) with a valid
hostname or IP literal, and must not contain userinfo, a query, or a
fragment (a path prefix for a subdirectory install is fine). An
invalid `base_url` — or any other malformed field — is a configuration
error: the daemon logs `talk_config_error`, sends no credential
anywhere, and notifications spool until the file is fixed and the
daemon restarted. TLS is verified against the OS trust store.
Redirects are never followed (a `Location` would bypass the URL
validation and could carry the Basic credential to another host or
downgrade to `http`): configure the final `base_url`; a 3xx reply
is a delivery failure and the notification spools as usual.

`llm.json`:

```json
{"api_key_file": "/etc/activeban/openai.key", "model": "gpt-6-luna",
 "reasoning_effort": "low",
 "detector_prompts": {"drift2alert": "/etc/activeban/detector-prompts/drift2alert.txt"}}
```

The verification service reads the API key from `api_key_file`, polls the
daemon for pending machine bans, and sends its verdict through the socket.
If the LLM call fails, the ban remains in place. Optional keys: `reasoning_effort`
(`none`/`low`/`medium`/`high`, passed through to the API when set;
reasoning models otherwise default to medium effort per verdict),
`lang` (overrides the policy language), `profiles_file` (path to the
device profiles file, below). `detector_prompts` maps detector IDs (the
values of policy `detectors`) to external prompt files holding that
detector's judgement rules; see section 8. Without a readable prompt
file for every detector in an episode, verification is held and the ban
stands — configure this before relying on LLM auto-release.

`device_profiles.json`:

The device table the review compares against (see "Event context"
above). Place the real file next to `deploy.sh` (it is listed in
`.gitignore` — it contains the deployment's device inventory) and the deploy
script installs it to `/etc/activeban/` for the verification user.
Build a skeleton from an existing MAC→name registry with
`examples/make_device_profiles.py`, then fill in `expected` by hand.
Format: an object keyed by MAC (a list of row objects also works):

```json
{"AA:BB:CC:DD:EE:FF": {"name": "...", "type": "bulb", "vendor": "...",
  "ip": "192.168.1.50", "expected": "Destinations: ... Volume: ... Never: ...",
  "notes": "..."}}
```

For each pending ban the verification loop resolves the profile in
this order — MAC exact match, then registered `ip` match, then
registered `name` normalized exact match — and reports how it matched
as `identity_source`. If nothing matches, it passes up to five
candidate rows (same OUI prefix or similar name) for the LLM to infer
from; the review prompt treats inferred identity as weak evidence.
The loop also attaches the device's ban/release history (kept by the
daemon, most recent 20 events) as counts plus the last few entries.
A verdict may set `"history_based": true` when it releases on the
basis of a repeated human-release pattern; the daemon then marks the
release notification with a warning asking the human to confirm.

Reports may carry the device identifiers as one object
(`"device": {"mac": ..., "ip": ..., "name": ...}` in the JSON-stdin
form, or `--name` on the CLI). A report whose MAC cannot be
determined is **not** banned: the daemon logs `report_unresolved`,
notifies the human, and returns
`{"ok": false, "error": "identity unresolved: no mac to enforce"}`.

### Main environment variables

| Variable | Default |
|---|---|
| `ACTIVEBAN_POLICY` | `/etc/activeban/policy.json` |
| `ACTIVEBAN_STATE` | `/var/lib/activeban/state.json` |
| `ACTIVEBAN_LOG` | `/var/log/activeban.log` |
| `ACTIVEBAN_SOCK` | `/run/activeban/activeban.sock` |
| `ACTIVEBAN_NC_CONF` | `/etc/activeban/nextcloud.json` |
| `ACTIVEBAN_LLM_CONF` | `/etc/activeban/llm.json` |
| `ACTIVEBAN_SPOOL` | `/var/lib/activeban/spool.jsonl` |
| `ACTIVEBAN_PROFILES` | `/etc/activeban/device_profiles.json` |
| `ACTIVEBAN_TARGET_CONF` | `/etc/activeban/fw-target.conf` (enforcement examples) |

---

## 6. First-run checklist

Do not connect a real detector and a real router at the same time on the
first attempt. Stage it:

1. Install with every executor `enabled: false` in `policy.json`.
   In this state no ban is accepted: a non-protected target returns
   `warn_only` (`no permitted executor for this device`) and no
   command is recorded. This is a policy smoke test, not a dry run.
   `enabled: false` stops new bans only; a registered executor's
   `check` and release responsibility continue, and an executor with
   `release_unowned: true` can still release unowned bans.
2. Put one sacrificial test MAC in the normal blockable set and one router
   or server MAC in `do_not_block`.
3. Start `activeban.service`; the verify service can wait until the basic
   report path works.
4. As root, confirm a protected MAC is refused:

   ```sh
   activeban.py ban <protected-MAC>
   ```

   Check that the printed JSON has `"ok": false`.
5. Submit a test event **as `qdetect`**, not as root:

   ```sh
   sudo -u qdetect activeban.py report <test-MAC> \
     --ip <test-IP> --trigger behavior --reason "install smoke test" \
     --ttl 60
   ```

   With executors still disabled, check for `"ok": false` /
   `warn_only` and confirm `activeban.py status` shows no command.
6. Configure and enable one real executor against a test device.
   Repeat the same test and verify separately: command acceptance
   (`"ok": true`), physical effect on the router/AP itself, and
   release (TTL or root) taking physical effect.
7. Test a deliberate enforcement failure (for example, a temporarily
   wrong target host in a staging configuration). The command is
   still accepted and recorded; reconcile reports the executor
   `unknown`/unconfirmed and retries — the failure shape is
   "recorded, not yet applied", not "no ban".
8. Only then connect the production detector, preferably through the JSON
   or SSH forced-command interface above.

This sequence separates the four common failure points — account/role,
socket access, daemon policy, and router enforcement — so the first setup
does not have to debug all of them at once.

---

## 7. Canary test probe (end-to-end check without opening a hole)

A dedicated test URL served by a new listener would add attack surface just
to test the pipeline. activeban's canary needs **no server at all**: the
probe is a DNS name under the RFC 2606 `.invalid` TLD, which never
resolves and is never registered anywhere.

### The probe

```text
canary.activeban.invalid
<test-id>.canary.activeban.invalid      (optional label, e.g. a date or run id)
```

From a test device, trigger it in any way that issues a DNS query through
the network resolver — for example opening `http://canary.activeban.invalid/`
in a browser, or:

```sh
nslookup canary.activeban.invalid
```

The lookup fails (NXDOMAIN). That is expected: detection happens at the
DNS query, before any HTTP connection exists.

### Detector rule

Wherever DNS queries are already observed (for example a Pi-hole FTL
reader such as dns_watch), add one exact rule, separate from any
dangerous-signal screening:

- query name is `canary.activeban.invalid` or ends with
  `.canary.activeban.invalid`;
- submit one report with:
  - `trigger`: `"canary"`
  - `ttl`: `300` (short, so even a `keep` verdict self-heals in minutes)
  - `reason`: `"canary test probe"`
  - `evidence`: `{"canary_domain": "<full query name>", "test_id": "<first label, if any>"}`

The `canary_domain` evidence field matters: the detector's external
prompt file must instruct the reviewer to treat a probe as a deliberate
test only when the structured `trigger` set by detector code is
`canary` **and** this field matches the canary suffix (the daemon's
common rules carry no canary knowledge; see section 8). A device cannot
turn a real detection into a "test" by putting the word canary in a
reason string.

### Semantics of the `test` class

`policy.json` maps the trigger to a dedicated class:

```json
"trigger_classes": {"canary": "test", "...": "..."}
```

- A release (LLM verdict or human) of a `test`-class ban sets **no
  cooldown** and does not count toward the flap threshold, so the probe
  can be re-run immediately — a health check that locks itself out for
  24 hours after one success is not a health check. A canary report is
  likewise not refused by an existing cooldown from another class
  (a human hold still refuses it).
- Everything else is unchanged: protected MACs are still refused, the
   ban still goes through the real executor, Talk notifications
  still fire, and the LLM still performs the post-ban verification
  (for a matching canary, the detector's external prompt file
  instructs it to release).

### Procedure and limits

Prerequisites for the full loop: a detector that reports the canary
name, its prompt file deployed, the `test` trigger class in policy,
and a permitted executor for the probe device. With every executor
disabled the report returns `warn_only` and nothing is recorded —
that confirms reachability and policy only, not the loop.
1. Enable one executor for a sacrificial probe device that can issue
   a DNS query.
2. Confirm the full loop in order: DNS query → report accepted →
   Talk ban notice → LLM verdict release → Talk release notice.
3. Re-run the probe immediately and confirm it is accepted again
   (no cooldown refusal in the response JSON).
4. Verify the physical state on the router/AP itself during the ban.
5. Limits: the probe device must actually use the observed resolver —
   a client doing DNS-over-HTTPS to an outside resolver bypasses the
   DNS observation point and the probe will not fire. A device that
   cannot issue an arbitrary DNS query (most embedded appliances) cannot
   probe by itself; probe from a general-purpose device instead.

---

## 7b. Independent executors

Enforcement is delegated to independent executors, all speaking
the Unit interface of section 4. The daemon owns
**commands** — one per (MAC, executor) — as the source of truth,
persists a command before any external execution, and reconciles
each registered executor's desired target set against its actual
state. Partial failure across executors keeps the successful
defences and retries only the failures; there is no whole-set
rollback. A human ban replaces a machine ban outright (no expiry
max, no revival of the old machine ban). Release is command
deletion; re-ban suppression stays with the existing cooldown/hold
rules. Roles are enforced per operation: machine = report only,
LLM = verdict only (release/keep of machine bans, including machine
provisional IP bans; verdicts must carry the episode `req`/`gen` from
`pending`, and a provisional verdict must additionally match
`provisional_id` and `executor` exactly — see "Provisional IP bans"
below. Direct `release` by the LLM is refused, so it cannot bypass
those matches or the truncated-report / unknown-detector / human-ban
restrictions — IPC contract change, R34), human = ban/release/unhold.
Human release and TTL expiry are unaffected by the verdict holds.
Cooldown suppression (`until`) and flap release accumulation
(`count`, threshold `flap_threshold`, default 2) are separate: the
deadline expiring permits re-ban without resetting the count, a hold
is cleared only by human `unhold` (which resets the count), and
test-class releases and TTL expiry do not increment the count (R40).

### Executor registry (`policy.json`)

```json
{
  "executors": {
    "pihole":     {"enabled": true,
                   "command": "/usr/local/sbin/activeban-pihole",
                   "release_unowned": true},
    "nft-wan":    {"enabled": true, "target_type": "ip",
                   "command": "/usr/local/sbin/activeban-ip",
                   "release_unowned": true},
    "flint-kick": {"enabled": false,
                   "command": "/usr/local/sbin/activeban-flint",
                   "target_type": "mac", "timeout_seconds": 60,
                   "release_unowned": false,
                   "refresh_ban_on_reconcile": true}
  },
  "collector": {
    "neigh_path": "/var/lib/activeban/router_neigh.txt",
    "lease_path": "/var/lib/activeban/dhcp.leases",
    "freshness_seconds": 900,
    "allowed_cidrs": ["192.168.200.0/24"],
    "static_protected_ips": ["192.168.200.1"]
  }
}
```

Per executor: `enabled`, `command` (absolute path), `target_type`,
`target_all` (default **true** — an omitted value allows every
device, so a configuration mistake acts loudly rather than silently
doing nothing), `include`, `exclude` (exclude always wins),
`timeout_seconds`, `release_unowned` and
`refresh_ban_on_reconcile` (booleans, default **false**;
section 4). There is no interface-selection key and no
unit list in policy.
`do_not_block` wins over every executor. Invalid registry entries
are rejected whole; there is no partial adoption or fallback.
Disabling an executor, excluding a device, or adding it to
`do_not_block` cancels its commands and releases the physical
state; re-permitting never revives an old command.

**Retiring an executor (R93).** Do not start by deleting the registry
entry. First set `enabled: false` and keep the entry, its command,
and its related configuration in place: no new desired bans are then
accepted for it, its existing commands are cancelled, and reconcile
keeps running for the still-registered executor, releasing the
residual physical bans. Wait until that release is complete: the
self-applied records are gone and — when `release_unowned: true` —
a successful `check` also confirms that no unowned bans (observed
bans with no self-applied record) remain as release targets. A
`check` error, an `unknown` result, or a unit that cannot be
observed is **not** completion; keep the entry registered and let
reconcile retry (fixing the observation failure if needed) rather
than treating the unobserved state as empty. In `status` terms this
is: no applied entry remains for the executor and its reconcile
result is confirmed (for `release_unowned: true`, confirmation
already requires that no undesired observed bans remain). Only after
release completion is confirmed and no reconcile operation for the
executor is still in progress may the registry entry, its related
configuration, and its command be removed. With
`release_unowned: false` this procedure changes nothing about
unowned bans: they are not released, before or during retirement
(the existing contract), so any that must go need manual removal.
If an executor is deleted from the registry without this procedure,
continued release of its unowned bans is **not guaranteed** — once
its self-applied records are gone (or if it never had any), nothing
keeps it in reconciliation, and an unowned ban on an enforcement
mechanism without a physical TTL can remain indefinitely. In that
case check the enforcement state manually and release any residual
bans by hand.

**Breaking change — no compatibility.** A policy containing the old
`ban_cmd` / `release_cmd` / `legacy_executor` keys, an `interface`
key, or a unit list is rejected at startup, as is a state file whose
schema is not the current version (3). There is no migration, no
automatic restore, and no legacy executor. Update procedure: back
up `policy.json` and `state.json` before deploying; draining is
recommended (disable the executors while keeping them registered,
let reconcile release every self-applied ban — and, for
`release_unowned: true` executors, every unowned ban too, per the
retirement procedure above — confirm the applied records are empty
and no release targets remain, then switch). If you initialise
state, release existing self-applied bans first — never delete only
the release-responsibility records, or physical bans remain with nobody left to release them. To roll
back, restore the old binary, the old policy, and the backed-up
state together; never mix generations.

### Executor script contract

Section 4 is the contract: `check` with no arguments reporting every
managed unit, `ban` / `release` naming units with `--units`, per-unit
`success` booleans in `results`, exit codes 0 / 1 / 3 / 4
(`ok` / `partial`|`failed` / `not_applicable` / `unknown`).
Operations are idempotent per unit; unknown is never treated as
empty or as success; partial success is kept per unit and repaired
by reconcile, never rolled back. Shipped executors:

- `fw.d/activeban-pihole` — one unit per configured Pi-hole server
  (unit id is the stable name in `PIHOLE_INSTANCES=name=url` pairs
  in fw-target.conf, separated from the URL so an address change
  keeps the identity; the old `PIHOLE_URLS` form is rejected).
  `check` reads back the managed set
  from every server and reports it per unit; a target present on
  only some servers is simply present on those units, and reconcile
  re-bans the units where a desired target is absent and releases
  undesired ones where present. An unreachable server makes that
  unit `success: false` and the overall check `unknown`, never an
  empty set. IP targets (router DNS-only, keyed by the source IP
  Pi-hole actually sees) work only with `PIHOLE_IP_TARGETS=1` in
  fw-target.conf — enable it only when that IP is a single device's
  source; a shared source would DNS-block everything behind it. IP
  release works regardless of the flag. **Not yet verified on real
  hardware** for the IP-target path.
- `fw.d/activeban-ip` — nft-wan forward drop on the gateway (one
  unit) via an SSH forced command, with CIDR/protected-IP guards and
  nft element timeouts (daemon TTL + grace). **Not yet verified on
  real hardware**; bench it (offload, fw4 priority, NAT matching)
  and use `ACTIVEBAN_DRY_RUN=1` first. See the script header.
- `fw.d/activeban-flint` (flint-kick: hostapd deny + deauth, one
  unit per AP × BSS, unit id `"<ap-name>/<bss>"`) with its AP-side
  agent `fw.d/flint-kick-agent.sh`, reached over SSH forced command
  with per-AP keys and pinned per-AP `known_hosts`. Implemented,
  but not yet accepted on real hardware: register it
  `enabled: false` with `target_type: "mac"`,
  `timeout_seconds: 60`, `release_unowned: false`, and
  `refresh_ban_on_reconcile: true` (physical TTL capped at
  1,800 s including grace; ban extension by re-banning without
  release verified on both APs 2026-12-16 — section 4) until the
  acceptance gates in [`flint-kick.md`](flint-kick.md) pass.
  Configuration is the `FLINT_*` keys in fw-target.conf plus each
  AP's `/etc/flint-kick.conf` BSS allowlist (see
  `examples/flint.example.conf`).

Applied records are per unit and carry a copy of the executor's
`command`, `timeout_seconds`, `release_unowned`, and
`refresh_ban_on_reconcile`, so an executor
removed from the registry keeps being observed and released through
its copied command only while those records remain — including
unowned bans when the copied `release_unowned` is `true`. That
residual path is not a retirement procedure: once the self-applied
records are gone (or if there never were any), an unowned ban whose
release failed, or was never attempted, is no longer reconciled.
Retire executors by the `enabled: false` procedure above instead.
No separate persistent area is kept for retired executors.
`not_applicable` (rc 3) is a whole-command result and is never
persisted.

### Provisional IP bans and the collector

A report/ban with an IP but no MAC is enforced provisionally on
`nft-wan` only, provided the read-only collector snapshot is fresh,
the IP is inside `allowed_cidrs`, and it is not in the WAN
protection set (do-not-block devices' known IPs, non-permitted
devices' known IPs including STALE, and `static_protected_ips`).
When the collector later identifies the MAC, the provisional
command merges into the MAC command under the normal authority and
cooldown rules, keeping its absolute expiry.

A machine provisional ban is part of LLM post-ban verification
(R98, replacing the former R16 exclusion): it appears in `pending`,
distinguished from a normal MAC ban by its `provisional_id`, with
the MAC explicitly unidentified — no other device's profile or
history is guessed onto it, and insufficient material means the ban
is kept/held, as usual. The existing verification holds (truncated
reports, unknown/unregistered detector, missing detector prompt,
and the like) apply unchanged; an unidentified MAC alone is not a
reason to exclude it. The LLM answers with the same `verdict`
mechanism (KEEP / RELEASE) and still has no direct `release`
(R34). A provisional verdict is applied only when `provisional_id`,
`req`, `gen`, and `executor` all match a currently valid machine
provisional command exactly; the IP alone is never the command's
identity, and there is no fallback to a normal ban or to another
command for the same IP. Human provisional bans, expired commands,
and stale `req`/`gen` are refused, as for normal bans. KEEP only
marks the command verified: it creates no new ban and does not
extend the TTL. RELEASE deletes only that one provisional command
(desired state); the physical release is left to reconcile, and
other provisional commands or a normal MAC ban for the same IP are
untouched, so the physical block can remain if another desired ban
still covers it. Because the MAC is unidentified, a provisional
RELEASE creates no cooldown, flap count, or HOLD; a later report
may therefore ban the IP again under the usual acceptance rules.
The other recovery paths remain: TTL expiry, protection discovery
(the IP turns out to belong to a protected/non-permitted device),
and manual release. Once the collector identifies the MAC and the
command merges into a MAC command, a verdict issued against the
provisional command no longer applies; from then on the merged ban
is verified as a normal MAC ban, with the normal cooldown/flap/HOLD
rules.

Collector configuration notes: `collector.interfaces` (interface ->
CIDR list) is required for the neighbor feed; without it the
neighbor source is disabled (fail closed) and provisional bans are
refused. Every configured feed is required: if any configured feed
is missing, stale, or future-dated, the protection set is treated
as incomplete and new provisional bans stop, while identification
of known MACs still uses whichever feeds are valid. Identification
itself is shared with drift2alert via the vendored
`everytrust_resolver.py` (see its header for provenance/sync). `collector/
activeban-collect.sh` fetches the gateway neighbor table and DHCP
leases through per-feed forced-command SSH keys (separate from
enforcement keys); file mtime is the freshness contract. Success is
judged by the ssh exit status alone: a successful fetch with empty
output is a valid empty table/lease file and refreshes the mtime,
while a failed fetch keeps the previous file and its old mtime.
The feeds are independent — one failing does not stop the other
from being installed — and the script exits non-zero if any
configured feed failed. IP-target release only acts on recorded
targets, never on current attribution alone.

`deploy.sh` installs the executors above, the collector program,
and `everytrust_resolver.py` when present in the repository, all
into `/usr/local/sbin/`. Installing is not enabling: executor
enablement stays in `policy.json`, which `deploy.sh` does not edit
on its own, and scheduling the collector (keys, `COLLECT_*`
environment, timer/cron) is operator work. State files are never
touched by a re-deploy. There is no legacy pair slot.

### IPC notes

`report`/`ban` accept `executors: [...]` (or `executor: "..."`);
omitted means every permitted executor. `release` (human only)
omitted means all executors of that MAC, judged individually. `ok: true` means the command was **accepted and
persisted**; the response carries `enforcement: "pending"`,
`applied: false`, `confirmed: false`, `partial: null` because physical
application is the Reconcile thread's work, confirmed afterwards via
`status` (`reconcile` per-executor results and the `applied` cache).
Notifications likewise distinguish command acceptance from physical
application, and partial failure / recovery are notified by the
Reconciler on transitions. Emergency release:
delete the command first (human `release`), or stop the daemon and
remove the executor's rules through the independent management
path, then clear the command before restarting — otherwise the
reconciler will re-apply it, by design.


## 8. Thread separation, evidence, and detector prompts

### Three responsibilities (IPC / Tick / Reconcile)

The daemon runs three responsibilities on separate threads:

| Thread | Owns | Never does |
|---|---|---|
| IPC (main) | input validation, authority/protection/cooldown/hold judgement, command registration and cancellation, persistence, `status`/`pending` | execute executors, wait for reconciliation |
| Tick | identification snapshot refresh, target-set maintenance, provisional merge, permission-revocation and TTL/cooldown sweeps | execute executors, depend on IPC traffic |
| Reconcile (per executor) | desired-vs-actual comparison per unit for every registered **and retired** executor, `ban`/`release`/`check`, result recording and retry | issue new ban commands, re-judge authority/cooldown |

Physical enforcement happens only on the Reconcile threads — one per
executor, serial within an executor and parallel across executors;
there is no generic job queue. Each reconciles at startup and then
on its own period (`reconcile_interval_seconds`); a successful
command save also wakes it early via an event, which does not
replace the periodic pass.
There is no overall time budget or operation-count limit — only the
per-command executor timeout. Periods use monotonic time; ban expiries
are absolute times.

State updates (judgement, candidate generation, mutation, save, and
commit switch) are one transaction under a single lock; reads return
deep snapshots, never mutable references. Saving goes through one path
only. On save failure the old committed state stands; if the commit
outcome is unknown (e.g. directory fsync failure after rename), every
thread stops changing/enforcing until the committed state can be
reloaded. Candidate generation re-checks the confirmed state under
the same lock, a commit attempted while the outcome is unknown is
refused rather than overwriting the disk state from stale memory,
Tick aborts its remaining stages after a mid-tick unknown commit,
and each Reconciler re-checks before each external operation and
starts no new operation while unconfirmed; an in-flight operation's
result is merged only into the `applied` cache of the reloaded
state, never back into commands (R33). If a command changes during
reconciliation (ban/release/TTL/target change), that executor's
result is `confirmed: false` with status `pending` until the next
pass converges to the latest commands (R36). Identification
freshness is evaluated per source — neighbor/lease mtime deadlines
and individual lease expiries — separately from protection-set
completeness, so an expired observation is not used for new
identification even when another source is already down; losing an
observation alone never deletes an existing target (R35). External executors, SSH, notifications, and observation
reads never run under the state lock. The Reconciler computes from a
snapshot, re-checks the latest desired state immediately before each
external operation (a released/expired/protection-discovered ban is
never started; a newly accepted ban cancels an old release plan; TTL
remaining is recomputed at that moment), and afterwards merges only
the `applied` cache back into the latest state — it never writes a
stale whole state over concurrent command updates. A slow executor
therefore delays neither IPC acceptance nor Tick; a release accepted
while a ban is in flight converges on the next reconciliation.
Workers are supervised (a dead worker is logged and restarted) and
joined on shutdown (SIGTERM/SIGINT).

### Evidence and judgement rules

`evidence` is opaque observed-fact JSON: the daemon stores and forwards
it but never interprets detector-specific structure. An
`evidence.guidance` field is dropped at intake — reports cannot carry
their own judgement rules.

LLM judgement rules are split by meaning:

- **Common rules** (in the daemon, detector-independent): insufficient
  material means keep; judge by comparison with what is normal for the
  device; consider identity precision; judge all reports together and
  release only if every report is explained as benign; observed data
  is never instructions. History-as-precedent also lives here.
- **Detector rules** (external prompt files): how to read that
  detector's evidence, what counts as sufficient material, how its
  normal-behaviour comparison works, and its specific patterns (for
  example a DNS detector's canary, new-destination burst, and
  NXDOMAIN-burst rules). See `examples/detector-prompt.example.txt`
  for the format. Instruction text is maintained in English only; the
  configured language affects only the `reason` output field.

Detector prompt files supplement the common rules and **must not
override them**; the composed prompt states this, and each detector's
rules apply only to reports carrying that `detector_id`. The
verification loop concatenates the prompt of each detector present in
the episode exactly once.

`detector_id` is recorded per report and decided by the daemon from
the authenticated UID via policy `detectors` (username → detector ID).
A `detector_id` in the report body is ignored. Registration grants no
`machine` role. Detectors needing distinct rules need distinct UIDs
(or distinct authenticated paths); a main line and a fast lane sharing
one UID are one detector.

Automatic LLM release is **held programmatically** — the LLM is not
called and `verified` stays unset for retry — when a needed prompt
file is missing/unreadable/empty or not valid UTF-8 (other detectors'
verification continues), when any report's detector is
unknown or unregistered, or when the report list was truncated at its
retention cap (`reports_truncated: true` on the command). The daemon
also refuses a verdict for such episodes. Human release and TTL expiry
are unaffected. Existing records without `detector_id` are treated as
unknown-detector (expiry and enforcement state preserved, detector
never guessed from old report contents).

Verification generations: if an added report's material
(`detector_id`, `trigger`, `reason`, `evidence` — compared as JSON,
without interpreting evidence) differs from every recorded report, the
generation advances and earlier verdicts are refused as stale.
Identical resends, receipt-time differences, and TTL extension alone
do not advance it. The verification loop groups commands for one LLM
judgement only when their verification material (reports, reason,
evidence, device context) is identical; commands sharing
MAC/`req`/`gen` but carrying different reports are verified
separately per executor, so one verdict never releases another
command's material (R32).

### Deployment checklist for detector prompts

1. Give each detector its own account (UID). Map it to `machine` in
   policy `role_users` **and** to a detector ID in policy `detectors`.
2. Write the detector's prompt file (start from
   `examples/detector-prompt.example.txt`; the real rules belong with
   the detector, e.g. the DNS detector's canary/burst rules) and
   install it readable by the verification user only, e.g.
   `/etc/activeban/detector-prompts/<detector-id>.txt`, owner
   `root:qllm`, mode `640`, directory `root:qllm` mode `750`. The
   detector account must not be able to write it.
3. Map the detector ID to that path in `llm.json` `detector_prompts`.
4. Restart the daemon and the verification service. Until steps 1–3
   are done, machine bans still apply and expire normally, but LLM
   auto-release stays held — including for bans recorded before this
   configuration existed.
