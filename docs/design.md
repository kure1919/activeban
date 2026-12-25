# activeban design notes

## Why this exists

Home, SOHO, and small-business networks are full of devices whose firmware
is rarely updated and whose vendor clouds are attractive mass targets:
household IoT, printers, cameras, point-of-sale terminals, and the long
tail of equipment nobody quite owns. The person responsible for such a
network — a homeowner, or the one or few IT administrators in a small
organisation — cannot staff an overnight SOC. The design goal is therefore:
**machines respond at machine speed, an LLM cleans up false positives, and
the human judges last** — the same shape as "build the harness first, then
automate" applied to a thinly staffed network.

Detection alone (alerts) does not scale for one person, or for a small IT
team with no night desk: alerts that require immediate manual action at
3 a.m. are alerts that get ignored. Response has
to be automatic, which means the safety engineering has to live in the
*authority structure*, not in hoping the detector is accurate.

## Layers

1. **Detection** (external, read-only): watches DNS / traffic / logs and
   submits *events*. It can never order a ban directly; an event is a claim,
   not a command. Events carry a MAC snapshot — if the IP's owner changed
   between detection and execution, the ban must not fire on the new owner.
2. **Controller** (activeban daemon): owns the policy, the ban state, the TTLs,
   and every authority decision. It is the only component that talks to the
   enforcement commands.
3. **Enforcement** (external executor commands): applies/removes the actual
   block on a router or AP (Pi-hole groups, nftables, hostapd deny lists, …).
   Every executor speaks one Unit interface: `check` (no arguments) reports
   the units it manages and what is banned on each, `ban`/`release` act on
   named units (`--units`) and report per-unit success. A unit is whatever
   the executor manages independently — a Pi-hole server, the gateway, a
   Wi-Fi BSS. The unit composition is the executor's own knowledge; the
   daemon tracks desired/observed/applied state per unit without knowing
   what a unit is, and units succeed or fail independently (partial success
   is kept, never rolled back). Whether an observed ban with no
   self-applied record is released once undesired is a per-executor
   boolean (`release_unowned`, default false); the daemon does not
   know or care whether the executor has a physical TTL. A second
   per-executor boolean (`refresh_ban_on_reconcile`, default
   false) re-executes a self-applied ban every reconcile cycle so
   an executor whose physical ban lifetime is shorter than the
   logical TTL can cap each physical ban and have the existing
   cycle extend it — no daemon timer, physical-expiry record or
   scheduler, and unowned bans are never refreshed. A refresh
   missed past the physical expiry leaves an enforcement gap. There is no
   legacy command-pair interface and no compatibility layer for old
   daemon/policy/state versions.
4. **LLM verification**: a separate process running as its own user. After
   each machine ban it reviews the evidence and either releases the ban
   (false positive) or keeps it with a stated reason. Both outcomes are
   notified to the human.
5. **Human**: can ban, release, and clear holds at any time, from anywhere
   they can reach the CLI. The human is the only role that can release a
   human ban.

## The authority model in detail

The daemon accepts commands on a Unix socket and maps the peer UID
(`SO_PEERCRED`) to a role. Authority therefore comes from the OS account,
never from request parameters: a compromised detector can spam events but
cannot release anything; a prompt-injected LLM can at worst release machine
bans through a `req`/`gen`-matched verdict (direct release is refused),
never a human ban or a forced-KEEP ban. Releasing a normal machine
ban starts a cooldown that prevents the detector from immediately
re-banning the same device for the same reason; releasing a
provisional IP ban is also possible and carries no cooldown, flap
count or HOLD (see Authority rules in full).

### Mandate

The daemon reads a policy file it cannot write (root-owned): the
do-not-block list, allowed trigger classes, cooldown and TTL parameters.
Neither the detector nor the LLM can widen the mandate; policy changes are
human work from a maintenance machine.

### Provenance

Every ban records its origin (detection rule, LLM verdict, human CLI), its
reason, and a request ID, in an append-only log. Anonymous or stale orders
are refused.

### Flap damping, not global caps

A tempting safety measure is capping simultaneous or hourly bans. It is the
wrong one: in a real mass-compromise (e.g. a vendor cloud breach), most of
the network may need banning at once, and a cap would disarm the system
exactly when it matters. The realistic failure mode is per-device
oscillation (machine bans → LLM releases → machine bans …), so damping is
per-device: cooldowns scoped by trigger class, and escalation to the human
when releases repeat.

### Kill authority

The daemon runs unprivileged and holds no network credentials beyond what
its enforcement commands need. Stopping it (or the host it runs on) stops
new bans. The TTL is a property of the logical command; physical
release is confirmed by reconcile while the daemon runs. Executors
with a physical timeout (nft element timeout, hostapd `ban_time`)
expire on their own even if the daemon is down. The Pi-hole executor
has no physical TTL: if the daemon stops, an applied DNS ban stays
until the daemon returns or an administrator removes the client from
the Pi-hole ban group directly — and if the logical command still
exists at restart, reconcile re-applies it. Emergency release order
is in [`integration.md`](integration.md) section 7b.

## Enforcement choices

- **Gateway firewall (iptables / nftables)**: stops WAN traffic completely.
  On a flat L2 network it cannot stop device-to-device traffic, which does
  not cross the gateway. Acceptable when the priority is "stop it talking
  to the internet".
- **Wi-Fi association refusal (hostapd deny + deauthenticate)**: the
  strongest option for wireless devices — the device leaves the network
  entirely, lateral traffic included. Only works for clients of APs you
  control (e.g. OpenWrt); clients that roam to a vendor mesh node escape it.
- Rules persist on a router while a daemon may not; always pair persistent
  rules with an expiry mechanism (daemon TTL, nft element timeout, or a
  reconciler that re-asserts desired state).
- **DNS-layer (Pi-hole)**: each configured server is one unit. A ban that
  lands on only one server still leaks through the other resolver, so the
  daemon keeps the successful unit, records exactly which units it applied,
  and repairs the rest on the next reconcile — it does not roll the
  successful unit back.

## Authority rules in full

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
  logged. A *heavier* trigger class or a human can break a
  cooldown. Correlation-forced KEEP can break an LLM-release
  cooldown (never a human-release cooldown or a HOLD; see
  `decoy-sensor.md`, Correlation semantics); test-class bans are
  exempt. Flap counts are recorded per trigger class and summed
  per device for the HOLD decision.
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
- **Logical TTL**: every ban command expires (default 6 h); physical
  release is reconcile-confirmed. Expiry is not a "release" and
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

## Device identity in full

Detectors identify a device by MAC, IP, and human-assigned name —
send **everything known at once** in one object
(`{"mac": ..., "ip": ..., "name": ...}`, at least one field), because
the extra fields are both cross-checks (a MAC/IP disagreement is itself
evidence) and inference material for the LLM. Enforcement identity
is resolved **MAC first, then IP**; a name alone never decides the
enforcement MAC — it is profile material for the review.

For an IP-only report, the daemon identifies the device from the
latest valid collector data at acceptance time: the bundled resolver
(`everytrust_resolver.py`, current-attribution mode) fed by the
bundled collector (`collector/activeban-collect.sh`, which pulls the
router's neighbor table and DHCP leases over SSH), with priority
router neighbor > DHCP lease > static reservations. This is
*current* attribution, not event-time history: a detector that
needs attribution as of an earlier observation (DHCP addresses rot;
the current mapping may already be another device) should identify
the MAC at observation time and send it, as drift2alert does with
the same resolver's history mode. The resolver library supports
more sources and modes than the daemon currently feeds it.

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
[`integration.md`](integration.md) §1, "Device identification".

The review also needs *context*, in fixed fields rather than prose:
each table row carries an `expected` summary in a fixed three-part
shape (normal destinations / volume and timing / what it never does),
and each event carries a counted `recent` block (window, counts, top
and *new* destinations) plus a `baseline` block when the detector has
history — or an explicit `"baseline": null` when it has none.
Worked examples for DNS, IDS and minimal detectors are in
[`integration.md`](integration.md) §1, "Event context".

## Canary probe in full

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
[`integration.md`](integration.md) §7 (canary) and §8 (detector prompts).

## What activeban is not

- Not an IDS. Bring your own detection (DNS baselines, Suricata, Zeek,
  threat-intel matching, …). Garbage events in, garbage bans out — the LLM
  review and cooldowns limit the blast radius, they do not fix a bad
  detector.
- Not a WAF, and not an inbound IPS. A WAF inspects HTTP requests at a
  reverse proxy and rejects malicious requests one by one; an inbound
  IPS pattern (Suricata sees an attack from the internet → the
  perimeter firewall blocks the attacker's source IP) is the
  fail2ban / CrowdSec-bouncer shape. That problem is **IP-keyed**, and
  its failure modes are different from banning a LAN device: source
  IPs can be spoofed (UDP), shared (CGNAT, CDN and cloud egress —
  blocking one address can block many legitimate users), and ephemeral
  (per-IP history and cooldowns are worth little; the false-positive
  unit is signature × endpoint, not a device). activeban's identity,
  state and enforcement contract are MAC-keyed for devices you own.
  The *control pattern* (report → immediate block → post-review →
  TTL/cooldown) could be re-implemented for IP blocking, but that is a
  sibling system, not a configuration of this one — and where a
  CrowdSec-style stack already guards the public face, it already
  fills that role.
- Not a guarantee. A determined attacker already inside the LAN is out of
  scope; this is a first-response system for commodity device compromise.
- Device identity is MAC-keyed, and MACs are not proof of identity.
  Modern phones randomize MAC addresses (per-network by default, which
  keeps a device stable on a given SSID, but it is still not an
  identity guarantee), and a device already on the LAN can spoof
  another device's MAC. Attribution and enforcement inherit that
  limit. An attacker who spoofs MACs to evade or redirect bans is an
  active, targeted adversary — beyond the design limits of this
  system, in the same way as the item above.
