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
never human or provisional bans, and every release it makes starts a cooldown that
prevents the detector from immediately re-banning the same device for the
same reason.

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
new bans; existing bans expire by TTL or by the enforcement layer's own
timeout if it has one (the OpenWrt example passes the TTL to nftables as an
element timeout, so expiry does not depend on the daemon being alive).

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
