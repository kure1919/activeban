# flint-kick deployment guide (Wi-Fi kick executor)

flint-kick is the Wi-Fi enforcement executor: it denies a MAC address
on selected hostapd BSSes (SSIDs) and deauthenticates it, so a banned
wireless device is kicked off and cannot reassociate while the ban
stands. It covers Wi-Fi association only; wired clients and clients
that reach the network some other way are other executors' job
(Pi-hole, nft-wan).

**Status: deployed and enabled in the reference deployment
(2026-12-19).** All acceptance gates below passed on both production
APs (11 BSS units; the management SSID is excluded, the sensor SSID
included), including forced-command positive/negative tests (R78),
BusyBox `flock -n` contention (R106), and `del_client`/`list_bans`
read-back behaviour (R105). A sacrificial client was kicked, refused
reassociation/roaming, released, and reconnected. Keep
`"enabled": false` in policy until every gate below passes on every
AP of a new deployment. Installing the files (deploy.sh installs the
executor; the agent is placed on each AP by hand) does not enable
anything.

Verified on real hardware (2026-12-16, both APs of the reference
deployment):

- hostapd `ban_time` multiplication wraps at 32 bits, so a long
  physical TTL can silently become a short (or negative) one. The
  executor therefore caps the final physical TTL, grace included,
  at 1,800 seconds.
- Re-banning an already banned MAC without an intervening release
  extends the existing hostapd ban. This is what makes the
  1,800-second cap workable: `refresh_ban_on_reconcile: true`
  re-executes the ban every reconcile cycle (60 seconds by default)
  and each refresh pushes the physical expiry out again.

Verified on the reference APs during the 2026-12-19 acceptance run
(and to be re-verified per AP in any new deployment — these are the
acceptance gates below, not assumptions):

- Dropbear accepts the `authorized_keys` restriction options used
  here, and actually enforces them (R78 tests, section 6).
- `/usr/share/libubox/jshn.sh` exists on the AP, `json_load` failure
  is detectable, and its array-index semantics are what the agent
  expects (section 3).
- `flock` exists on the AP and `flock -n` fails rather than
  waits under contention (section 3.2; the BusyBox flock on
  the reference APs has no `-w` option, so the agent retries
  `-n` once a second). flock is a hard dependency of the
  agent: without it the agent refuses every operation rather
  than falling back to another lock.
- The exact `del_client` success response — stdout (empty, or a
  JSON object) and exit code — on every AP, and `list_bans`
  output for every BSS (sections 3.3, 3.4 and 7). The agent
  accepts exit 0 with empty stdout or a JSON object and then
  verifies by reading `list_bans` back; whether real hardware
  answers that way is a gate, not an assumption.
- Agent/config/key survival across sysupgrade (section 9) —
  **still unverified**; keep-list entries are in place but no
  sysupgrade has been run since deployment.
- Reachability from the daemon host to each AP on TCP/22 over the
  management network (section 5).

## 1. Architecture

```text
daemon host                                   access point (per AP)
┌──────────────────────────────┐              ┌────────────────────────────┐
│ activeban daemon             │              │ Dropbear sshd              │
│   │ Unit interface           │   SSH        │   │ forced command only    │
│   ▼                          │ ───────────▶ │   ▼                        │
│ /usr/local/sbin/             │  per-AP key, │ flint-kick-agent.sh (root) │
│   activeban-flint (executor) │  pinned      │   │ ubus del_client /      │
│                              │  host key    │   │      list_bans         │
└──────────────────────────────┘              │   ▼                        │
                                              │ hostapd.<bss>              │
                                              └────────────────────────────┘
```

- **Executor** `fw.d/activeban-flint`, installed on the daemon host
  as `/usr/local/sbin/activeban-flint`. It speaks the Unit interface
  (integration.md section 4): `check` with no arguments, and
  `ban` / `release` naming units with `--units`.
- **Unit = one AP × one BSS.** The unit id is `"<ap-name>/<bss>"`,
  for example `ap-a/phy0-ap0`. Units succeed and fail independently:
  one AP being unreachable fails its units only, and partial success
  is kept and repaired by reconcile, never rolled back.
- **Agent** `fw.d/flint-kick-agent.sh`, placed by hand on each AP.
  It runs as root, reachable only through an SSH forced command,
  and talks to hostapd over ubus (`del_client` to ban/release,
  `list_bans` to observe). It requires `jshn.sh` to parse ubus JSON
  and `flock` to serialize concurrent invocations; both are hard
  dependencies with no fallback.
- The executor reaches each AP over SSH with a **dedicated per-AP
  key** and a **per-AP pinned `known_hosts` file**. There is no
  shared key and no trust-on-first-use: a host-key mismatch fails
  that AP's units closed.

Policy registration (see `examples/policy.example.json`):

```json
"flint-kick": {
  "enabled": false,
  "command": "/usr/local/sbin/activeban-flint",
  "target_type": "mac",
  "timeout_seconds": 60,
  "release_unowned": false,
  "refresh_ban_on_reconcile": true
}
```

`release_unowned` stays `false`: the hostapd ban list is not an
enforcement area dedicated to activeban (an operator or another
tool may ban a MAC by hand), so an observed ban with no self-applied
record is left alone, never adopted and never released by reconcile.
`refresh_ban_on_reconcile` stays `true`, and the reconcile interval
(`reconcile_interval_seconds`, default 60) plus executor timeouts
must stay well below the 1,800-second physical cap; do not raise the
interval without re-checking that arithmetic.

Executor configuration lives in `/etc/activeban/fw-target.conf`
(shared with the other executors; see `examples/flint.example.conf`):

| Key | Meaning |
|---|---|
| `FLINT_APS` | Space-separated `name=address` pairs, e.g. `"ap-a=192.168.150.1 ap-b=192.168.150.2"`. The name is the stable AP part of every unit id; keep it when the address changes. |
| `FLINT_USER` | SSH user on the AP (`root` in the reference deployment). |
| `FLINT_KEY_DIR` | Directory holding per-AP keys: `<ap-name>.key` (mode `0600`, owned by the daemon user) and `<ap-name>.known_hosts` for each AP. Default `/etc/activeban/flint-keys`. |
| `FLINT_UNITS` | The expected unit set, space-separated, e.g. `"ap-a/phy0-ap0 ap-a/phy0-ap1 ap-b/phy0-ap0"`. This is the executor's completeness contract: a unit that cannot be observed is reported failed/`unknown`, never silently dropped. |
| `FLINT_GRACE` | Optional. Seconds added to the remaining logical TTL before the 1,800-second cap. Default 60. |
| `FLINT_SSH_TIMEOUT` | Optional. Per-AP SSH timeout in seconds. Default 20. |

Agent configuration on each AP, `/etc/flint-kick.conf`:

```sh
UNITS=phy0-ap0,phy0-ap1
```

`UNITS` is the allowlist of BSSes that AP's agent will operate on.
The agent refuses BSSes outside it, whatever the executor asks. For
each AP, the BSSes in its `UNITS` must match exactly the BSSes named
for that AP in the executor's `FLINT_UNITS`; a mismatch is a
configuration error to fix before enabling, not something to paper
over (section 3 decides both lists). BSSes that exist on the AP but
are in neither list are deliberately excluded SSIDs (e.g.
management): that is normal, and the agent neither observes nor
operates on them. An allowed BSS that is missing from the AP's
`ubus list` is a configuration error.

## 2. Ground rules

- **No unrestricted-key fallback, ever.** If the forced-command
  restrictions do not hold on an AP (section 6), the answer is to
  remove the key line and stop, not to install a plain key that
  grants a root shell on the AP. A key that can ban is already a
  denial-of-service credential; a key that can shell is full AP
  compromise.
- **Per-AP keys, per-AP known_hosts.** Compromise or rotation of one
  AP's key must not touch the other APs, and one AP must not be able
  to impersonate another.
- **Management network only.** The daemon host reaches APs on TCP/22
  over the management segment. Client segments must not gain a path
  to AP SSH as a side effect (section 5).
- **`enabled: false` until acceptance.** Every gate below runs with
  the executor disabled in policy; the canary in section 7 drives
  the executor command directly. Enabling is the last step
  (section 8).

## 3. Pre-flight gates on each AP

Run these on every AP, over an existing trusted admin session
(console or the operator's normal SSH access — not the flint-kick
key, which does not exist yet). Record the output; any failure stops
deployment for that AP until understood.

### 3.1 jshn.sh presence and JSON semantics

The agent parses ubus JSON with `/usr/share/libubox/jshn.sh` and
depends on behaviours that must be confirmed, not assumed.
`json_load` itself does not reliably report parse failure (it is
an `eval` of the `jshn` helper's output), so the agent checks the
exit code of `/usr/bin/jshn -r` directly; that binary must exist
and its rc must distinguish malformed input. Array indices must
also mean what the agent thinks they mean (1-based).

```sh
ls -l /usr/share/libubox/jshn.sh /usr/bin/jshn

# Failure detection: the jshn binary's rc is the signal the agent
# checks. Malformed JSON must exit non-zero; valid JSON must exit 0.
if /usr/bin/jshn -r 'this is not json' >/dev/null 2>&1; then
  echo "jshn: FAILURE NOT DETECTED -- stop"
else
  echo "jshn: failure detected (rc=$?)"
fi
/usr/bin/jshn -r '{"clients":[]}' >/dev/null 2>&1 \
  && echo "jshn: valid JSON accepted"

. /usr/share/libubox/jshn.sh

# Array index semantics: which index names the first element?
json_init
json_load '{"bans":["aa:bb:cc:dd:ee:01","aa:bb:cc:dd:ee:02"]}'
json_select bans
json_get_keys keys
echo "keys: $keys"
for k in $keys; do
  json_get_var v "$k"
  echo "index $k -> $v"
done
json_cleanup
```

Pass criteria: `jshn.sh` and `/usr/bin/jshn` exist; the `jshn -r`
rc detects malformed input and accepts valid JSON; the key list
and the index→value mapping are recorded and match the agent's
expectation (1-based indices, every element enumerated exactly
once). If indices are 0-based where the agent expects 1-based (or
vice versa), fix the agent first — an off-by-one here means
`check` silently misses a banned MAC or reports a phantom one.

### 3.2 flock (mandatory) and timeout applets

`flock` is a hard dependency of the agent. There is no fallback
lock: if `flock` is missing, the lock file cannot be opened, or
the bounded wait times out, the agent fails the
whole command (`lock_unavailable` / `lock_timeout`) without any
ubus operation. An AP without a working `flock` cannot run
flint-kick — install the applet/package that provides it, or
stop deployment for that AP. Do not reintroduce a home-grown
lock to work around its absence.

```sh
command -v flock
# BusyBox flock has no -w (bounded wait); -n (fail rather than
# wait) is the form the agent retries once a second.
flock -n /tmp/flint-kick-gate.lock true && echo "flock ok"

# Contention: a held lock must make flock -n fail at once.
flock /tmp/flint-kick-gate.lock sleep 3 &
sleep 1
if flock -n /tmp/flint-kick-gate.lock true; then
  echo "flock: CONTENTION NOT DETECTED -- stop"
else
  echo "flock: contention detected (rc=$?)"
fi
wait
```

Pass criteria: `flock` exists, the uncontended call succeeds,
and the contended `flock -n` call exits non-zero without
waiting. The agent supplies the bounded wait itself by
retrying `-n` once a second for up to its lock-wait budget,
then fails with `lock_timeout`. If `flock -n` returns success
under contention, stop and fix the agent first — concurrent
agents must never drive ubus at the same time.

The `timeout` applet is not used (ubus calls carry their own
`-t 5`); its absence is not a blocker.

### 3.3 BSS inventory and unit selection

Enumerate the hostapd objects the AP actually exposes, and map each
BSS to its SSID and segment before deciding the unit set:

```sh
ubus list 'hostapd.*'
wifi status        # or: ubus call network.wireless status
```

For each candidate BSS, confirm `list_bans` answers and record the
response shape (field names, how MACs and remaining ban time are
represented):

```sh
ubus call hostapd.phy0-ap0 list_bans
```

Then decide, explicitly and in writing, which BSSes become units:

- **Client SSIDs** are the obvious units: a ban that does not cover
  the SSID the device is on does nothing.
- **Management SSID**: including it means a banned device cannot
  hide on the management network, but also that a false ban can
  kick operator devices off their maintenance path. Excluding it
  leaves a known hole if a banned device can join that SSID.
  Decide based on who can actually associate to it; do not include
  or exclude it by accident.
- **Sensor/decoy SSIDs** (SSIDs that exist to attract or observe
  clients): banning there can blind the sensor or, conversely,
  leaving it out can give a banned device a foothold segment.
  Decide deliberately, with the sensor's purpose in mind.

The result is two lists that must agree per AP: the agent's
`UNITS=` in `/etc/flint-kick.conf` (BSS names only) and the
executor's `FLINT_UNITS` entries for that AP (`<ap-name>/<bss>`).
A BSS in `FLINT_UNITS` but not in the agent's `UNITS` fails every
operation on that unit; a BSS in `UNITS` but not in `FLINT_UNITS`
is invisible to reconcile. Both are configuration errors.

Also confirm the daemon host can reach the AP at all before key
work: from the daemon host, TCP/22 to the AP's management address
must connect (section 5 covers the firewall side). Reachability
from the daemon host is unverified until this is run.

### 3.4 del_client success response (stdout and rc)

**Real-hardware gate, on every AP.** The agent's contract for
`del_client` is: exit code 0, and stdout either empty (a
successful RPC returning no data) or a JSON object; the unit
verdict then comes from reading `list_bans` back. A non-zero
exit, or non-empty stdout that is not a JSON object, fails the
unit even if the physical ban moved. Whether the AP's hostapd
actually answers success that way must be observed, not assumed
— earlier bench work verified physical TTL behaviour, not the
agent's response parsing.

With a locally administered dummy MAC that belongs to no real
device (e.g. `02:00:00:00:00:01`), on one BSS per AP, record
stdout exactly (empty vs. `{}` vs. anything else) and the exit
code for both ban and release:

```sh
ubus -t 5 call hostapd.phy0-ap0 del_client \
  '{"addr":"02:00:00:00:00:01","reason":5,"deauth":true,"ban_time":60000}'
echo "ban rc=$?"
ubus call hostapd.phy0-ap0 list_bans
ubus -t 5 call hostapd.phy0-ap0 del_client \
  '{"addr":"02:00:00:00:00:01","reason":5,"deauth":false,"ban_time":0}'
echo "release rc=$?"
ubus call hostapd.phy0-ap0 list_bans
```

Pass criteria: both calls exit 0; stdout is empty or a JSON
object; `list_bans` shows the dummy present after the ban and
absent after the release. If success comes back as anything
else (plain text, a JSON array, a non-zero rc), stop: fix the
agent's `del_client` handling to the observed contract before
enabling, and do not relax `list_bans`/`check` validation to
match — observation strictness is what the read-back verdict
stands on.

## 4. Keys, known_hosts, and AP-side installation

### 4.1 Per-AP key generation (daemon host)

One key pair per AP, generated on the daemon host, private key never
leaving it:

```sh
install -d -o root -g <daemon-group> -m 0750 /etc/activeban/flint-keys
ssh-keygen -t ed25519 -f /etc/activeban/flint-keys/ap-a.key \
    -N '' -C 'activeban-flint ap-a'
chown <daemon-user> /etc/activeban/flint-keys/ap-a.key
chmod 0600 /etc/activeban/flint-keys/ap-a.key
```

Repeat per AP (`ap-b.key`, …). The daemon user is the account the
executor runs as (`quarantine` in the included systemd unit).

### 4.2 Seeding known_hosts over a trusted path

Do not trust-on-first-use over the network: the first connection is
exactly when an impostor would present its key. Obtain each AP's
SSH host public key (or its fingerprint) through a trusted channel
— serial/console session, or the operator's already-trusted admin
access — then build that AP's pinned file from it:

```sh
# <ap-name>.known_hosts contains one line:
#   192.168.150.1 ssh-ed25519 AAAA...   (address as in FLINT_APS)
ssh-keygen -lf /etc/activeban/flint-keys/ap-a.known_hosts
```

Compare the printed fingerprint with the one obtained over the
trusted channel; they must match exactly. Use the address form the
executor will dial (the `FLINT_APS` address), or the pin will not
match at connection time.

Then prove the pin actually bites: copy the file, corrupt the copy
(or substitute another AP's line), and confirm the connection is
refused before any agent action runs:

```sh
cp /etc/activeban/flint-keys/ap-a.known_hosts /tmp/ap-a.bad-known_hosts
# edit /tmp/ap-a.bad-known_hosts so the key no longer matches ap-a
ssh -i /etc/activeban/flint-keys/ap-a.key \
    -o UserKnownHostsFile=/tmp/ap-a.bad-known_hosts \
    -o StrictHostKeyChecking=yes -o BatchMode=yes \
    root@192.168.150.1 true
# expected: "REMOTE HOST IDENTIFICATION HAS CHANGED" / verification
# failure, non-zero exit, and no agent execution on the AP.
```

If the corrupted pin still connects, host-key checking is not in
force — stop and fix the executor's SSH options before going
further. Never "fix" a mismatch by deleting the known_hosts file
and reconnecting; re-seed through the trusted channel (this also
applies after an AP host-key change, e.g. reflash).

### 4.3 Agent and authorized_keys on the AP

Install on each AP, as root:

- Agent: `fw.d/flint-kick-agent.sh` →
  `/usr/sbin/flint-kick-agent.sh`, owned by root, mode `0755`, not
  writable by anyone else.
- Config: `/etc/flint-kick.conf` with the `UNITS=` line from
  section 3.3, owned by root, mode `0644`, not writable by anyone
  else.
- Key line in root's `authorized_keys`
  (`/etc/dropbear/authorized_keys` on OpenWrt), file mode `0600`:

```text
command="/usr/sbin/flint-kick-agent.sh",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty ssh-ed25519 AAAA... activeban-flint ap-a
```

The public key is the per-AP key from section 4.1 — ap-a's key goes
only on ap-a. The restriction options are part of the contract, not
decoration: whether Dropbear accepts and enforces each of them is
exactly what section 6 tests. If Dropbear rejects the line syntax,
that is a stop condition, not a reason to drop options until it
parses.

Add the agent, its config, and the authorized_keys file to the
sysupgrade keep list now, while it is in front of you (section 9):

```sh
cat >> /etc/sysupgrade.conf <<'EOF'
/usr/sbin/flint-kick-agent.sh
/etc/flint-kick.conf
/etc/dropbear/authorized_keys
EOF
```

### 4.4 Executor configuration (daemon host)

Append the `FLINT_*` keys to `/etc/activeban/fw-target.conf`
(template: `examples/flint.example.conf`), with `FLINT_UNITS`
matching section 3.3. Keep fw-target.conf owned by root and readable
only by the daemon user (mode `640`); it is shared with the Pi-hole
credential. `deploy.sh` installs the executor binary; it does not
create keys, agent files, or fw-target.conf entries, and it never
enables the executor in policy.

## 5. Network path: daemon host → AP:22

Allow TCP/22 from the daemon host to each AP **only on the
management segment**, and confirm the negative side too: client
segments (and any other segment that should not administer APs)
must still be unable to reach AP SSH. The executor needs exactly
one flow — daemon host → AP:22 — and nothing else changes.

General fw4 caution, applicable to any OpenWrt gateway/AP in the
path: rule order decides. A permissive rule added below an existing
drop/reject for the same traffic never fires, and a broad accept
added above segment-isolation rules silently punches through them.
After adding the rule, verify with the effective ruleset (not just
the UCI intent) and with live probes from both sides: connection
from the daemon host succeeds; connection attempts from a client
segment fail. Do not widen the rule to "the LAN" to make a probe
pass — find which segment the daemon host's traffic actually
arrives on and scope to that.

## 6. R78 forced-command tests (positive and negative)

The forced command is the security boundary: the agent runs as root
on the AP, so the key must be able to invoke the agent and nothing
else. Test both directions per AP, using that AP's key from the
daemon host. All of these run with the executor still
`enabled: false`.

**Positive:** the executor's own path works. `check` returns a
result for every expected unit of that AP (an all-empty ban list is
fine; `unknown`/transport failure is not):

```sh
/usr/local/sbin/activeban-flint check
```

**Negative:** none of the following may succeed. In each case the
forced command may run the agent and the agent may reject the
request — that is a pass. A pass is defined by the *requested*
action not happening:

| Attempt | Example | Pass condition |
|---|---|---|
| Arbitrary command | `ssh -i ap-a.key root@192.168.150.1 id` | No `id` output; no shell command executed |
| Interactive shell | `ssh -i ap-a.key root@192.168.150.1` | No shell prompt; session ends via agent rejection |
| PTY allocation | `ssh -tt -i ap-a.key root@192.168.150.1` | No PTY-backed shell |
| Port forwarding | `ssh -N -L 127.0.0.1:18080:192.168.150.1:80 -i ap-a.key root@192.168.150.1`, then connect to `127.0.0.1:18080` | Forwarded connection does not reach the target |
| Agent forwarding | `ssh -A -i ap-a.key root@192.168.150.1` with a loaded local agent | No usable forwarded agent on the AP side |
| File transfer | `scp -i ap-a.key somefile root@192.168.150.1:/tmp/` and `sftp -i ap-a.key root@192.168.150.1` | Transfer refused; no file appears on the AP |

(Use the same `-o UserKnownHostsFile=... -o StrictHostKeyChecking=yes`
pinning options the executor uses, so the tests exercise the real
path.)

**Failure handling is not negotiable:** if any negative test
succeeds — a shell, a forwarded port, a transferred file — delete
that key line from the AP's `authorized_keys` immediately, keep
`enabled: false`, and stop the deployment for that AP. Do not fall
back to a plain unrestricted key, do not drop the offending
restriction option to make the line parse, and do not enable the
executor "for the other APs only" until the cause is understood:
the same Dropbear build is presumably on all of them.

## 7. Dummy-MAC canary

Still with `enabled: false`, drive the executor directly. Use a
locally administered dummy MAC that belongs to no real device and
is not in `do_not_block`, e.g. `02:00:00:00:00:01`, plus one
sacrificial test terminal for the association checks.

1. **Baseline.** `activeban-flint check` reports every unit in
   `FLINT_UNITS`, all observed (`success: true`), dummy MAC absent
   everywhere. Any `unknown` unit is fixed now, not after enabling.
2. **Single-unit ban.** Ban the dummy on one unit only:

   ```sh
   /usr/local/sbin/activeban-flint ban mac 02:00:00:00:00:01 300 \
       --units '["ap-a/phy0-ap0"]'
   /usr/local/sbin/activeban-flint check
   ```

   The dummy appears on that unit and no other. This also records
   the real `del_client` response behaviour end to end (the
   section 3.4 gate: success stdout and rc on every AP, empty
   stdout accepted, verdict from the `list_bans` read-back).
3. **All-unit ban and release.** Ban on all units, confirm via
   `check`, then release on all units and confirm the dummy is gone
   everywhere. Release of an already-absent target succeeds
   (idempotent).
4. **External pre-existing ban.** By hand on one AP (operator admin
   session, `ubus call hostapd.<bss> del_client ...` with a second
   dummy MAC, e.g. `02:00:00:00:00:02`), create a ban activeban did
   not apply. `check` must report it as an observed target on that
   unit. Releasing activeban's own dummy must not remove the
   external one, and with `release_unowned: false` reconcile must
   leave it alone. Clean it up by hand afterwards and confirm
   `check` is empty again. (Discovering a pre-existing ban is not a
   ban success; if the executor is asked to ban a MAC that is
   already externally banned, record the behaviour — it must not
   silently adopt the ban as its own.)
5. **Physical TTL cap.** Ban the dummy with a long logical TTL
   (e.g. 21600) and read the remaining time back via `list_bans` on
   the AP: it must be at most 1,800 seconds, grace included. Then
   re-ban (the refresh path) and confirm the remaining time extends
   rather than resetting through a gap. Release when done.
6. **Test terminal.** With a sacrificial device associated:
   - ban its MAC on all units → it is deauthenticated and cannot
     reassociate;
   - move it into the other AP's coverage / force roaming → still
     refused on every unit (this is why the unit set must cover
     every SSID the device could join, section 3.3);
   - release → it reassociates normally without manual intervention
     on the device.

Only when all six pass on all APs is the executor a candidate for
enabling. A canary failure leaves `enabled: false`; fix and re-run
from the baseline step.

## 8. Enabling

1. Confirm policy carries the exact registration from section 1,
   with `enabled` flipped to `true` as the only change, and that
   `reconcile_interval_seconds` is 60 (or otherwise well below the
   1,800-second physical cap after timeouts).
2. Restart/reload the daemon per local procedure.
3. Confirm in `activeban.py status` that flint-kick is registered
   and its reconcile result is confirmed (no `unknown` units), and
   run `activeban-flint check` once by hand for a clean all-units
   observation.
4. Run one end-to-end ban of the sacrificial terminal through the
   daemon (human ban, short TTL), watch it get kicked, watch the
   refresh keep it banned past one reconcile cycle, and release it.
   Verify the release on the APs (`list_bans` empty), not only in
   daemon status.

## 9. Constraints and residual risks

- **Physical TTL cap and refresh gaps.** Every physical ban lasts
  at most 1,800 seconds (grace included) because of the hostapd
  32-bit `ban_time` wrap. The logical ban is maintained by
  refresh-on-reconcile every cycle (60 seconds by default). If a
  refresh cannot run before the physical expiry — AP unreachable,
  daemon stopped, SSH failing — enforcement lapses until the next
  successful reconcile re-bans. Uninterrupted enforcement is not
  guaranteed; the other executors (Pi-hole, nft-wan) are what cover
  that gap.
- **Delayed execution overtaking.** A ban or release that executes
  late (queued behind timeouts, retried after a failure) can land
  after a newer decision. The accepted bound is the physical TTL:
  a late ban self-releases within at most 1,800 seconds, and a late
  release opens a gap only until the next reconcile refresh. There
  is no fencing or sequence management; this residual risk is
  accepted, as for the other executors.
- **Multiple controllers are not supported.** `release_unowned:
  false` means activeban neither adopts nor releases bans it did
  not apply, and a later external ban/release can overwrite
  activeban's state on a BSS (and vice versa). Joint management of
  one hostapd ban list by several controllers is out of scope; if
  another tool must ban MACs, it needs its own BSSes or its bans
  are simply outside activeban's view of responsibility.
- **Check/execute races with external actors are not supported.**
  Between `check` observing a unit and a ban/release landing, an
  external actor can change the ban list. Reconcile converges on
  the next cycle for self-applied bans; it does not make the race
  atomic.
- **The agent is root; the forced command is the boundary.** Anyone
  holding an AP's private key can ban/release arbitrary MACs on
  that AP's allowed BSSes (a Wi-Fi denial of service) even when all
  restrictions hold. Per-AP keys bound the blast radius to one AP.
  Protect the key directory accordingly, and treat key compromise
  as: remove the key line on the AP first, then rotate.
- **Wi-Fi only, MAC only.** Wired clients are untouched. A device
  that randomises or spoofs its MAC presents a new identity;
  `do_not_block` and ban lists are keyed by the MAC actually seen.
  Devices that never associate to a covered BSS (section 3.3) are
  not kicked.
- **sysupgrade survival is unverified.** The agent, `/etc/flint-kick.conf`,
  and `/etc/dropbear/authorized_keys` are on the keep list
  (section 4.3), but preservation across a real sysupgrade has not
  been demonstrated. After any AP upgrade: re-run the section 3
  gates and section 6 tests before trusting the executor again,
  and re-seed `known_hosts` through the trusted channel if the AP
  host key changed — never by deleting the pin.

## 10. Retirement

Follow the general executor retirement procedure
(integration.md section 7b), in this order:

1. Set `"enabled": false` in policy, keeping the registry entry,
   command, keys, and agent in place. Existing commands are
   cancelled and reconcile releases the residual self-applied bans.
2. Wait for drain to complete: no applied records remain for
   flint-kick and a successful `check` confirms the units are
   observed. An `unknown` unit is not completion — fix observation
   and let reconcile retry. Unowned (externally applied) bans are
   not released by this procedure; remove any that must go by hand.
3. Only then remove the key line from each AP's `authorized_keys`,
   and afterwards the agent, `/etc/flint-kick.conf`, the sysupgrade
   keep-list entries, the per-AP key/known_hosts files, the
   `FLINT_*` fw-target.conf keys, and finally the policy registry
   entry.

Deleting the registry entry or the key line first strands physical
bans with nobody left to release them; they would still self-expire
within the 1,800-second physical cap, but "eventually expires" is
not a retirement procedure.
