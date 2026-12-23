# Port-scan decoy sensor + multi-sensor correlation

Design: decoy addresses on the IoT/human VLANs, an independent
detector (`decoy`) reporting over SSH forced-command, and daemon-side
multi-sensor correlation (observations per MAC, deterministic forced
KEEP, human judgement always wins). The sensor itself lives in the
drift2alert repository (`decoy_sensor.py`, independent systemd
service, enabled per host via `enabled_sensors`).

## daemon-side deployment

Deployed in the reference deployment on 2026-12-20: a three-face
decoy sensor (server/human/IoT VLANs) reporting directly to the
daemon, canary-proven on the human and IoT faces (detection →
report → protected-MAC refusal). The steps below are the deployment
procedure that was followed.

1. Create the `qsensor` user; add it to the `activeban` socket group.
2. Policy (`/etc/activeban/policy.json` **and** the clone-side copy —
   deploy.sh overwrites /etc from the clone):
   - `role_users`: add `"qsensor": "machine"` (detector registration
     alone grants no machine role)
   - `detectors`: add `"qsensor": "decoy"`
   - `trigger_classes`: add `"decoy": "normal"` (correlation, not
     severity, is what breaks an LLM-release cooldown)
   - optional: `correlation_window_seconds` (default 3600),
     `correlation_min_detectors` (2), `observation_per_mac_max` (20),
     `observation_total_max` (1000),
     `report_id_retention_seconds` (86400), `report_id_max` (1000),
     `observation_incomplete_max` (defaults to `observation_total_max`)
3. Install the receiver root-owned and not writable by qsensor:

   ```
   install -o root -g root -m 755 examples/activeban-decoy-ssh \
       /usr/local/sbin/activeban-decoy-ssh
   ```

4. qsensor `authorized_keys`, one key per sensor host:

   ```
   restrict,command="/usr/local/sbin/activeban-decoy-ssh" ssh-ed25519 AAAA... decoy@sensor-host
   ```

   `restrict` disables PTY/port/agent/X11 forwarding. The receiver
   validates stdin JSON (source in the client/IoT VLANs, destination is that
   VLAN's decoy .10, evidence key whitelist, size cap) and rebuilds
   the report with server-side fixed trigger `decoy` and TTL.
   Caller-chosen mac/executors/trigger/ttl are rejected.
5. Detector prompt: install `examples/decoy-detector-prompt.txt` as
   e.g. `/etc/activeban/detector-prompts/decoy.txt` (root:qllm 640)
   and register it in llm.json `detector_prompts` under `decoy`
   (both /etc and clone copies). A missing/empty prompt holds
   automatic LLM release, as with every detector.
6. Router firewall: allow sensor IP -> daemon-host:22 only. Maintenance
   SSH to the sensor is from the notebook 192.168.150.8 (management
   SSID) only; contact from the human SSID can self-ban.

## Correlation semantics (daemon)

- Every machine REPORT records an observation per MAC (also when
  cooldown/HOLD/protected refuses enforcement; invalid input records
  nothing; unidentified MACs never correlate).
- Correlation is judged at REPORT receipt: eligible observations from
  >= 2 distinct authenticated detector_ids within the window
  (test/canary excluded, server receipt time).
- On correlation, every live machine ban command for the MAC
  (not only the reporting executor) gets `forced_keep`: LLM
  automatic release is refused by the daemon, monotonically for the
  episode. Human release and TTL expiry still work. The window is
  material selection, not a forced-KEEP expiry.
- Correlation breaks only LLM-release cooldown. Human-release
  suppression, human bans, and HOLD are never overridden; a
  correlation against human judgement raises an alert only.
- Released observations lose correlation eligibility (partial release
  keeps observations still referenced by remaining commands).
- `report_id` (required by the decoy receiver, scoped to the
  authenticated detector) dedupes SSH resends for a finite
  retention period, even after the observation is pruned or the
  IP is reassigned to another MAC: no observation/TTL/gen/alert
  update. The sensor verifies the daemon response JSON; a
  definitive refusal is not retried.
- Observation caps: per-MAC and total; overflow records information
  loss and holds LLM automatic release for that device. Related
  metadata (observation id references, correlation-alert
  suppression, report_id registry) is likewise finite; the
  forced-KEEP fact itself survives observation pruning.
- A new/refused-but-valid observation or evidence loss advances
  the generation of every machine command sharing the MAC
  observation material, so a stale LLM verdict cannot release on
  outdated material. LLM release retires the whole evaluated
  eligible observation set (partial release keeps observations
  still referenced by remaining commands).
- Human-release cooldown suppression is preserved across a later
  LLM release of another executor (`human_until`); correlation
  against it alerts only.
- Sensor side: SSH sending runs on a bounded queue + single
  worker thread (detection/heartbeat never block on it); the
  bundling window ends at max 120s or 30s idle (monotonic clock)
  with an aggregate audit log record; warn ports log once per
  window and never report; journalctl is followed with `-n 0`
  and an unexpected EOF exits non-zero for systemd restart;
  `install.sh` reflects `enabled_sensors` into systemd
  enablement (disabled sensors are stopped/disabled). The sensor
  user needs journal read access (the unit adds
  `SupplementaryGroups=systemd-journal`; verify on device).
