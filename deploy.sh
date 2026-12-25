#!/bin/sh
# activeban installer (run as root, idempotent).
# Run from the root of a clone/copy of this repository.
# Installs the daemon, the independent executors, and the collector.
# Installing an executor does not enable it: enablement is
# policy.json's executors registry, which this script never edits on
# its own (a policy.json placed next to this script is installed as
# the operator's explicit choice; otherwise the existing one is kept).
# State files (/var/lib/activeban/state.json etc.) are never touched.
# NOTE (breaking change): there is no compatibility with the old
# daemon/policy/state/interface -- no migration, no automatic restore,
# no legacy ban_cmd/release_cmd pair. Before upgrading, back up
# policy.json and state.json; draining (disable executors, release all
# self-applied bans, confirm Applied is empty) is recommended. If you
# initialise state, release existing self-applied bans first -- never
# delete only the release-responsibility records. To roll back, restore
# the old binary, old policy, and the backed-up state together.
# fw-target.conf: Pi-hole instances are PIHOLE_INSTANCES="name=url ..."
# (stable unit names, R92); the old PIHOLE_URLS form is rejected, so
# rename it before starting the new daemon or Pi-hole checks fail
# closed as unknown.
# NOTE (breaking change): Pi-hole https is now TLS-verified by
# default (OS trust store; PIHOLE_CACERT for a named CA). An
# https://<IP>:8443 setup relying on Pi-hole's self-signed "pi.hole"
# certificate with no PIHOLE_CACERT will fail verification (password
# not sent, no fallback) until PIHOLE_CACERT is set with a URL host
# the certificate covers, a publicly trusted certificate is
# installed, or PIHOLE_TLS_VERIFY="off" is set explicitly to restore
# the old unverified behaviour (warned on every run). Instance URLs
# and the Nextcloud base_url (https only) are likewise validated at
# configuration load; an invalid one is a configuration error and no
# credential is sent.
# Scheduling the collector (timer/cron + keys) is operator work; this script only installs the collector program.
# Secret files (nextcloud.json / llm.json / openai.key) are installed only
# when you place the real files next to this script; it never creates their
# contents, and .gitignore keeps them out of commits.
set -eu
[ "$(id -u)" = "0" ] || { echo "run as root" >&2; exit 1; }
SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

# --- group and users ---
for g in activeban quarantine qllm; do
  getent group "$g" >/dev/null || groupadd -r "$g"
done
id qdetect >/dev/null 2>&1 || useradd -r -g activeban -s /usr/sbin/nologin -M qdetect
id qllm >/dev/null 2>&1 || useradd -r -g activeban -s /usr/sbin/nologin -M qllm
id quarantine >/dev/null 2>&1 || useradd -r -g activeban -s /usr/sbin/nologin -M quarantine
for u in quarantine qllm qdetect; do usermod -a -G activeban "$u"; done

# --- daemon, executors, collector ---
install -m 0755 "$SRC/activeban.py" /usr/local/sbin/activeban.py
# Vendored resolver module, imported by activeban.py from the same
# directory. Optional in the repository: warn, do not fail, when absent.
if [ -f "$SRC/everytrust_resolver.py" ]; then
  install -m 0644 "$SRC/everytrust_resolver.py" /usr/local/sbin/everytrust_resolver.py
  echo "resolver: installed /usr/local/sbin/everytrust_resolver.py"
else
  echo "WARNING: $SRC/everytrust_resolver.py not found; skipping resolver install" >&2
fi
# Independent executors, under their own names. Every executor speaks
# the same Unit interface (check / ban / release --units); the daemon
# does not know each executor's unit composition.
install -m 0755 "$SRC/fw.d/activeban-pihole" /usr/local/sbin/activeban-pihole
install -m 0755 "$SRC/fw.d/activeban-ip" /usr/local/sbin/activeban-ip
install -m 0755 "$SRC/fw.d/activeban-flint" /usr/local/sbin/activeban-flint
# The flint-kick agent (fw.d/flint-kick-agent.sh) is NOT installed
# here: it runs on each AP and is placed there by hand, together
# with /etc/flint-kick.conf and the forced-command authorized_keys
# line (docs/flint-kick.md). Installing the executor above does not
# enable it; policy keeps flint-kick enabled:false until the
# acceptance gates in that document pass.
# Read-only collector. Program only: keys, environment, and the
# timer/cron schedule are operator setup (see the script header).
install -m 0755 "$SRC/collector/activeban-collect.sh" /usr/local/sbin/activeban-collect.sh

# --- configuration ---
install -d -o root -g activeban -m 0750 /etc/activeban
if [ -f "$SRC/policy.json" ]; then
  install -m 0640 -o root -g activeban "$SRC/policy.json" /etc/activeban/policy.json
  echo "policy : installed from $SRC/policy.json"
elif [ -f /etc/activeban/policy.json ]; then
  echo "policy : keeping existing /etc/activeban/policy.json"
else
  echo "MISSING: /etc/activeban/policy.json - create it from examples/policy.example.json first"
fi

# --- systemd ---
install -m 0644 "$SRC/systemd/activeban.service" /etc/systemd/system/activeban.service
install -m 0644 "$SRC/systemd/activeban-verify.service" /etc/systemd/system/activeban-verify.service
systemctl daemon-reload

# --- files containing secrets ---
# Place the real files next to deploy.sh (same names, without .example);
# they are listed in .gitignore, so they cannot be committed by accident.
# Installed with owner root:<reader> and mode 640. Existing files in
# /etc/activeban are kept when no source file is present.
install_secret() {
  if [ -f "$SRC/$1" ]; then
    install -m 0640 -o root -g "$3" "$SRC/$1" "/etc/activeban/$1"
    echo "secret : installed /etc/activeban/$1 (root:$3 640)"
  elif [ -e "/etc/activeban/$1" ]; then
    echo "secret : keeping existing /etc/activeban/$1"
  else
    echo "MISSING: $1 - copy $2 to $1 next to deploy.sh, fill it in, re-run"
  fi
}
install_secret nextcloud.json examples/nextcloud.example.json quarantine
install_secret llm.json examples/llm.example.json qllm
install_secret openai.key examples/openai.key.example qllm
# Device profiles are read by the verification loop (qllm). Not a secret,
# but installed through the same path: place device_profiles.json next to
# deploy.sh (build a skeleton with examples/make_device_profiles.py).
install_secret device_profiles.json examples/device_profiles.example.json qllm

echo "== installed =="
echo "daemon : systemctl enable --now activeban"
echo "verify : systemctl enable --now activeban-verify"
echo "executors: activeban-pihole / activeban-ip / activeban-flint"
echo "  installed in /usr/local/sbin, but NOT enabled by this script."
echo "  Enable them in policy.json's executors registry (enabled +"
echo "  command). There is no legacy ban_cmd/release_cmd pair; old"
echo "  policy keys are rejected."
echo "flint-kick: executor installed only. The agent"
echo "  (fw.d/flint-kick-agent.sh) is placed on each AP by hand with"
echo "  /etc/flint-kick.conf and a forced-command authorized_keys line;"
echo "  keep enabled:false until the docs/flint-kick.md gates pass."
echo "collector: /usr/local/sbin/activeban-collect.sh installed, but not"
echo "  scheduled. Operator work: per-feed SSH keys + COLLECT_* environment"
echo "  and a systemd timer / cron entry (every 5 minutes)."
echo "state  : /var/lib/activeban state files were not touched."
echo "detectors: map each detector account in policy.json 'detectors' and"
echo "  install its prompt file (root:qllm 640) referenced by llm.json"
echo "  'detector_prompts'; until then LLM auto-release stays held"
echo "  (docs/integration.md section 8)."
echo "note: qdetect is nologin for now; switch it to /bin/sh when adding the SSH forced-command bridge."
