#!/bin/sh
# activeban installer (run as root, idempotent).
# Run from the root of a clone/copy of this repository.
# Installs the daemon, the independent executors, the collector, and
# (only into an empty or already-log slot) the log-only enforcement
# pair. Installing an executor does not enable it: enablement is
# policy.json's executors registry, which this script never edits on
# its own (a policy.json placed next to this script is installed as
# the operator's explicit choice; otherwise the existing one is kept).
# State files (/var/lib/activeban/state.json etc.) are never touched,
# so existing commands, absolute expiries, and live bans survive a
# re-deploy. Scheduling the collector (timer/cron + keys) is operator
# work; this script only installs the collector program.
# Secret files (nextcloud.json / llm.json / openai.key) are installed only
# when you place the real files next to this script; it never creates their
# contents, and .gitignore keeps them out of commits.
set -eu
[ "$(id -u)" = "0" ] || { echo "run as root" >&2; exit 1; }
SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

# --- group and users ---
getent group activeban >/dev/null || groupadd -r activeban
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
# Independent executors, under their own names. The Pi-hole executor
# delegates to the pair scripts next to it, so install those too.
# None of these names collides with the legacy pair slot below
# (activeban-ban / activeban-release).
install -m 0755 "$SRC/fw.d/activeban-pihole" /usr/local/sbin/activeban-pihole
install -m 0755 "$SRC/fw.d/activeban-ip" /usr/local/sbin/activeban-ip
install -m 0755 "$SRC/fw.d/activeban-ban-pihole" /usr/local/sbin/activeban-ban-pihole
install -m 0755 "$SRC/fw.d/activeban-release-pihole" /usr/local/sbin/activeban-release-pihole
# Read-only collector. Program only: keys, environment, and the
# timer/cron schedule are operator setup (see the script header).
install -m 0755 "$SRC/collector/activeban-collect.sh" /usr/local/sbin/activeban-collect.sh

# --- legacy enforcement pair slot (log-only default) ---
# activeban-ban / activeban-release is the operator-selected slot the
# legacy ban_cmd/release_cmd policy points at. Install the log pair
# only when the slot is empty or already holds the log pair; if a
# real pair was swapped in, keep it -- re-deploying must never
# silently downgrade live enforcement to log-only.
install_log_pair() { # source dest
  if [ ! -e "$2" ] || cmp -s "$1" "$2"; then
    install -m 0755 "$1" "$2"
    echo "pair   : installed log pair at $2"
  else
    echo "pair   : keeping existing $2 (not the log pair; not overwritten)"
  fi
}
install_log_pair "$SRC/fw.d/activeban-ban-log" /usr/local/sbin/activeban-ban
install_log_pair "$SRC/fw.d/activeban-release-log" /usr/local/sbin/activeban-release

# --- configuration ---
install -d -o root -g activeban -m 0750 /etc/activeban
if [ -f "$SRC/policy.json" ]; then
  install -m 0644 -o root -g root "$SRC/policy.json" /etc/activeban/policy.json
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
echo "executors: activeban-pihole / activeban-ip (+ Pi-hole pair) installed in"
echo "  /usr/local/sbin, but NOT enabled by this script. Enable them in"
echo "  policy.json's executors registry (enabled + command); the legacy"
echo "  ban_cmd/release_cmd pair keeps working as before."
echo "collector: /usr/local/sbin/activeban-collect.sh installed, but not"
echo "  scheduled. Operator work: per-feed SSH keys + COLLECT_* environment"
echo "  and a systemd timer / cron entry (every 5 minutes)."
echo "state  : /var/lib/activeban state files were not touched."
echo "detectors: map each detector account in policy.json 'detectors' and"
echo "  install its prompt file (root:qllm 640) referenced by llm.json"
echo "  'detector_prompts'; until then LLM auto-release stays held"
echo "  (docs/integration.md section 8)."
echo "note: qdetect is nologin for now; switch it to /bin/sh when adding the SSH forced-command bridge."
