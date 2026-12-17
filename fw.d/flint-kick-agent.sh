#!/bin/sh
# activeban flint-kick agent: runs on an OpenWrt AP as an SSH
# forced command and drives hostapd over ubus (del_client /
# list_bans; no hostapd_cli). One unit per BSS.
#
# Wire format (SSH_ORIGINAL_COMMAND, or argv when that is unset):
#   check
#   ban     <mac> <physical_ttl_sec> <bss> [<bss> ...]
#   release <mac> <bss> [<bss> ...]
# physical_ttl_sec is the final physical TTL, grace already
# included by the executor, capped at 1800 s: hostapd ban_time
# wraps at 32 bits on the bench hardware (R86), so a larger value
# is refused here instead of being silently truncated. The ban is
# refreshed by re-banning on every reconcile cycle; this agent
# never releases before re-banning (R82/R85).
#
# Response: exactly one line of JSON on stdout, diagnostics with
# fixed error codes on stderr (input values are never echoed back
# in errors).
#   check   -> {"status":"ok"|"unknown","op":"check",
#               "config_ok":bool,
#               "units":[{"unit":"phy0-ap0","success":true,
#                          "targets":[{"type":"mac","value":"aa:.."}]},
#                         {"unit":"phy0-ap1","success":false}]}
#              Every allowed BSS is reported; a failed unit carries
#              no "targets" key. Targets carry no expires_at: the
#              physical expiry is not the logical expiry.
#              rc 0 = ok, 4 = unknown.
#   ban / release
#           -> {"status":"ok"|"partial"|"failed","op":...,
#               "target_type":"mac","target":"aa:..",
#               "results":[{"unit":...,"success":bool}]}
#              Results are in request order. A BSS outside the
#              allowed set (or malformed) fails as that unit only;
#              the other units still execute. rc 0 = ok,
#              1 = partial/failed. Structurally invalid input
#              performs no physical operation and reports
#              "failed" (target null when no valid MAC was given).
#
# Configuration (/etc/flint-kick.conf, parsed strictly, never
# executed):
#   UNITS=phy0-ap0,phy0-ap1
# Comma- and/or space-separated allowed BSS set = expected unit
# set. Blank lines and #-comments are allowed; an unknown key, a
# duplicate UNITS line, an empty/invalid/duplicate BSS, or a
# missing file is a configuration anomaly. On check, a known unit
# set is still observed when the anomaly is elsewhere, but
# config_ok is false; ban/release refuse to act at all while the
# configuration is anomalous, because the allowed set is the
# authorization boundary. On check the agent also compares the
# hostapd.* objects from `ubus list` against the allowed set: an
# unregistered BSS appearing, an allowed BSS missing, or the
# enumeration failing all make config_ok false while known-unit
# observations are kept (R83). ban/release do not run that
# comparison and never let a configuration anomaly falsify a
# named unit's result.
#
# Observation strictness (R79): list_bans output must come from a
# ubus call that exited 0 (no pipeline, so the exit code is the
# call's own), be non-empty and at most 64 KiB, and parse as a
# JSON object whose only top-level key is "clients", an array of
# canonical unicast MAC strings with no duplicates (case
# insensitive). Only a well-formed empty array means "no bans";
# any violation fails the whole unit. Parsing is done with
# jshn.sh (/usr/share/libubox/jshn.sh); there is deliberately no
# grep-extraction fallback -- if jshn is unavailable every unit
# fails and check reports a configuration anomaly. The jshn
# binary's exit code is checked as well as json_load's, because
# json_load is `eval "$(jshn -r ...)"` and its exit code does not
# reliably report a parse failure. del_client must likewise exit
# 0 with parseable JSON, but the verdict always comes from
# reading list_bans back: a failed del_client is a failure even
# when the read-back happens to show the desired state.
#
# Concurrency / deadlines (R81): every ubus call gets `-t 5`.
# A per-AP lock (flock -w when flock exists, otherwise an mkdir
# lock with stale-lock recovery) serializes agents, with a
# bounded wait. The agent has its own 15 s deadline from start:
# units not yet started after it report success:false (check
# reports unknown).
#
# No environment variable overrides any production path; the
# constants below are the whole configuration surface for paths
# and budgets (tests sed-replace them in a copy).

set -f
PATH="/usr/sbin:/usr/bin:/sbin:/bin"
export PATH
unset IFS
unset JSON_PREFIX JSON_CUR JSON_UNSET

CONFIG_FILE="/etc/flint-kick.conf"
UBUS_BIN="/bin/ubus"
JSHN_SH="/usr/share/libubox/jshn.sh"
JSHN_BIN="/usr/bin/jshn"
FLOCK_BIN="flock"
LOCK_FILE="/var/lock/flint-kick.lock"
LOCK_DIR="/var/lock/flint-kick.lock.d"
UBUS_TIMEOUT_SEC=5
DEADLINE_SEC=15
LOCK_WAIT_SEC=10
LOCK_STALE_SEC=60
MAX_OUTPUT_BYTES=65536
MAX_UNITS=64
MAX_INPUT_CHARS=4096

TAB=$(printf '\t')
CR=$(printf '\r')
NL=$(printf '\nX')
NL=${NL%X}

START_EPOCH=$(date +%s 2>/dev/null)
case $START_EPOCH in ''|*[!0-9]*) START_EPOCH=0 ;; esac

CONFIG_OK=0
UNITS_KNOWN=0
ALLOWED_UNITS=""
JSHN_OK=0
LOCK_MODE=""
LB_MACS=""
NORM_MAC=""

diag() {
    printf 'flint-kick-agent: %s\n' "$1" >&2
}

deadline_exceeded() {
    local now
    now=$(date +%s 2>/dev/null)
    case $now in ''|*[!0-9]*) return 0 ;; esac
    [ $((now - START_EPOCH)) -gt "$DEADLINE_SEC" ]
}

is_digits() {
    case $1 in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac
}

# BSS names: ^[a-z][a-z0-9_-]*$, at most 32 characters.
valid_bss() {
    [ "${#1}" -ge 1 ] && [ "${#1}" -le 32 ] || return 1
    case $1 in
        [a-z]*) ;;
        *) return 1 ;;
    esac
    case $1 in
        *[!a-z0-9_-]*) return 1 ;;
        *) return 0 ;;
    esac
}

# Unicast MAC only: all-zero, broadcast and multicast (low bit of
# the first octet set) are refused; locally administered
# (privacy) addresses are allowed. Sets NORM_MAC to the
# lower-case form.
valid_mac() {
    local hex='[0-9a-fA-F]'
    case $1 in
        $hex$hex:$hex$hex:$hex$hex:$hex$hex:$hex$hex:$hex$hex) ;;
        *) return 1 ;;
    esac
    case $1 in
        00:00:00:00:00:00) return 1 ;;
        ?[13579bBdDfF]:*) return 1 ;;
    esac
    NORM_MAC=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
    [ "${#NORM_MAC}" -eq 17 ]
}

contains_word() {
    case " $1 " in
        *" $2 "*) return 0 ;;
        *) return 1 ;;
    esac
}

trim_blanks() {
    # Sets TRIMMED to $1 without leading/trailing spaces or tabs.
    TRIMMED=$1
    while case $TRIMMED in ' '*|"$TAB"*) true ;; *) false ;; esac; do
        TRIMMED=${TRIMMED#?}
    done
    while case $TRIMMED in *' '|*"$TAB") true ;; *) false ;; esac; do
        TRIMMED=${TRIMMED%?}
    done
}

# --- configuration -------------------------------------------------

parse_config() {
    local anomaly=0 seen=0 units_valid=1 units_value=""
    local line key value size tokens tok count
    CONFIG_OK=0
    UNITS_KNOWN=0
    ALLOWED_UNITS=""
    if [ ! -f "$CONFIG_FILE" ] || [ ! -r "$CONFIG_FILE" ]; then
        diag config_error
        return
    fi
    size=$(wc -c < "$CONFIG_FILE" 2>/dev/null)
    trim_blanks "$size"
    if ! is_digits "$TRIMMED" || [ "${#TRIMMED}" -gt 6 ] ||
       [ "$TRIMMED" -gt "$MAX_OUTPUT_BYTES" ]; then
        diag config_error
        return
    fi
    while IFS= read -r line || [ -n "$line" ]; do
        case $line in *"$CR") line=${line%"$CR"} ;; esac
        trim_blanks "$line"
        line=$TRIMMED
        case $line in
            ''|'#'*) continue ;;
        esac
        case $line in
            *=*) ;;
            *) anomaly=1; continue ;;
        esac
        key=${line%%=*}
        value=${line#*=}
        trim_blanks "$key"
        key=$TRIMMED
        trim_blanks "$value"
        value=$TRIMMED
        if [ "$key" != "UNITS" ]; then
            anomaly=1
            continue
        fi
        if [ "$seen" -eq 1 ]; then
            anomaly=1
            units_valid=0
            continue
        fi
        seen=1
        units_value=$value
    done < "$CONFIG_FILE"
    if [ "$seen" -eq 0 ] || [ -z "$units_value" ]; then
        anomaly=1
        units_valid=0
    fi
    if [ "$units_valid" -eq 1 ]; then
        value=$(printf '%s' "$units_value" | tr '\t' ' ')
        case $value in
            *[!A-Za-z0-9_,\ -]*)
                anomaly=1
                units_valid=0
                ;;
        esac
    fi
    if [ "$units_valid" -eq 1 ]; then
        # Reject empty elements: leading/trailing/doubled commas,
        # ignoring spaces ("a, ,b" is an empty element too).
        tokens=$(printf '%s' "$value" | tr -d ' ')
        case $tokens in
            ''|,*|*,|*,,*)
                anomaly=1
                units_valid=0
                ;;
        esac
    fi
    if [ "$units_valid" -eq 1 ]; then
        tokens=$(printf '%s' "$value" | tr ',' ' ')
        count=0
        for tok in $tokens; do
            count=$((count + 1))
            if [ "$count" -gt "$MAX_UNITS" ] || ! valid_bss "$tok" ||
               contains_word "$ALLOWED_UNITS" "$tok"; then
                anomaly=1
                units_valid=0
                ALLOWED_UNITS=""
                break
            fi
            if [ -n "$ALLOWED_UNITS" ]; then
                ALLOWED_UNITS="$ALLOWED_UNITS $tok"
            else
                ALLOWED_UNITS=$tok
            fi
        done
        if [ "$count" -eq 0 ]; then
            anomaly=1
            units_valid=0
            ALLOWED_UNITS=""
        fi
    fi
    if [ "$units_valid" -eq 1 ]; then
        UNITS_KNOWN=1
    else
        ALLOWED_UNITS=""
    fi
    if [ "$anomaly" -eq 0 ]; then
        CONFIG_OK=1
    else
        diag config_error
    fi
}

load_jshn() {
    JSHN_OK=0
    if [ ! -r "$JSHN_SH" ] || [ ! -x "$JSHN_BIN" ]; then
        diag config_error
        return
    fi
    # Trusted system library; defines json_* functions only.
    # No redirection here: redirections on the special builtin
    # "." may persist for the rest of the script in some shells.
    . "$JSHN_SH"
    local fn
    for fn in json_init json_load json_get_keys json_get_type \
              json_get_var json_select; do
        command -v "$fn" >/dev/null 2>&1 || return
    done
    JSHN_OK=1
}

# --- locking --------------------------------------------------------

cleanup_lock() {
    if [ "$LOCK_MODE" = "mkdir" ]; then
        local pid epoch
        pid=""
        epoch=""
        if [ -r "$LOCK_DIR/started" ]; then
            read -r pid epoch < "$LOCK_DIR/started" 2>/dev/null
        fi
        # Only remove a lock that is still ours; a stale-recovered
        # lock now belongs to somebody else.
        if [ "$pid" = "$$" ]; then
            rm -rf "$LOCK_DIR" 2>/dev/null
        fi
    fi
    LOCK_MODE=""
}

acquire_lock() {
    local lock_parent=${LOCK_FILE%/*}
    [ -d "$lock_parent" ] || mkdir -p "$lock_parent" 2>/dev/null
    if command -v "$FLOCK_BIN" >/dev/null 2>&1 &&
       ( : >>"$LOCK_FILE" ) 2>/dev/null; then
        exec 9>>"$LOCK_FILE"
        if "$FLOCK_BIN" -w "$LOCK_WAIT_SEC" 9 2>/dev/null; then
            LOCK_MODE=flock
            return 0
        fi
        diag lock_timeout
        return 1
    fi
    # mkdir lock with stale recovery. The holder records
    # "<pid> <epoch>"; a lock older than LOCK_STALE_SEC (well
    # past any agent's own deadline plus ubus timeouts) is moved
    # aside atomically -- only one recoverer wins the mv -- and
    # removed.
    local waited=0 recoveries=0 pid epoch now
    while :; do
        if mkdir "$LOCK_DIR" 2>/dev/null; then
            now=$(date +%s 2>/dev/null)
            case $now in ''|*[!0-9]*) now=0 ;; esac
            printf '%s %s\n' "$$" "$now" > "$LOCK_DIR/started" 2>/dev/null
            LOCK_MODE=mkdir
            return 0
        fi
        pid=""
        epoch=""
        if [ -r "$LOCK_DIR/started" ]; then
            read -r pid epoch < "$LOCK_DIR/started" 2>/dev/null
        fi
        if ! is_digits "$epoch"; then
            # Holder died before recording its start: fall back
            # to the lock directory's mtime for staleness.
            epoch=$(stat -c %Y "$LOCK_DIR" 2>/dev/null)
        fi
        now=$(date +%s 2>/dev/null)
        case $now in ''|*[!0-9]*) now=0 ;; esac
        if is_digits "$epoch" && [ "${#epoch}" -le 12 ] &&
           [ "$now" -gt 0 ] &&
           [ $((now - epoch)) -gt "$LOCK_STALE_SEC" ] &&
           [ "$recoveries" -lt 3 ]; then
            recoveries=$((recoveries + 1))
            if mv "$LOCK_DIR" "$LOCK_DIR.stale.$$" 2>/dev/null; then
                rm -rf "$LOCK_DIR.stale.$$" 2>/dev/null
                continue
            fi
        fi
        if [ "$waited" -ge "$LOCK_WAIT_SEC" ]; then
            diag lock_timeout
            return 1
        fi
        sleep 1
        waited=$((waited + 1))
    done
}

# --- ubus / JSON ----------------------------------------------------

# $1 must be a non-empty, size-capped JSON object text that the
# jshn parser accepts. (Brace checks are shape checks only; the
# parse itself is jshn's.)
valid_json_object() {
    local t=$1
    [ -n "$t" ] || return 1
    [ "${#t}" -le "$MAX_OUTPUT_BYTES" ] || return 1
    while case $t in ' '*|"$TAB"*|"$NL"*|"$CR"*) true ;; *) false ;; esac; do
        t=${t#?}
    done
    case $t in '{'*) ;; *) return 1 ;; esac
    while case $t in *' '|*"$TAB"|*"$NL"|*"$CR") true ;; *) false ;; esac; do
        t=${t%?}
    done
    case $t in *'}') ;; *) return 1 ;; esac
    "$JSHN_BIN" -r "$1" >/dev/null 2>&1
}

# Read and strictly validate list_bans for BSS $1. On success
# LB_MACS holds the space-separated lower-case MACs (possibly
# empty: a well-formed empty array is the only "no bans").
list_bans() {
    local out rc keys type idxs idx count seen macs value
    LB_MACS=""
    out=$("$UBUS_BIN" -t "$UBUS_TIMEOUT_SEC" call "hostapd.$1" \
        list_bans 2>/dev/null)
    rc=$?
    [ "$rc" -eq 0 ] || return 1
    valid_json_object "$out" || return 1
    json_init >/dev/null 2>&1
    json_load "$out" >/dev/null 2>&1 || return 1
    json_get_keys keys 2>/dev/null
    [ "$keys" = "clients" ] || return 1
    json_get_type type clients 2>/dev/null
    [ "$type" = "array" ] || return 1
    json_select clients >/dev/null 2>&1 || return 1
    json_get_keys idxs 2>/dev/null
    count=0
    for idx in $idxs; do
        count=$((count + 1))
    done
    seen=""
    macs=""
    for idx in $idxs; do
        # jshn array indices are 1-based and canonical.
        if ! is_digits "$idx" || [ "${#idx}" -gt 6 ]; then
            json_select .. >/dev/null 2>&1
            return 1
        fi
        case $idx in 0?*) json_select .. >/dev/null 2>&1; return 1 ;; esac
        if [ "$idx" -lt 1 ] || [ "$idx" -gt "$count" ] ||
           contains_word "$seen" "$idx"; then
            json_select .. >/dev/null 2>&1
            return 1
        fi
        seen="$seen $idx"
        json_get_type type "$idx" 2>/dev/null
        if [ "$type" != "string" ]; then
            json_select .. >/dev/null 2>&1
            return 1
        fi
        json_get_var value "$idx" 2>/dev/null
        if ! valid_mac "$value" || contains_word "$macs" "$NORM_MAC"; then
            json_select .. >/dev/null 2>&1
            return 1
        fi
        if [ -n "$macs" ]; then
            macs="$macs $NORM_MAC"
        else
            macs=$NORM_MAC
        fi
    done
    json_select .. >/dev/null 2>&1
    LB_MACS=$macs
    return 0
}

# del_client for BSS $1 with JSON payload $2: exit 0 and
# parseable JSON object required; the caller still verifies by
# reading list_bans back.
del_client() {
    local out rc
    out=$("$UBUS_BIN" -t "$UBUS_TIMEOUT_SEC" call "hostapd.$1" \
        del_client "$2" 2>/dev/null)
    rc=$?
    [ "$rc" -eq 0 ] || return 1
    valid_json_object "$out"
}

# R83: the hostapd.* objects registered on ubus must be exactly
# the allowed set.
ubus_list_matches() {
    local out rc rest line suffix found count unit
    out=$("$UBUS_BIN" -t "$UBUS_TIMEOUT_SEC" list 2>/dev/null)
    rc=$?
    [ "$rc" -eq 0 ] || return 1
    [ -n "$out" ] || return 1
    [ "${#out}" -le "$MAX_OUTPUT_BYTES" ] || return 1
    found=""
    rest=$out
    while [ -n "$rest" ]; do
        case $rest in
            *"$NL"*)
                line=${rest%%"$NL"*}
                rest=${rest#*"$NL"}
                ;;
            *)
                line=$rest
                rest=""
                ;;
        esac
        case $line in *"$CR") line=${line%"$CR"} ;; esac
        case $line in
            ''|*[!A-Za-z0-9_.-]*) return 1 ;;
        esac
        case $line in
            hostapd.*)
                suffix=${line#hostapd.}
                valid_bss "$suffix" || return 1
                contains_word "$found" "$suffix" && return 1
                if [ -n "$found" ]; then
                    found="$found $suffix"
                else
                    found=$suffix
                fi
                ;;
        esac
    done
    count=0
    for unit in $found; do
        count=$((count + 1))
        contains_word "$ALLOWED_UNITS" "$unit" || return 1
    done
    for unit in $ALLOWED_UNITS; do
        contains_word "$found" "$unit" || return 1
    done
    return 0
}

# --- per-unit operations ---------------------------------------------
# Each returns 0 for unit success, 1 for unit failure. Callers
# have already checked the BSS is allowed and the deadline has
# not passed.

ban_unit() {
    # Always del_client first, even if already banned: this is
    # the refresh that extends the physical TTL, with no
    # intervening release (R82/R85).
    local payload
    payload="{\"addr\":\"$TARGET_MAC\",\"reason\":5,\"deauth\":true,\"ban_time\":$((PHYSICAL_TTL * 1000))}"
    del_client "$1" "$payload" || return 1
    list_bans "$1" || return 1
    contains_word "$LB_MACS" "$TARGET_MAC"
}

release_unit() {
    local payload
    list_bans "$1" || return 1
    # Confirmed absent: succeed without touching del_client.
    contains_word "$LB_MACS" "$TARGET_MAC" || return 0
    payload="{\"addr\":\"$TARGET_MAC\",\"reason\":5,\"deauth\":false,\"ban_time\":0}"
    del_client "$1" "$payload" || return 1
    list_bans "$1" || return 1
    if contains_word "$LB_MACS" "$TARGET_MAC"; then
        return 1
    fi
    return 0
}

# --- responses -------------------------------------------------------

emit_check() {
    # $1 status, $2 config_ok true/false, $3 units JSON, $4 error or ""
    local err=""
    [ -n "$4" ] && err=",\"error\":\"$4\""
    printf '{"status":"%s","op":"check","config_ok":%s,"units":[%s]%s}\n' \
        "$1" "$2" "$3" "$err"
}

emit_ban_release() {
    # $1 status, $2 op, $3 target JSON (quoted MAC or null),
    # $4 results JSON, $5 error or ""
    local err=""
    [ -n "$5" ] && err=",\"error\":\"$5\""
    printf '{"status":"%s","op":"%s","target_type":"mac","target":%s,"results":[%s]%s}\n' \
        "$1" "$2" "$3" "$4" "$err"
}

results_all_false() {
    # $1: space-separated requested units; sets RESULTS_JSON.
    local unit entry
    RESULTS_JSON=""
    for unit in $1; do
        entry="{\"unit\":\"$unit\",\"success\":false}"
        if [ -n "$RESULTS_JSON" ]; then
            RESULTS_JSON="$RESULTS_JSON,$entry"
        else
            RESULTS_JSON=$entry
        fi
    done
}

invalid_input() {
    diag invalid_input
    printf '{"status":"failed","op":"unknown","error":"invalid_input"}\n'
    exit 1
}

# --- input -----------------------------------------------------------

trap cleanup_lock 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if [ "${SSH_ORIGINAL_COMMAND+x}" = "x" ]; then
    RAW_INPUT=$SSH_ORIGINAL_COMMAND
else
    RAW_INPUT=""
    for arg in "$@"; do
        # Each argv element must be exactly one wire token.
        case $arg in
            ''|*' '*|*"$TAB"*|*"$NL"*) RAW_INPUT="!" ;;
        esac
        if [ "$RAW_INPUT" = "!" ]; then
            :
        elif [ -n "$RAW_INPUT" ]; then
            RAW_INPUT="$RAW_INPUT $arg"
        else
            RAW_INPUT=$arg
        fi
    done
fi

# Strict wire charset: letters, digits, space, and : . _ - only.
# This refuses newlines, tabs, quotes, wildcards and every shell
# metacharacter before tokenizing; nothing is ever eval'd.
[ "${#RAW_INPUT}" -le "$MAX_INPUT_CHARS" ] || invalid_input
case $RAW_INPUT in
    ''|*[!A-Za-z0-9\ :._-]*) invalid_input ;;
    ' '*|*' '|*'  '*) invalid_input ;;
esac
set -- $RAW_INPUT
OP=$1

TARGET_MAC=""
PHYSICAL_TTL=0
REQ_UNITS=""

case $OP in
    check)
        if [ "$#" -ne 1 ]; then
            diag invalid_input
            emit_check unknown false "" invalid_input
            exit 4
        fi
        ;;
    ban|release)
        if [ "$OP" = "ban" ] && [ "$#" -lt 4 ]; then
            diag invalid_input
            emit_ban_release failed "$OP" null "" invalid_input
            exit 1
        fi
        if [ "$OP" = "release" ] && [ "$#" -lt 3 ]; then
            diag invalid_input
            emit_ban_release failed "$OP" null "" invalid_input
            exit 1
        fi
        raw_mac=$2
        if [ "$OP" = "ban" ]; then
            raw_ttl=$3
            shift 3
        else
            raw_ttl=""
            shift 2
        fi
        for unit in "$@"; do
            if [ -n "$REQ_UNITS" ]; then
                REQ_UNITS="$REQ_UNITS $unit"
            else
                REQ_UNITS=$unit
            fi
        done
        # Duplicate requested units: refuse the whole command
        # without acting (executor contract).
        req_count=0
        seen_req=""
        dup_req=0
        for unit in $REQ_UNITS; do
            req_count=$((req_count + 1))
            if contains_word "$seen_req" "$unit"; then
                dup_req=1
            fi
            seen_req="$seen_req $unit"
        done
        if [ "$dup_req" -eq 1 ] || [ "$req_count" -gt "$MAX_UNITS" ]; then
            diag invalid_input
            results_all_false "$REQ_UNITS"
            if valid_mac "$raw_mac"; then
                emit_ban_release failed "$OP" "\"$NORM_MAC\"" \
                    "$RESULTS_JSON" invalid_input
            else
                emit_ban_release failed "$OP" null \
                    "$RESULTS_JSON" invalid_input
            fi
            exit 1
        fi
        if ! valid_mac "$raw_mac"; then
            diag invalid_input
            results_all_false "$REQ_UNITS"
            emit_ban_release failed "$OP" null "$RESULTS_JSON" invalid_input
            exit 1
        fi
        TARGET_MAC=$NORM_MAC
        if [ "$OP" = "ban" ]; then
            ttl_ok=1
            is_digits "$raw_ttl" || ttl_ok=0
            ttl=$raw_ttl
            while case $ttl in 0?*) true ;; *) false ;; esac; do
                ttl=${ttl#0}
            done
            if [ "$ttl_ok" -eq 1 ]; then
                if [ "${#ttl}" -gt 4 ] || [ "$ttl" -lt 1 ] ||
                   [ "$ttl" -gt 1800 ]; then
                    ttl_ok=0
                fi
            fi
            if [ "$ttl_ok" -eq 0 ]; then
                diag invalid_input
                results_all_false "$REQ_UNITS"
                emit_ban_release failed "$OP" "\"$TARGET_MAC\"" \
                    "$RESULTS_JSON" invalid_input
                exit 1
            fi
            PHYSICAL_TTL=$ttl
        fi
        ;;
    *)
        invalid_input
        ;;
esac

parse_config
load_jshn

if [ "$OP" = "check" ]; then
    if [ "$UNITS_KNOWN" -eq 0 ]; then
        emit_check unknown false "" config_error
        exit 4
    fi
    units_json=""
    all_ok=1
    config_ok_json=false
    error_code=""
    if ! acquire_lock; then
        for unit in $ALLOWED_UNITS; do
            entry="{\"unit\":\"$unit\",\"success\":false}"
            if [ -n "$units_json" ]; then
                units_json="$units_json,$entry"
            else
                units_json=$entry
            fi
        done
        emit_check unknown false "$units_json" lock_timeout
        exit 4
    fi
    config_ok=1
    [ "$CONFIG_OK" -eq 1 ] || config_ok=0
    [ "$JSHN_OK" -eq 1 ] || config_ok=0
    if deadline_exceeded; then
        config_ok=0
        error_code=deadline_exceeded
        diag deadline_exceeded
    elif [ "$JSHN_OK" -eq 0 ]; then
        error_code=config_error
    elif ! ubus_list_matches; then
        config_ok=0
        error_code=config_error
        diag config_error
    fi
    [ "$config_ok" -eq 1 ] && config_ok_json=true
    [ "$config_ok" -eq 1 ] || all_ok=0
    for unit in $ALLOWED_UNITS; do
        unit_ok=0
        if [ "$JSHN_OK" -eq 1 ] && ! deadline_exceeded &&
           list_bans "$unit"; then
            unit_ok=1
        fi
        if [ "$unit_ok" -eq 1 ]; then
            targets_json=""
            for mac in $LB_MACS; do
                entry="{\"type\":\"mac\",\"value\":\"$mac\"}"
                if [ -n "$targets_json" ]; then
                    targets_json="$targets_json,$entry"
                else
                    targets_json=$entry
                fi
            done
            entry="{\"unit\":\"$unit\",\"success\":true,\"targets\":[$targets_json]}"
        else
            all_ok=0
            entry="{\"unit\":\"$unit\",\"success\":false}"
        fi
        if [ -n "$units_json" ]; then
            units_json="$units_json,$entry"
        else
            units_json=$entry
        fi
    done
    if [ "$all_ok" -eq 1 ]; then
        emit_check ok "$config_ok_json" "$units_json" "$error_code"
        exit 0
    fi
    emit_check unknown "$config_ok_json" "$units_json" "$error_code"
    exit 4
fi

# ban / release
if [ "$CONFIG_OK" -eq 0 ] || [ "$UNITS_KNOWN" -eq 0 ] ||
   [ "$JSHN_OK" -eq 0 ]; then
    results_all_false "$REQ_UNITS"
    emit_ban_release failed "$OP" "\"$TARGET_MAC\"" \
        "$RESULTS_JSON" config_error
    exit 1
fi
if ! acquire_lock; then
    results_all_false "$REQ_UNITS"
    emit_ban_release failed "$OP" "\"$TARGET_MAC\"" \
        "$RESULTS_JSON" lock_timeout
    exit 1
fi
results_json=""
success_count=0
total_count=0
for unit in $REQ_UNITS; do
    total_count=$((total_count + 1))
    unit_ok=0
    if valid_bss "$unit" && contains_word "$ALLOWED_UNITS" "$unit" &&
       ! deadline_exceeded; then
        if [ "$OP" = "ban" ]; then
            ban_unit "$unit" && unit_ok=1
        else
            release_unit "$unit" && unit_ok=1
        fi
    fi
    if [ "$unit_ok" -eq 1 ]; then
        success_count=$((success_count + 1))
        entry="{\"unit\":\"$unit\",\"success\":true}"
    else
        entry="{\"unit\":\"$unit\",\"success\":false}"
    fi
    if [ -n "$results_json" ]; then
        results_json="$results_json,$entry"
    else
        results_json=$entry
    fi
done
if [ "$success_count" -eq "$total_count" ]; then
    emit_ban_release ok "$OP" "\"$TARGET_MAC\"" "$results_json" ""
    exit 0
fi
if [ "$success_count" -gt 0 ]; then
    emit_ban_release partial "$OP" "\"$TARGET_MAC\"" "$results_json" ""
    exit 1
fi
emit_ban_release failed "$OP" "\"$TARGET_MAC\"" "$results_json" ""
exit 1
