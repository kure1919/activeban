#!/usr/bin/env python3
"""everytrust_resolver — vendored copy of drift2alert's resolver.py.

Provenance: copied verbatim (below this header) from
kure1919/drift2alert resolver.py at commit 8e5f7c9
("router neighbor history retention (R45)", 2026-12-09).

Why vendored: activeban and drift2alert are separate repositories and
must run independently (detector host vs daemon host), but IP->MAC identification
must not diverge between detection and enforcement (implementation
review R02). The long-term plan is to extract this into a shared
everytrust-resolver repository pinned by full commit hash from both
projects; until then this copy is the shared code.

Sync method: when drift2alert's resolver.py changes, re-copy it here,
update the provenance commit above, and run both test suites
(drift2alert tests/ and activeban tests/). Do not edit the vendored
body locally; fixes belong upstream in drift2alert first, then sync.

2026-12-17: local-prefix lookup failure handling synced with
drift2alert commit 006182c (identical change applied to both copies).
Note the bodies have otherwise diverged since the copy above:
router-neighbor history (R45) exists only here, Resolver.resolve_current
(R73) only upstream, and the provenance commit predates drift2alert's
history rewrite, so it no longer resolves there.

Note: MAC addresses in this module are lowercase. Callers that use
uppercase MACs (activeban) must normalize at the boundary.
"""

import ipaddress
import json
import logging
import os
import re
import subprocess
from dataclasses import dataclass
from typing import Optional

log = logging.getLogger(__name__)

_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")

# 解決の優先順位（小さいほど優先）。STALE な neighbor は「確認済み」と
# 同等に扱わないため、静的マッピングよりも後ろに置く。
# ftl_client は Pi-hole FTL の network テーブル由来（同一セグメントの
# 実トラフィック観測）。SLAAC / プライバシーアドレス / DHCPv6 の ULA は
# DHCPv4 リースに載らないため、これが唯一の同定源になる（2026-12-06、
# RA の DNS 広告を Pi-hole ULA へ切り替えた結果、未解決 ULA が量産
# されたことへの対処）。ただし FTL の network テーブルは現在の
# パケットで確認した結果ではなく、古い対応が残り得る。新しい同定手段は
# 既存手段で解決できない端末を補完するためにあり、既存の正しい同定を
# 上書きしない（R29）ため、DHCP リースより後ろに置く。
# router_neighbor はルーター（ゲートウェイ）の ARP/NDP テーブル由来。L3 越し
# （VLAN 分割後）の IPv6 動的アドレス（SLAAC / プライバシーアドレス）は
# DHCP リースにも FTL（同一セグメント限定）にも載らないため、これが
# 唯一の同定源になる（R38）。実トラフィックで確認された対応なので
# DHCP リースより前に置くが、取得時刻はテーブル読み取り時刻であって
# 端末との通信確認時刻ではない（R41）。STALE は新鮮扱いせず、
# ローカル neighbor の STALE と同じ最下位に置く。
PRIORITY = {"neighbor": 0, "router_neighbor": 1, "dhcp_lease": 2,
            "ftl_client": 3, "router_neighbor_history": 3.5,
            "static": 4,
            "neighbor_stale": 5, "router_neighbor_stale": 5}

# router neighbor 履歴の保持期間（R45）。プライバシーアドレスは回転し、
# NDP エントリは FAILED 化して MAC が引けなくなる。最新テーブルだけでは
# クエリ集計時点で帰属できないため、観測した対応をこの期間だけ保持し、
# イベント時刻が観測の前後窓内にある場合に帰属させる。
ROUTER_NEIGH_HISTORY_SECONDS = 48 * 3600

# FTL 由来の対応が「ルーター越し」の集約である兆候: 同一 MAC が異常に
# 多くの IP に紐付く。VLAN 分割後はルーテッド越しの全クライアントが
# ゲートウェイ MAC で FTL に載るため、そのまま観測にすると全端末が
# ゲートウェイの身元に誤帰属する。ただし IP 個数だけでは次ホップ判定は
# 成立しない（R28）: 少数端末の VLAN では閾値未満で誤帰属し、正常な
# IPv6 端末は一時アドレス込みで閾値を超え得る。主条件は管理者指定の
# direct_networks（Pi-hole と同一セグメントの CIDR）と next_hop_macs
# で、この閾値は direct_networks 未設定時のフォールバック防御に限る。
FTL_NEXT_HOP_THRESHOLD = 8

# FTL 対応の有効期間（lastSeen から）。過去ログへの適用範囲
# （NEIGHBOR_WINDOW_SECONDS）とは別の概念なので定数を分ける（R32）。
# 初期値は窓と同じ25時間。lastSeen の更新頻度を実測したら調整する。
FTL_BINDING_TTL_SECONDS = 25 * 3600

# neighbor は「今」のテーブルであり、観測時刻よりずっと古い出来事を
# 語る資格はない。収集ウィンドウ（24時間）+ 余裕を超えて古いイベント
# は、時刻つきの情報源（スナップショット・静的マッピング）だけで
# 決める。現在の neighbor で過去の確定済み帰属を塗り替えないための
# 下限（R13）。ウィンドウ内のイベントには従来通り neighbor が効く
# （ベストエフォートの同定は維持する）。
# 窓の内側では neighbor がリースより優先されるため、再収集のたびに
# 判定が変わり得る。それでも確定済みデータが動かないのは merge()
# 側の不動性（R17: id_hourly の記録済み帰属は書き換えず、それに
# 触れる集約は学習から外す）が担保する。つまりこの窓が決めるのは
# 「まだ確定していない帰属へのベストエフォートが届く範囲」だけ
# であり、被害は窓の狭さではなく確定の不動性で封じる（R19）。
NEIGHBOR_WINDOW_SECONDS = 25 * 3600

# 端末の MAC ではあり得ない値（fastlane の従来検証 _NULL_MACS と
# 揃える）。解決の境界で一括して弾き、どの経路から来た候補でも
# 不正な MAC を返さない（R14）。
_INVALID_MACS = frozenset({"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"})


def _valid_mac(mac):
    return bool(mac) and bool(_MAC_RE.match(mac)) \
        and mac not in _INVALID_MACS

_FRESH_STATES = {"REACHABLE", "DELAY", "PROBE", "NOARP", "PERMANENT"}
_DEAD_STATES = {"FAILED", "INCOMPLETE", "NONE"}


def normalize_ip(text):
    """IP アドレス表記を正規化する（R42）。

    IPv6 は同じアドレスでも表記が揺れる（ゼロ圧縮・先行ゼロ・大文字）。
    Pi-hole とルーターで表記が違うと文字列完全一致の検索が外れるため、
    登録側と検索側の両方でこの形に揃える。不正な文字列はそのまま返す
    （検証は呼び出し側の責務で、ここで握り潰さない）。
    """
    try:
        return str(ipaddress.ip_address(str(text).strip()))
    except ValueError:
        return str(text)


@dataclass(frozen=True)
class AddressBindingObservation:
    network_scope: str
    ip_address: str
    mac_address: str
    source: str                  # neighbor / dhcp_lease / static / neighbor_stale
    observed_at: int
    lease_expires_at: Optional[int]   # リース満了 epoch。無期限・非リースは None
    snapshot_id: str

    def __post_init__(self):
        object.__setattr__(self, "ip_address",
                           normalize_ip(self.ip_address))


def _valid_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


class ScopeMap:
    """IP -> network_scope の対応表（管理者指定の CIDR リスト）。

    scope は CIDR そのものではなく管理者が付けた識別子。異なる
    アドレス空間に同じ CIDR が存在し得るため、未解決観測のキーは
    (scope, IP) で持ち、scope の付け方は運用側に委ねる。
    """

    def __init__(self, entries=None, default="default"):
        self.nets = []
        for e in entries or []:
            if not isinstance(e, dict):
                continue
            try:
                net = ipaddress.ip_network(str(e.get("cidr", "")), strict=False)
            except ValueError:
                continue
            self.nets.append((net, str(e.get("scope") or "default")))
        self.default = default or "default"

    def scope_for(self, ip):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return self.default
        for net, scope in self.nets:
            if addr.version == net.version and addr in net:
                return scope
        return self.default


# ---------------------------------------------------------------- パース

def parse_dnsmasq_leases(text, observed_at, snapshot_id, scope=""):
    """dnsmasq のリースファイルを観測に変換する。戻り値は (観測, 不良行数)。

    行形式: <満了epoch> <MAC> <IP> <ホスト名> <クライアントID>
    満了 0 は無期限リースとして lease_expires_at=None に正規化する。
    """
    obs = []
    bad = 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 3:
            bad += 1
            continue
        mac = parts[1].lower()
        ip = parts[2]
        if not _MAC_RE.match(mac) or not _valid_ip(ip):
            bad += 1
            continue
        try:
            expiry = int(parts[0])
        except ValueError:
            bad += 1
            continue
        obs.append(AddressBindingObservation(
            scope, ip, mac, "dhcp_lease", observed_at,
            expiry if expiry > 0 else None, snapshot_id))
    return obs, bad


def parse_static_map(text):
    """静的マッピングを読む。JSON オブジェクト {ip: mac} か「IP MAC」行形式。

    1件も読めない非空テキストは ValueError（設定ミスを黙って空にしない）。
    """
    text = text.strip()
    if not text:
        return {}
    out = {}
    if text.startswith("{"):
        raw = json.loads(text)
        if not isinstance(raw, dict):
            raise ValueError("static map JSON must be an object")
        items = raw.items()
    else:
        items = []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.replace(",", " ").split()
            if len(parts) >= 2:
                items.append((parts[0], parts[1]))
    for ip, mac in items:
        mac = str(mac).lower()
        if _valid_ip(str(ip)) and _MAC_RE.match(mac):
            out[normalize_ip(ip)] = mac
    if not out:
        raise ValueError("static map has no valid entries")
    return out


def parse_neigh_json(text, local_prefixes=None):
    """`ip -j neigh show` の JSON を (fresh, stale) の {ip: mac} に変換する。

    - lladdr が無い・形式が違う行は捨てる（IPv6 は対象外。NDP は別段）。
    - FAILED / INCOMPLETE は候補にしない。
    - STALE のみのエントリは stale 側へ。新鮮な状態が1つでもあれば fresh。
    - 直接接続セグメント（local_prefixes）内のアドレスだけを残す
      （他インタフェース越しに学んだエントリの混入を防ぐ）。
      local_prefixes=None は「取得失敗で不明」、[] は「正常に取得できたが
      IPv4 セグメント無し」。どちらも候補なし（fail-closed）で、
      「絞り込みなし」には決して倒さない。有効なプレフィックスが
      1つも無い場合も同じ。
    """
    fresh, stale = {}, {}
    nets = []
    for p in local_prefixes or []:
        try:
            nets.append(ipaddress.ip_network(p, strict=False))
        except ValueError:
            pass
    if not nets:
        return fresh, stale
    try:
        entries = json.loads(text)
    except Exception:
        return fresh, stale
    if not isinstance(entries, list):
        return fresh, stale
    for e in entries:
        if not isinstance(e, dict):
            continue
        dst = e.get("dst") or ""
        mac = (e.get("lladdr") or "").lower()
        if not _MAC_RE.match(mac):
            continue
        try:
            addr = ipaddress.ip_address(dst)
        except ValueError:
            continue
        if addr.version != 4:
            continue
        if not any(addr in n for n in nets):
            continue
        states = e.get("state") or []
        if isinstance(states, str):
            states = [states]
        states = {str(s).upper() for s in states}
        if states & _DEAD_STATES:
            continue
        if states & _FRESH_STATES:
            fresh[normalize_ip(dst)] = mac
        elif "STALE" in states:
            stale[normalize_ip(dst)] = mac
    return fresh, stale


def _local_prefixes():
    """自ホストのインタフェースが持つ IPv4 プレフィックス一覧。

    取得に成功すれば list（IPv4 アドレスが無ければ空 list、それは正常）。
    失敗（コマンド実行不能・タイムアウト・非0終了・JSON 不正/構造不正）
    なら None を返してログに残す。失敗を空 list に潰すと、呼び出し側が
    「絞り込みなし」と解釈して同定候補が直接接続セグメント外へ広がる
    ため、正常な空結果とは必ず区別する。
    """
    try:
        proc = subprocess.run(
            ["ip", "-j", "addr"], capture_output=True, text=True, timeout=30)
    except Exception as e:
        log.warning("resolver: local prefix lookup failed (%s); "
                    "neighbor candidates dropped", e)
        return None
    if proc.returncode != 0:
        log.warning("resolver: `ip -j addr` exited %d (%s); "
                    "neighbor candidates dropped",
                    proc.returncode, (proc.stderr or "").strip()[:200])
        return None
    try:
        ifaces = json.loads(proc.stdout)
        if not isinstance(ifaces, list):
            raise ValueError("top level is not a list")
        prefixes = []
        for iface in ifaces:
            if not isinstance(iface, dict):
                raise ValueError("interface entry is not an object")
            addr_info = iface.get("addr_info") or []
            if not isinstance(addr_info, list):
                raise ValueError("addr_info is not a list")
            for info in addr_info:
                if not isinstance(info, dict):
                    raise ValueError("addr_info entry is not an object")
                if info.get("family") != "inet" or not info.get("local"):
                    continue
                # 不正な local/prefixlen を黙って落とすとセグメントが
                # 欠けたまま絞り込むことになるので、取得失敗として扱う。
                addr = ipaddress.ip_address(info["local"])
                prefixlen = info.get("prefixlen", 32)
                if addr.version != 4 or not isinstance(prefixlen, int) \
                        or not 0 <= prefixlen <= 32:
                    raise ValueError("bad inet addr_info: %r" % (info,))
                prefixes.append("%s/%s" % (info["local"], prefixlen))
    except Exception as e:
        log.warning("resolver: `ip -j addr` output unusable (%s); "
                    "neighbor candidates dropped", e)
        return None
    return prefixes


def neigh_tables():
    """実機の neighbor テーブルを (fresh, stale) で返す。

    neighbor 取得・ローカルプレフィックス取得のどちらが失敗しても
    この情報源だけを落として空を返す（他の情報源は止めない）。
    """
    prefixes = _local_prefixes()
    if prefixes is None:
        return {}, {}
    try:
        proc = subprocess.run(
            ["ip", "-j", "neigh", "show"],
            capture_output=True, text=True, timeout=30)
    except Exception as e:
        log.warning("resolver: neighbor table lookup failed (%s); "
                    "neighbor candidates dropped", e)
        return {}, {}
    if proc.returncode != 0:
        log.warning("resolver: `ip -j neigh show` exited %d (%s); "
                    "neighbor candidates dropped",
                    proc.returncode, (proc.stderr or "").strip()[:200])
        return {}, {}
    return parse_neigh_json(proc.stdout, prefixes)


def neigh_observations(observed_at, scope=""):
    """実機の neighbor テーブルを観測の列にする。"""
    fresh, stale = neigh_tables()
    obs = [AddressBindingObservation(scope, ip, mac, "neighbor",
                                     observed_at, None, "neigh")
           for ip, mac in sorted(fresh.items())]
    obs += [AddressBindingObservation(scope, ip, mac, "neighbor_stale",
                                      observed_at, None, "neigh")
            for ip, mac in sorted(stale.items())]
    return obs


def _neigh_entries(text):
    """neighbor テーブルの生エントリ列 [(dst, dev, mac, states)] を返す。

    `ip -j neigh show` の JSON と `ip neigh show` のテキストの両対応。
    OpenWrt の ip は ip-tiny の場合 JSON 出力が無いため、コレクタが
    どちらで取得しても読めるようにする。
    """
    text = (text or "").strip()
    if not text:
        return []
    if text.startswith("["):
        try:
            raw = json.loads(text)
        except Exception:
            return []
        out = []
        for e in raw:
            if not isinstance(e, dict):
                continue
            states = e.get("state") or []
            if isinstance(states, str):
                states = [states]
            out.append((e.get("dst") or "", e.get("dev") or "",
                        (e.get("lladdr") or "").lower(),
                        {str(s).upper() for s in states}))
        return out
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        dst = parts[0]
        dev = mac = ""
        states = set()
        i = 1
        while i < len(parts):
            tok = parts[i]
            if tok == "dev" and i + 1 < len(parts):
                dev = parts[i + 1]
                i += 2
            elif tok == "lladdr" and i + 1 < len(parts):
                mac = parts[i + 1].lower()
                i += 2
            else:
                # router / proxy 等のフラグと末尾の NUD 状態がここに来る
                states.add(tok.upper())
                i += 1
        out.append((dst, dev, mac, states))
    return out


def parse_router_neigh(text, interface_map):
    """ルーターの neighbor テーブルを (fresh, stale) の {ip: mac} に変換する。

    interface_map は {インタフェース名: [CIDR, ...]} の管理者指定（R39）。
    対象インタフェースに載り、かつそのインタフェースの CIDR に含まれる
    アドレスだけを採用する。WAN 側やトランジットの次ホップを端末 MAC
    として取り込まないための主条件で、未指定・全て不正なら情報源ごと
    無効化する（R36 と同じ fail-closed。推測で緩めない）。
    リンクローカル（fe80::/10）はインタフェーススコープが無いと区別
    できないため対象外（R40）。目的は ULA/GUA の端末同定。
    """
    fresh, stale = {}, {}
    nets = {}
    for dev, cidrs in (interface_map or {}).items():
        parsed = []
        for cidr in cidrs or []:
            try:
                parsed.append(ipaddress.ip_network(str(cidr), strict=False))
            except ValueError:
                continue
        if parsed:
            nets[str(dev)] = parsed
    if not nets:
        return fresh, stale
    for dst, dev, mac, states in _neigh_entries(text):
        if dev not in nets or not _MAC_RE.match(mac):
            continue
        try:
            addr = ipaddress.ip_address(dst)
        except ValueError:
            continue
        if addr.is_link_local or addr.is_multicast \
                or addr.is_unspecified or addr.is_loopback:
            continue
        if not any(addr in n for n in nets[dev]):
            continue
        if states & _DEAD_STATES:
            continue
        if states & _FRESH_STATES:
            fresh[normalize_ip(dst)] = mac
            stale.pop(normalize_ip(dst), None)
        elif "STALE" in states and normalize_ip(dst) not in fresh:
            stale[normalize_ip(dst)] = mac
    return fresh, stale


def router_neigh_observations(text, fetched_at, now, interface_map,
                              freshness_seconds=3600, scope=""):
    """ルーター neighbor テーブルを観測の列にする。

    fetched_at はコレクタが取得に成功した時刻（ファイル mtime）。
    取得が止まったら古いテーブルを現在時刻の情報として取り込まず、
    freshness_seconds を超えたら情報源ごと落とす（R41。lease-feed の
    mtime 契約と同じ）。観測時刻は fetched_at であって now ではない。
    """
    if fetched_at <= 0 or now - fetched_at > freshness_seconds:
        return []
    if fetched_at > now + 300:
        # 大幅に未来の mtime は採用しない（R43、R37 と同じ構造）。
        # now へ切り詰めると、未来時刻に追いつくまで読むたびに
        # 新鮮な取得として扱われ続ける。数分の時刻ずれだけ吸収する。
        return []
    if fetched_at > now:
        fetched_at = now
    fresh, stale = parse_router_neigh(text, interface_map)
    obs = [AddressBindingObservation(scope, ip, mac, "router_neighbor",
                                     fetched_at, None, "router-neigh")
           for ip, mac in sorted(fresh.items())]
    obs += [AddressBindingObservation(scope, ip, mac,
                                      "router_neighbor_stale",
                                      fetched_at, None, "router-neigh")
            for ip, mac in sorted(stale.items())]
    return obs


def router_neigh_history_observations(history, now, scope="",
                                      retention_seconds=
                                      ROUTER_NEIGH_HISTORY_SECONDS):
    """保持済み router neighbor 対応 {ip: {mac, last_seen}} を観測列にする。

    有効期限は last_seen + retention。期限を過ぎた対応は候補にしない
    （lease_expires_at フィールドを有効期限として使う）。
    """
    out = []
    for ip, rec in sorted((history or {}).items()):
        try:
            last_seen = int(rec["last_seen"])
            mac = str(rec["mac"]).lower()
        except (KeyError, TypeError, ValueError):
            continue
        if last_seen <= 0 or last_seen > now + 300:
            continue
        if now - last_seen > retention_seconds:
            continue
        out.append(AddressBindingObservation(
            scope, ip, mac, "router_neighbor_history", last_seen,
            last_seen + retention_seconds, "router-neigh-history"))
    return out


def merge_router_neigh_history(history, observations, now,
                               retention_seconds=
                               ROUTER_NEIGH_HISTORY_SECONDS):
    """現在の router neighbor 観測を履歴へ取り込み、期限切れを落とす。

    戻り値は新しい履歴 dict（入力は変更しない）。同じ IP に新しい MAC が
    観測されたら上書きする（再割当ての追随）。
    """
    out = {}
    for ip, rec in (history or {}).items():
        try:
            last_seen = int(rec["last_seen"])
        except (KeyError, TypeError, ValueError):
            continue
        if now - last_seen <= retention_seconds:
            out[normalize_ip(ip)] = {"mac": str(rec["mac"]).lower(),
                                     "last_seen": last_seen}
    for o in observations:
        if o.source not in ("router_neighbor", "router_neighbor_stale"):
            continue
        cur = out.get(o.ip_address)
        if cur is None or o.observed_at >= cur["last_seen"]:
            out[o.ip_address] = {"mac": o.mac_address,
                                 "last_seen": o.observed_at}
    return out


def ftl_observations(client_info, now, scope="",
                     direct_networks=None, next_hop_macs=None):
    """FTL の client_info（{ip: {name, mac, last_seen}}）を観測の列にする。

    - MAC 形式が正しい対応だけを採る（FTL の "ip-..." 仮置きや空は除外）。
    - 観測時刻（FTL lastSeen）が不明・不正・0以下の対応は同定に使わない
      （R31）。現在時刻で補完すると、更新されていない古い対応の有効期限
      だけが取り込むたびに延長される（R07 と同じ構造）。
    - direct_networks（Pi-hole と同一セグメントの CIDR 列）が指定されれば、
      その範囲内の IP の対応だけを採る（R28 の主条件）。ルーテッド越しの
      端末は範囲外なので、次ホップ MAC に紐付く IP が1件でも誤帰属しない。
      未指定の場合はフォールバックとして、同一 MAC が
      FTL_NEXT_HOP_THRESHOLD を超える IP に紐付く対応を丸ごと捨てる。
    - next_hop_macs に挙げた MAC の対応は常に対象外（ルーター自身の
      正当な IP は静的マッピング等で解決する）。
    - 有効期限は観測時刻 + FTL_BINDING_TTL_SECONDS。プライバシー
      アドレスの再利用は事実上起きないため、窓内の誤帰属リスクは小さい。
    """
    nets = []
    for cidr in direct_networks or []:
        try:
            nets.append(ipaddress.ip_network(str(cidr), strict=False))
        except ValueError:
            continue
    if direct_networks and not nets:
        # 設定はあるが全て不正: 閾値フォールバックへ黙って弱体化させず、
        # FTL 情報源そのものを無効化する（R36）。設定ミスで防御条件が
        # 緩む方向に倒れるのが最悪の形。
        return []
    excluded = {str(m).lower() for m in next_hop_macs or []}
    bindings = []
    per_mac = {}
    for ip, entry in (client_info or {}).items():
        if not isinstance(entry, dict):
            continue
        mac = str(entry.get("mac") or "").lower()
        if not _valid_mac(mac) or not _valid_ip(str(ip)):
            continue
        if mac in excluded:
            continue
        try:
            observed_at = int(entry.get("last_seen") or 0)
        except (TypeError, ValueError):
            continue
        if observed_at <= 0:
            continue
        if nets:
            addr = ipaddress.ip_address(str(ip))
            if not any(addr.version == n.version and addr in n
                       for n in nets):
                continue
        bindings.append((str(ip), mac, observed_at))
        per_mac[mac] = per_mac.get(mac, 0) + 1
    obs = []
    for ip, mac, observed_at in bindings:
        if not nets and per_mac[mac] > FTL_NEXT_HOP_THRESHOLD:
            continue
        if observed_at > now + 300:
            # 大幅に未来の lastSeen は採用しない（R37）。現在時刻への
            # 切り詰めは、未来時刻に追いつくまで収集のたびに鮮度を
            # 延長し続ける。数分の時刻ずれだけ吸収する。
            continue
        if observed_at > now:
            observed_at = now
        obs.append(AddressBindingObservation(
            scope, ip, mac, "ftl_client", observed_at,
            observed_at + FTL_BINDING_TTL_SECONDS, "ftl"))
    return obs


# ---------------------------------------------------------------- スナップショット

class SnapshotStore:
    """DHCP リーススナップショットのファイルストア。

    1スナップショット=1ファイル（JSON）。取り込みは一時ファイルに書いて
    os.replace で原子的に差し替えるため、途中で死んでも最終正常
    スナップショットは壊れない。パース・検証に失敗した取り込みは例外に
    して、ストア側の状態を一切変えない。
    """

    def __init__(self, directory, freshness_seconds=3600,
                 retention_seconds=48 * 3600):
        self.dir = directory
        self.freshness_seconds = int(freshness_seconds)
        self.retention_seconds = int(retention_seconds)
        self.last_bad_lines = 0   # 直近の取り込みで弾いた行数（R09）
        self._index_cache = None  # (fetched_at, snapshot_id) 列のキャッシュ
        self._load_cache = {}     # snapshot_id -> dict（R10）

    # -- 取り込み ------------------------------------------------------
    def ingest_text(self, text, fetched_at):
        """リーステキストを取り込む。検証 NG なら ValueError（ストア不変）。

        fetched_at は「外部取得が成功した時刻」でなければならない
        （リースファイルの mtime を使う契約。呼び出し側の実行時刻で
        代用すると、取得が死んでも鮮度が延び続ける）。同じ fetched_at
        で同一内容の再取り込みは既存スナップショットを返し、ファイルを
        増やさない。
        """
        nonempty = any(ln.strip() for ln in text.splitlines())
        obs, bad = parse_dnsmasq_leases(text, fetched_at, "")
        self.last_bad_lines = bad
        if nonempty and not obs:
            raise ValueError(
                "lease snapshot rejected: no valid lines (%d bad)" % bad)
        bindings = [
            {"ip": o.ip_address, "mac": o.mac_address,
             "lease_expires_at": o.lease_expires_at} for o in obs
        ]
        last = self.last_good()
        if last is not None and last.get("fetched_at") == fetched_at \
                and last.get("bindings") == bindings:
            return last["snapshot_id"]
        snapshot_id = "dhcp-%d" % fetched_at
        n = 1
        while os.path.exists(self._path(snapshot_id)):
            n += 1
            snapshot_id = "dhcp-%d-%d" % (fetched_at, n)
        data = {
            "snapshot_id": snapshot_id,
            "fetched_at": fetched_at,
            "bindings": bindings,
        }
        os.makedirs(self.dir, exist_ok=True)
        tmp = os.path.join(self.dir, ".tmp-%d" % os.getpid())
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, self._path(snapshot_id))
        self._index_cache = None
        self._load_cache[snapshot_id] = data
        self._prune(fetched_at)
        return snapshot_id

    def ingest_file(self, path, fetched_at):
        """ファイルから取り込む。読めなければ OSError（ストア不変）。"""
        with open(path, encoding="utf-8", errors="replace") as f:
            return self.ingest_text(f.read(), fetched_at)

    # -- 参照 ----------------------------------------------------------
    def _path(self, snapshot_id):
        return os.path.join(self.dir, snapshot_id + ".json")

    def _index(self):
        """(fetched_at, snapshot_id) の昇順リスト。ファイル名から読む。

        実行内ではキャッシュし、IP ごとの解決で毎回ディレクトリ走査と
        JSON 読み込みが走らないようにする（取り込み・剪定で無効化）。
        """
        if self._index_cache is not None:
            return self._index_cache
        out = []
        try:
            names = os.listdir(self.dir)
        except OSError:
            return out
        for name in names:
            m = re.match(r"(dhcp-(\d+)(?:-\d+)?)\.json$", name)
            if m:
                out.append((int(m.group(2)), m.group(1)))
        out.sort()
        self._index_cache = out
        return out

    def _load(self, snapshot_id):
        if snapshot_id in self._load_cache:
            return self._load_cache[snapshot_id]
        try:
            with open(self._path(snapshot_id), encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return None
        self._load_cache[snapshot_id] = data
        return data

    def snapshot_at(self, ts):
        """ts 以前で最新のスナップショット（dict）。無ければ None。"""
        cand = None
        for fetched_at, snapshot_id in self._index():
            if fetched_at <= ts:
                cand = snapshot_id
            else:
                break
        return self._load(cand) if cand else None

    def last_good(self):
        """最終正常スナップショット（鮮度は問わない）。無ければ None。"""
        idx = self._index()
        return self._load(idx[-1][1]) if idx else None

    def observations_at(self, ts, scope=""):
        """ts 時点で有効な DHCP 由来の観測を返す。

        使うのは ts 以前で最新のスナップショット。ただしスナップショット
        が鮮度上限より古ければ DHCP 情報は無効として空を返す（他の
        情報源へのフォールバックは Resolver 側の優先順位で行う）。
        リース自体の満了を過ぎた対応も候補から外す。
        """
        snap = self.snapshot_at(ts)
        if not snap:
            return []
        if ts - snap["fetched_at"] > self.freshness_seconds:
            return []
        out = []
        for b in snap.get("bindings", []):
            exp = b.get("lease_expires_at")
            if exp is not None and exp <= ts:
                continue
            out.append(AddressBindingObservation(
                scope, b["ip"], b["mac"], "dhcp_lease",
                snap["fetched_at"], exp, snap["snapshot_id"]))
        return out

    def _prune(self, now):
        idx = self._index()
        cutoff = now - self.retention_seconds
        pruned = False
        for fetched_at, snapshot_id in idx[:-1]:  # 最新は常残す
            if fetched_at < cutoff:
                try:
                    os.unlink(self._path(snapshot_id))
                    self._load_cache.pop(snapshot_id, None)
                    pruned = True
                except OSError:
                    pass
        if pruned:
            self._index_cache = None


# ---------------------------------------------------------------- 解決

class Resolver:
    """観測の列 + スナップショット + 静的マッピングから IP->MAC を解決する。

    同一入力・同一時刻に対して結果は決定的（優先順位で一意に決まる）。
    競合（有効な候補同士で MAC が食い違う）は self.conflicts に記録する。
    """

    def __init__(self, observations=(), store=None, static_map=None,
                 scope_map=None, default_scope="default",
                 neighbor_window_seconds=NEIGHBOR_WINDOW_SECONDS):
        self._observations = list(observations)
        self.store = store
        self.static_map = {normalize_ip(k): v
                           for k, v in (static_map or {}).items()}
        self.scopes = ScopeMap(scope_map, default_scope)
        self.neighbor_window_seconds = neighbor_window_seconds
        self.conflicts = []

    def scope_for(self, ip):
        return self.scopes.scope_for(ip)

    def _candidates(self, ip, ts):
        out = []
        for o in self._observations:
            if o.ip_address != ip:
                continue
            # neighbor は現在のテーブル: 観測時刻から収集ウィンドウを
            # 超えて古いイベントには使わない（R13）。過去の出来事は
            # その時刻のスナップショットが決める。
            if o.source in ("neighbor", "neighbor_stale", "ftl_client",
                            "router_neighbor", "router_neighbor_stale",
                            "router_neighbor_history") \
                    and o.observed_at - ts > self.neighbor_window_seconds:
                continue
            out.append(o)
        if self.store is not None:
            # observations_at はスナップショット全件を返すので、対象 IP
            # に一致する観測だけを候補にする（他 IP のリースが混入すると
            # 無関係な MAC を返したり、偽の競合になったりする）。
            out += [o for o in self.store.observations_at(
                ts, self.scope_for(ip)) if o.ip_address == ip]
        mac = self.static_map.get(ip)
        if mac:
            out.append(AddressBindingObservation(
                self.scope_for(ip), ip, mac, "static", ts, None, "static"))
        # 形式不正・全ゼロ・ブロードキャストの候補と、リース満了を
        # 過ぎた候補は、優先順位を付ける前に除外する（R14）
        return [o for o in out
                if _valid_mac(o.mac_address)
                and (o.lease_expires_at is None or o.lease_expires_at > ts)]

    def resolve(self, ip, ts):
        """(ip, ts) の MAC を返す。引けなければ None（捏造しない）。"""
        ip = normalize_ip(ip)
        cands = self._candidates(ip, ts)
        if not cands:
            return None
        cands.sort(key=lambda o: PRIORITY.get(o.source, 99))
        top = cands[0]
        for o in cands[1:]:
            if o.mac_address != top.mac_address:
                self.conflicts.append({
                    "ip": ip, "ts": ts,
                    "chosen": {"source": top.source, "mac": top.mac_address},
                    "rejected": {"source": o.source, "mac": o.mac_address},
                })
        return top.mac_address

    def resolve_many(self, ip_ts):
        """{ip: イベント時刻} を {ip: mac}（解決できた分だけ）に変換する。"""
        out = {}
        for ip, ts in ip_ts.items():
            mac = self.resolve(ip, ts)
            if mac:
                out[ip] = mac
        return out
