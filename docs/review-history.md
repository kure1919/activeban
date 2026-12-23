# Review history: what the R-numbers mean

Code, tests, and commit messages in this repository cite findings as
`R78`, `R99-1`, and so on. Those are identifiers from external
implementation/design reviews conducted during development. The review
documents themselves are not in this repository; this page is the index
that lets a reader of only this repository look up what each cited
number referred to, what was done about it, and where it stands now.

## How to read this page

- **Numbering is not one clean global series.** Early rounds were run
  per project (activeban and its companion detector drift2alert each
  have their own R01…), and some numbers were reused in a later round
  for a different finding. Where that happened, both meanings are
  listed and the context (file / subsystem) disambiguates. From
  roughly R47 onward the rounds covered both projects together, so a
  number means the same finding in both repositories; each repository's
  copy of this page lists the side that lives there.
- **Sources.** Entries are reconstructed from what is in this
  repository: test docstrings and check names, code comments, docs,
  and commit messages. Where the repository does not say what a number
  meant, the entry says **unverified** rather than guessing. A number
  with no row was never cited in this repository.
- **Status** is one of: *fixed* (code/test in tree), *documented*
  (procedure or contract written down), *accepted* (known residual,
  deliberately not fixed), *superseded* (later finding replaced it),
  *gate* (implemented, but a real-hardware acceptance check is still
  required before enabling), *unverified* (meaning not recoverable
  from this repository).

## R01–R21: first implementation review (identification, daemon, executors)

| ID | Finding | Response / current state |
|---|---|---|
| R01 | Identification freshness was not judged per source; a stale feed could still identify devices. | Per-source freshness in the collector/resolver. Fixed; `tests/test_review_r01_r21.py`. |
| R02 | The collector had its own IP→MAC parser, diverging from the detector's resolver. | Vendored drift2alert's resolver as `everytrust_resolver.py`, collector parser removed; interface×CIDR adoption is fail-closed. Fixed. The two resolver bodies are now kept byte-identical by a sync script and test. |
| R03 | A missing required identification feed did not stop provisional (unidentified-IP) bans; empty-vs-failed fetch was conflated. | Required-feed completeness gates provisional bans; collector distinguishes empty success from fetch failure. Fixed. |
| R04 | A provisional ban was not revoked when its executor was disabled or the target became protected. | Provisional revocation on disable/protection. Fixed. |
| R05 | Pi-hole `check` did not read back the real managed set, so partial application was invisible. | Check reads back per-instance state; partial success is distinguished and repaired/released by reconcile. Fixed; later refined by R90/R92/R94. |
| R06 | An unknown `check` result could be reported as applied. | Unknown is never applied; it stays unconfirmed and is retried. Fixed. |
| R07 | nft-wan did not verify/rebuild its table structure atomically. | Structure validation + atomic rebuild in `fw.d/activeban-ip`. Fixed; `tests/test_activeban_ip.py`. |
| R08 | nft-wan did not read back remaining ban timeouts. | Remaining timeout read via `nft -j`; drift is repaired (see also R26). Fixed. |
| R09 | Small TTL changes on re-report were not reflected to executors. | TTL changes are re-executed. Fixed. |
| R10 | nft-wan release did not verify removal and was guard-gated, so a release could silently not happen. | Release verifies removal by read-back and is not guard-gated. Fixed. |
| R11 | If a state commit's outcome was unknown, the daemon kept operating from possibly-stale memory. | Commit-unknown halt: mutating work stops until state reloads successfully. Fixed; extended by R28/R33/R43. |
| R12 | Provisional bans could merge into MAC commands out of order and revive after a human decision. | Acceptance sequence (`seq`) orders provisional merges. Fixed; extended by R23. |
| R13 | An explicitly named executor was not respected on the provisional path. | Explicit executor selection is honoured provisionally. Fixed. |
| R14 | IP-based release could hit the wrong device after address reassignment. | Attribution-conflict check refuses ambiguous IP release. Fixed. |
| R15 | An LLM verdict could be accepted without naming executors / request / generation, so a stale verdict could release a newer ban. | Verdict requires `executors` + `req` + `gen`, strictly matched. Fixed; strictness extended by R98 follow-up. |
| R16 | Provisional (MAC-unidentified) bans had no LLM verification. | Originally documented as by-design (recovery via TTL/protection/manual release). **Superseded by R98**, which added provisional verdicts. |
| R17 | Reverse IP→MAC lookup was not constrained to allowed CIDRs. | Allowed-CIDR constraint on reverse lookup, with R02's fail-closed interface×CIDR. Fixed. |
| R18 | Human takeover dropped targets whose observation was missing. | Observation-missing targets are kept through takeover. Fixed. |
| R19 | Reconcile could starve executors; a budget/rotation scheme was added. | **Superseded by R29**: per-executor reconcile threads removed the need for the budget. |
| R20 | Pi-hole IP-target enforcement needed an explicit opt-in, and release must never be gated by it. | `PIHOLE_IP_TARGETS` opt-in for IP bans; release is never gated. Fixed. |
| R21 | Deploy/collector handling could touch state or existing config, and empty-vs-failed fetch was ambiguous (grouped with R03 in the commit record). | `deploy.sh` installs code without touching state/config; collector distinguishes empty success from failure. Fixed. Exact split between R03 and R21 is **unverified** from this repository alone. |

## R22–R28: second implementation review

| ID | Finding | Response / current state |
|---|---|---|
| R22 | IP-specified bans went through provisional gating even when the IP identified to a MAC. | IP→MAC resolution first; provisional gating only when identification fails. Fixed. |
| R23 | An old provisional command could revive a ban after human takeover/release/expiry. | Per-MAC `human_seq` mark; older provisional commands are dropped at merge. Fixed. |
| R24 | Malformed executor `check` responses could be read as an empty ban set. | Strict response validation; malformed means unknown, never empty. Fixed; extended by R79/R80/R94. |
| R25 | Partially-applied targets fell out of the applied cache, losing release responsibility. | Partial targets stay recorded as partial and remain trackable. Fixed. (The persisted `not_applicable` record mentioned then was later removed in the Unit unification.) |
| R26 | Actual executor timeout drift was not repaired when the command expiry was unchanged. | Read-back drift repair with a small tolerance. Fixed. |
| R27 | Protection-set inputs (interface names, CIDRs, neighbor/lease content) were not content-validated; garbage could silently shrink the protected set. | Content validation; invalid source is rejected, legitimately empty tables stay valid, bad lease lines are counted. Fixed. |
| R28 | While commit outcome was unconfirmed (`_halted`), commands/tick could still mutate. | Mutating commands and tick reload first and are refused if reload fails; status/pending stay readable. Fixed. Note: drift2alert's R28 is a different finding (FTL next-hop attribution). |

## R29–R46: architecture, evidence, and generation management

| ID | Finding | Response / current state |
|---|---|---|
| R29 | IPC, TTL/identification tick, and physical enforcement were entangled in one thread. | Thread separation: IPC accepts/persists only, Tick maintains identification/TTL, Reconcile performs physical enforcement (later: one reconcile path, parallel per executor). Fixed; `tests/test_r29_r30.py`. Note: drift2alert's R29 is a different finding (resolver source priority). |
| R30 | Detector evidence and LLM judgement rules were mixed into the daemon; a detector could influence its own prompt. | Evidence is opaque to the daemon; `detector_id` comes from the authenticated UID; common LLM rules carry no detector vocabulary; detector rules live in external prompt files; missing prompt / unknown detector / truncated report holds automatic LLM release. Fixed. Sub-items cited in code: R30-3/R30-9/R30-12 = verification-hold conditions, R30-7/R30-8 = generation-update material key, R30-9 = `reports_truncated` recording. Other sub-number meanings are **unverified**. Note: drift2alert's R30 is a different finding (FTL pair merge / NX evidence query). |
| R31 | Cited only inside the vendored resolver: unknown `last_seen` must not be replaced with "now", or stale bindings gain a fresh lifetime. | Unknown observation time is never used for identification. Fixed in the shared resolver. (drift2alert also uses R31 for SSH remote-command quoting; context disambiguates.) |
| R32 | Verification grouping could combine bans whose judgement material differed. | Grouping only for identical material. Fixed. |
| R33 | Commit-unknown state could be overwritten from stale memory. | Halted state is not overwritten; reload is required first. Fixed. |
| R34 | The LLM could do more than return a verdict (direct release path). | LLM is verdict-only; release goes through the daemon's generation-checked contract. Fixed. |
| R35 | Identification freshness and protection-set completeness were conflated. | Per-source freshness (incl. lease expiry) is separate from protection-set completeness. Fixed. |
| R36 | A reconcile plan made stale by a command change mid-pass could still report confirmed. | Stale plan reports `confirmed=false` until the next pass converges. Fixed. |
| R37 | Invalid UTF-8 in a detector prompt could crash or silently pass verification. | Invalid prompt holds verification. Fixed. |
| R38 | Cited only inside the vendored resolver: router-neighbor table is the only identification source for routed IPv6 dynamic addresses, so it outranks DHCP leases. | Priority order in the shared resolver. Fixed/documented there. (drift2alert also uses R38 for NX-evidence completeness accounting.) |
| R39 | Cited only inside the vendored resolver: router-neighbor adoption must be constrained to configured interface×CIDR, fail-closed. | Interface map validation in the shared resolver. Fixed. (drift2alert also uses R39 for the NX-evidence total time budget.) |
| R40 | Cooldown suppression expiry and flap-count accumulation were coupled. | They are separate mechanisms. Fixed. |
| R41 | Flap accumulation was counted per executor release, not per ban episode. | Per-episode (MAC / trigger class / req) flap counting. Fixed; MAC-unit threshold refined by R96. |
| R42 | A duplicate REPORT could change verification material without a generation bump, letting an old verdict judge new material. | Material change advances generation. Fixed. |
| R43 | Commit-unknown during identification could start new physical operations from unconfirmed memory. | No new physical operations until state is confirmed. Fixed. |
| R44 | A confirmed reconcile result was published without revalidating against the current command set. | Publication revalidates against current commands. Fixed. |
| R45 | Two meanings. (a) Daemon: verify-loop did not respect the daemon's `verification_hold`. (b) Resolver: router-neighbor history helpers (48 h retention) for identifying unresolved IPv6 addresses. | (a) Fixed; hold is respected. (b) Never wired to a caller; the helpers were removed when the resolver bodies were re-unified, and the removal is pinned by `tests/test_resolver_sync.py`. |
| R46 | Ban history was treated as generation-managed material. | History is reference material only, excluded from generation management. Fixed/documented. |

## R47–R77: joint rounds with drift2alert (correlation, observations, buckets)

These rounds covered both projects. Rows below are the activeban side;
the drift2alert copy of this page has the detector side.

| ID | Finding | Response / current state |
|---|---|---|
| R47 | An LLM release could overwrite a human cooldown. | Human cooldown is never overwritten by LLM release. Fixed. |
| R48 | New observation material did not advance generation on all machine commands. | Observation material advances gen on all machine commands. Fixed. |
| R49 | Correlation forced-KEEP did not reach pre-existing commands on other executors. | Forced KEEP reaches pre-existing other-executor commands. Fixed. |
| R50 | LLM-release ineligibility did not cover the whole evaluated observation set. | Ineligibility covers the whole evaluated set. Fixed. |
| R51 | A refused provisional ban produced no unresolved notification. | Unresolved notification on provisional refusal. Fixed. |
| R52 | Observation metadata could grow without bound. | Finite observation metadata (caps). Fixed. |
| R53–R57 | Decoy-sensor findings; the activeban-side citations are in the sensor/receiver contract. | See drift2alert's page for R53/R54/R55 (bounded send queue, sensor EOF, DNS-disabled host). R56/R57 are not cited in this repository: **unverified** here. |
| R58 | Decoy receiver could treat protected/infrastructure addresses as ban targets. | Protected addresses are never ban targets (`examples/activeban-decoy-ssh`). Fixed. |
| R59 | A resent REPORT (ACK lost) could be treated as a new event. | Persistent `report_id` resend registry; duplicate resend returns the original outcome. Fixed; sender side completed by R99. |
| R60 | The empty-executor path could bypass human suppression / HOLD. | Empty-executor path respects suppression/HOLD. Fixed. |
| R61 | Cross-MAC observation prune did not advance generation. | Prune advances gen. Fixed. |
| R62 | An observation save failure still recorded the `report_id`, so a retry was treated as duplicate of a report never accepted. | Save failure does not record `report_id`; the refusal is retryable. Fixed. |
| R63–R64 | Decoy-sensor findings (unbuffered log reading; evidence port limit agreement). | See drift2alert's page. Not cited on the daemon side beyond the shared contract. |
| R65 | `observation_incomplete` could become non-finite, or fixing that dropped the LLM-release hold. | Incomplete flag is finite without dropping the hold. Fixed. |
| R66 | Duplicate/retryable response semantics were inconsistent: a duplicate of a refused report could look like success, and transient failures were not clearly retryable. | Duplicate keeps the original outcome; save failure / daemon unreachable is retryable with the same `report_id`. Fixed. |
| R67 | Sensor enablement was not respected on direct invocation / install (drift2alert side). | See drift2alert's page; cited here only as the round range. |
| R68 | After the observation-incomplete flag moved onto an existing command, a newly added executor command lost the LLM-release hold; the hold also died with the original flag holder. | Hold propagates to new commands and survives holder disappearance. Fixed. |
| R69 | A duplicate observation could revive past correlation / forced KEEP into a new episode, or break through cooldown. | Duplicate observation does neither. Fixed. |
| R70 | `install.sh` sensor stop/disable handling (drift2alert side). | See drift2alert's page. |
| R71 | A provisional IP ban merged into a MAC command did not inherit the MAC-level observation-incomplete flag, so the hold could vanish. | Merge inherits the flag; hold survives partial release / TTL expiry / permission revocation. Fixed. |
| R72 | `install.sh` systemctl error classification (drift2alert side). | See drift2alert's page. |
| R73 | Unresolved-bucket cleanup used event-time identification instead of current identification. | Cleanup uses `resolve_current()`; past attribution stays event-time. Fixed in drift2alert + shared resolver; activeban's collector later adopted `resolve_current()` for fresh identification with equivalence tests. |
| R74 | An observation-incomplete flag past its retention could be captured/propagated back to life by a new REPORT. | Expired flags never revive; valid flags keep propagating; latest incomplete time wins. Fixed. |
| R75 | Retired unresolved buckets could resurrect on re-collection (drift2alert side). | See drift2alert's page. |
| R76 | Observation-incomplete expiry silently resolved the LLM-release hold by time alone, without a generation bump. | Flag removal and gen bump happen in the same state-change transaction; occurrence also bumps gen; no material change, no bump. Fixed. |
| R77 | Fractional DNS observation timestamps were truncated, resurrecting retired buckets (drift2alert side). | See drift2alert's page. |

## R78–R86: flint-kick (Wi-Fi kick) design review

| ID | Finding | Response / current state |
|---|---|---|
| R78 | If SSH forced-command restrictions do not hold on an AP, falling back to a plain root key would grant a full shell. | No unrestricted-key fallback, ever: per-AP dedicated keys, pinned `known_hosts`, forced command only; if restrictions do not hold, remove the key line and stop deployment. Implemented; gate **passed 2026-12-19** on both production APs before enabling (`docs/flint-kick.md` §6). |
| R79 | Malformed `list_bans` output could be read as "no bans" (empty set). | Strict observation validation: exit code, size cap, JSON shape, canonical unicast MACs, no duplicates; only a well-formed empty array means no bans; no grep fallback. Fixed in the agent. |
| R80 | Agent responses were not validated against the request (exit code vs status, op/target echo, unit set, boolean types). | Strict response validation in the executor; a violating AP is distrusted without discarding healthy APs. Fixed. |
| R81 | Executor/agent timeouts and late execution: a timed-out ban/release can land after a newer decision. | Bounded waits everywhere (ubus `-t`, agent deadline, SSH timeout, executor timeout); timeout is failure, next CHECK re-judges. Late-execution overtaking is an **accepted** residual, bounded by the physical TTL cap (R86) and the next reconcile; no fencing/sequence management. |
| R82 | External (unowned) bans on a BSS must not be adopted or released, and ban/release must act only on daemon-named units. | Named units only; discovering an external ban never makes it self-applied; flint-kick runs with `release_unowned: false`. Fixed. See also R87 for executors where unowned release *is* wanted. |
| R83 | The observed unit set could silently shrink (missing BSS, enumeration failure). | Expected unit set is the completeness contract (`FLINT_UNITS` / agent `UNITS`); an allowed BSS missing from ubus or an enumeration failure is `config_ok: false` / unknown, never silently dropped. BSSes on the AP outside the allowed set are deliberately excluded SSIDs and are normal. Fixed. |
| R84 | MAC/TTL/argument validation at the agent boundary. | Strict parsing of `SSH_ORIGINAL_COMMAND`, unicast-MAC and TTL validation, no shell expansion (`set -f`, no `eval`). Fixed. (The number itself is not cited in the current tree; the validation it required is in `fw.d/flint-kick-agent.sh`.) |
| R85 | RELEASE could deauthenticate unnecessarily, and refresh must not release before re-banning. | Release checks `list_bans` first and skips `del_client` when absent; ban always re-bans without an intervening release. Fixed. |
| R86 | hostapd `ban_time` wraps at 32 bits, so a long physical TTL can silently become short/negative. | Verified on real hardware. Physical TTL (grace included) capped at 1,800 s; `refresh_ban_on_reconcile: true` re-executes self-applied bans each reconcile cycle to extend them. A refresh missed past physical expiry leaves a gap: **accepted**, documented in `docs/flint-kick.md`. |

## R87–R98: Unit-interface implementation review

| ID | Finding | Response / current state |
|---|---|---|
| R87 | Executors with no physical TTL (Pi-hole) could strand an unowned ban forever if the result of a ban was unknown, because external bans are left alone. | Per-executor `release_unowned` boolean (default false, strict validation): true executors also release unowned bans in their dedicated area; false executors (flint-kick) never do. Fixed. |
| R88 | A confirmed ban/release result could be lost if saving it failed, dropping release responsibility. | Confirmed results are kept in `_pending_applied` and persisted before new work next cycle. Fixed. |
| R89 | nft-wan ignored the SSH exit code when the JSON verdict looked fine. | SSH exit code and JSON verdict must agree. Fixed. |
| R90 | Pi-hole check verified group membership but not that the blocking mechanism itself was in effect. | Check/ban verify group enabled, deny-all regex present/enabled/assigned only to the ban group; otherwise `effective: false`. Fixed. |
| R91 | Timeout defaults were inconsistent: daemon could give up before bundled executors finished. | Daemon default 30 s, longer than Pi-hole (24 s) and nft-wan SSH (25 s) budgets; shorter configuration loses the guarantee and is documented as such. Fixed. |
| R92 | Pi-hole unit IDs were URLs, so changing an instance address orphaned its applied records. | Stable instance names via `PIHOLE_INSTANCES`; old `PIHOLE_URLS` is rejected fail-closed. Fixed. |
| R93 | Retiring an executor by deleting its registry entry stranded self-applied (and, for `release_unowned`, unowned) bans. | Documented retirement procedure: `enabled: false` with registry/command/config kept, drain to completion, only then delete. Documented in `docs/integration.md`; drain behaviour is tested. |
| R94 | Malformed Pi-hole API responses could be read as empty sets. | Central validation of groups/domains/clients; malformed data makes that unit unobservable, never empty; ban/release validate before mutating. Fixed in the Pi-hole executor tests. |
| R95 | Not cited in this repository. | **Unverified.** |
| R96 | Flap threshold was judged per trigger class, not per MAC. | HOLD judgement uses the MAC-unit total across classes; cooldown/severity/human rules unchanged. Fixed. |
| R97 | Invalid `trigger_classes` configuration / unregistered triggers failed silently or prevented startup. | Startup validation with warning logs; invalid class falls back to normal, daemon still starts; unregistered trigger warns and is treated as normal; non-string trigger is refused. Fixed, incl. follow-up for non-string class values. |
| R98 | Provisional IP bans had no LLM post-verification (the old R16 exclusion). | Provisional bans enter pending/verdict flow, distinguished by `provisional_id`, MAC explicitly unidentified, verdict strictly matched on `provisional_id` + `req` + `gen` + executor; KEEP does not extend TTL; RELEASE removes only that provisional command. Fixed, incl. follow-up strict `gen` typing. Supersedes R16. |

## R99–R106: REPORT delivery, deployment, HTTP, evidence, flint-kick acceptance

| ID | Finding | Response / current state |
|---|---|---|
| R99 | A retryable REPORT refusal could be recorded as delivered by the sender, losing the event. | Sender classifies responses (accepted / definitively refused / retryable-or-unknown); retryable keeps the outbox row / records no suppression; `report_id` assigned at generation and resent verbatim. Fixed on the drift2alert side; daemon side is R99-1. |
| R99-1 | The daemon's state-unconfirmed refusal carried no `retryable` flag, so senders treated a transient failure as a definitive refusal. | Refusal now returns `retryable: true` (+ `accepted: []`); regression test drives a real halted daemon through the sender path. Fixed. |
| R99-2 | Fastlane pending `report_id` reuse window was extended by every resend, so a new burst could be swallowed as a duplicate of an old one. | Window is measured from first generation, not latest resend. Fixed on the drift2alert side. |
| R100 | Deployment procedure did not back up the complete previous generation, and rollback could delete live files when a backup was missing. | Procedure-only fix in the deployment sheet (not in this repository): back up the whole previous generation, stop REPORT senders before drain, restore a generation as a set, delete only on an explicit ABSENT record. Follow-up R100-1 covered backup-failure detection (pipefail/manifest verification) the same way. Documented outside this repo; no code change. |
| R101 | Authenticated HTTP followed redirects, so a 302 could carry credentials to another host or downgrade https→http, bypassing URL/TLS validation. | Automatic redirects are refused for credential-bearing requests (Nextcloud, Pi-hole, LLM; drift2alert Nextcloud likewise); a redirect is a delivery/unit failure. Fixed. |
| R102 | NIGHT evidence collection waits before the REPORT is sent, delaying the ban. | Bounded wait explicitly **accepted** and documented (batch detection; existing collection cannot substitute); evidence failure never blocks the REPORT. See drift2alert's page. |
| R103 | NIGHT evidence completeness flags hid missing-domain queries, and the prompt described any total mismatch as a lower bound. | `unnamed_queries` is explicit; completeness requires it to be zero; excess total is inconsistency, not a lower bound; prompt updated. Fixed on the drift2alert side. |
| R104 | Pi-hole executor test crashed on direct run: `importlib.util` used without import. | Explicit import added. Fixed. |
| R105 | flint-kick agent required non-empty JSON stdout from `del_client`; a successful RPC returning no data would be reported as failure and never read back, breaking applied-record/refresh/release. | Exit 0 with empty stdout is accepted and the verdict comes from the `list_bans` read-back; non-zero exit and non-JSON output still fail; CHECK validation unchanged. Fixed in code; gate **passed 2026-12-19** during flint-kick acceptance on both APs (`docs/flint-kick.md` §3.4). |
| R106 | The agent's mkdir-based lock had a stale-recovery race, and flock failure fell back to it, so two agents could drive ubus concurrently. | `flock` is a hard dependency; mkdir/stale-recovery lock removed; missing/unopenable/timed-out lock fails without any ubus operation. Fixed; gate **passed 2026-12-19** on both APs (§3.2; BusyBox flock has no `-w`, agent retries `-n`). |

## R107–R108: keep-notification duplication and its deploy script

Origin: on 2026-12-20 a home device was banned for a
new-destination burst; each re-report with a changed domain count
(39 → 40) invalidated the LLM verification, so re-verification ran
and the "ban kept" notification was sent again at 00:07 and 02:07.
The operator flagged the duplicate notices the next morning. The
first fix (`739a74f`) notified a keep verdict only once per ban
episode, tracked per executor command; R107 and R108 are reviews
of that fix and of its deployment script.

| ID | Finding | Response / current state |
|---|---|---|
| R107 | Keep-notification suppression was scoped to the verdict's executor group, so one ban (`req`) verified in separate material groups — or merged from a provisional ban carrying the same `req` — still notified once per group. | Suppression unit is MAC × `req`: the first keep marks every machine command of that `req` (verified state still changes only for the verdict targets), partial release keeps the suppression on survivors, and a provisional→MAC merge inheriting the `req` also inherits `keep_notified` (verified is not inherited; re-verification still runs, and a flip to release still notifies). Fixed; regression tests in `tests/test_r29_r30.py`. |
| R108 | The one-off deploy script for that fix rolled back only on verify failure; under `set -e`, a failed second install or a failed `systemctl restart` exited with new files in place, and missing old files were silently skipped in the backup. | Procedure-only fix (script not in this repository): update-only with both old files present and backed up before install, every post-install failure routed through one rollback (restore both files, restart, verify), rollback failure reported explicitly with non-zero exit, policy.json permission forcing kept as a documented exception with failures fatal, `state.json` backed up but never auto-restored. Mock-tested (normal, install/restart/verify/permission failure, rollback failure). Documented outside this repo; no code change. |

## R109–R110: decoy scan escalation review

Origin: the operator's intent for the decoy sensor was "high-risk
port = immediate BAN, many ports in a short window = scan = BAN",
but warn/record contacts never escalated. Scan escalation by
distinct-port count (`scan_distinct_ports`, default 5) was added
2026-12-23 (`abdf63b`); R109 and R110 review that change.

| ID | Finding | Response / current state |
|---|---|---|
| R109 | The sensor added `evidence.trigger`, but the SSH receiver enforces an exact evidence key set, so **every** REPORT — ban-port ones included — was refused as `bad evidence`. Unit tests on both sides passed; the combination was untested. | `trigger` is no longer sent; it stays in the local audit log. Wire contract unchanged, fixed trigger/TTL untouched. Receiver reason reworded to cover scan reports. Contract test pins the exact evidence key set on the sensor side. Fixed. |
| R110 | `scan_distinct_ports` was converted per event with `int()`: 0/negative/1.9 turned a single warn contact into a REPORT; null/non-numeric crashed the detection loop on first contact. Config example lacked the key and described the old behaviour. | Threshold validated once at startup (int, 2..65535, bool rejected); bad config fails loudly at init. Config example and comments updated. Fixed. |

## Numbers with no entry above

R53–R57, R63–R64, R67, R70, R72, R75, R77, R95, R100, R102, R103 are
primarily drift2alert-side or procedure-side; they are listed where
this repository cites them and explained in full in drift2alert's
`docs/review-history.md`. Any other missing number was not cited in
this repository and its meaning is **unverified** from here.
