# Advanced DNS – failure mode and effects analysis (FMEA)

*Deutsche Fassung: [FMEA.de.md](FMEA.de.md)*

Scope: version 0.1.0, provider IONOS (DNS API), DSM 7. Severity (S),
occurrence (O) and detection (D) are rated 1 (low) to 5 (high) after the
mitigation; RPN = S × O × D. "Test" names the automated test that covers the
mitigation (`tests/test_core.py`) or the manual check in Virtual DSM (vDSM).

| # | Failure mode | Effect | Cause | Mitigation | S | O | D | RPN | Test |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Shared carrier IPv4 published as A record | IPv4 clients wait until timeout | DS-Lite / CGNAT line, echo services report the carrier address | A is written only with verdict "reachable": public address seen outside **and** the router reports the same public WAN address over UPnP | 4 | 1 | 2 | 8 | `test_classify`, `test_dslite_…`, vDSM |
| 2 | A record removed although IPv4 is reachable | Service unreachable for IPv4-only clients | Short IPv4 outage, router briefly reports an empty WAN address | Removal only after `delete_after` (default 3) "unreachable" checks in a row, at least 60 s apart; router must report "Connected"; "unknown" never removes; per record "keep" option; every removal logged with the old address and notified | 4 | 1 | 2 | 8 | `test_dslite_…`, `test_keep_mode_never_deletes`, `test_classify` |
| 3 | Router does not answer UPnP | Existing CGNAT A record stays | UPnP status information switched off, other router | Verdict "unknown", A untouched, UI hint how to enable it or set the IPv4 mode by hand | 3 | 3 | 2 | 18 | `test_unknown_verdict_leaves_a_alone` |
| 4 | Echo services disagree or lie | Wrong A record | Broken or manipulated service | Two HTTPS services must agree; a wrong answer is only published if the router reports the same address | 4 | 1 | 2 | 8 | `test_classify` (echo_mismatch) |
| 5 | Temporary privacy IPv6 published | AAAA breaks when the address expires | Several addresses per interface | Temporary, deprecated, tentative and DAD-failed addresses excluded; EUI-64/static preferred; the published address is kept while valid | 3 | 1 | 2 | 6 | `test_pick_skips_temporary_…`, `test_prefer_published` |
| 6 | IPv6 of a container or tunnel published | AAAA points to an unreachable address | docker/veth/bridge/tunnel interfaces have global addresses | These interfaces are skipped; the interface with the IPv6 default route wins; explicit interface choice possible | 3 | 1 | 2 | 6 | `test_pick_skips_…`, `test_pick_iface` |
| 7 | NAS loses its IPv6 address for a while | AAAA would be removed | Router restart, prefix renewal | Missing IPv6 never removes an AAAA record; status "no global IPv6" | 3 | 2 | 1 | 6 | `test_missing_ipv6_keeps_aaaa` |
| 8 | New IPv6 prefix not published quickly | Name points to the old prefix | Prefix change by the provider | Addresses are watched every 30 s, a change triggers a run at once; TTL 60 by default | 3 | 2 | 1 | 6 | `test_prefix_change_updates` |
| 9 | API key leaks | Attacker can change the DNS zone | Logs, process list, UI, error texts | Key stored in `var/secrets/<id>.json` (0600, package user); CGI reads it from the request body; HTTPS in-process (no curl command line); never returned to the UI or logged; errors carry only status and IONOS error code | 5 | 1 | 2 | 10 | `test_secret_never_in_files_or_status`, vDSM process check |
| 10 | Non-administrator or cross-site request changes settings | DNS changed by someone else | CSRF, other DSM users | POST only, custom header `X-ADVDNS`, DSM session check (authenticate.cgi), membership in `administrators` | 5 | 1 | 2 | 10 | vDSM (403 without session/header, `guest` refused) |
| 11 | Provider overloaded by retries | Rate limit, account blocked | Errors retried in a tight loop | Exponential backoff 1 → 60 min, `Retry-After` honoured, writes only on change, provider read at most every `verify_interval` | 2 | 1 | 2 | 4 | `test_server_error_retries_soon`, `test_rate_limit`, `test_update_only_on_change` |
| 12 | Wrong or revoked key retried forever | Log noise, provider lockout | Key deleted at IONOS | 401/403 back off 6 h, one notification, state reset when the key is changed | 2 | 2 | 1 | 4 | `test_auth_failure_backs_off` |
| 13 | Several AAAA/A records for one name replaced | Extra records the user wanted are gone | Name shared with other hosts | Documented: Advanced DNS owns A/AAAA of the configured names; PATCH replaces them in one step and the old values are logged | 3 | 2 | 2 | 12 | `test_multiple_aaaa_replaced` |
| 14 | Record changed although disabled at the provider | Deliberate switch-off undone | User disabled it in the IONOS panel | Disabled records are never changed; status "disabled at the provider" | 2 | 1 | 1 | 2 | `test_disabled_record_untouched` |
| 15 | Another record touched | Wrong DNS entry changed | API filter behaves differently | Records are filtered again by exact name and type before any change | 5 | 1 | 2 | 10 | `test_dslite_…` (other record untouched) |
| 16 | Two runs at the same time | Duplicate records, lost state | Service run and "Update now" overlap | Exclusive `flock` on `run.lock`; config writes take the same lock | 3 | 1 | 2 | 6 | vDSM (service + manual runs) |
| 17 | Run crashes | Service stops updating | Unexpected data, bug | Each run is wrapped; the service loop logs `run_crashed` and continues; DSM shows the service state | 3 | 1 | 2 | 6 | review |
| 18 | Config or state file damaged | Wrong decisions | Power loss while writing | Atomic write (temp file, fsync, rename); unreadable state starts fresh, unreadable config means no records (nothing is changed) | 3 | 1 | 2 | 6 | review |
| 19 | Old updater still running | Two updaters fight, A record comes back | domain-connect-dyndns or DSM DDNS left active | README: switch the old client off first; the log shows every change with the old value; verify interval re-reads the records | 4 | 3 | 2 | 24 | manual (handover step) |
| 20 | Python missing or too old | Package does not work | Very old DSM 7 build | preinst refuses to install without Python ≥ 3.8 | 2 | 1 | 1 | 2 | vDSM install |
| 21 | IONOS changes its API | Updates fail | API change | Unexpected answers are errors (`bad_response`), nothing is written; backoff and notification | 3 | 2 | 1 | 6 | review |
| 22 | "Update now" pressed repeatedly to force a removal | A removed too early | Impatient user | Checks count toward `delete_after` only when 60 s apart | 3 | 1 | 1 | 3 | review |
| 23 | Log or notifications flood | Disk use, ignored alerts | Long outage | Log rotated at 512 KB (2 files); notification only on the first failure and on removals | 1 | 2 | 1 | 2 | review |
| 24 | Data left after uninstall | Key remains on the NAS | Uninstall without "delete data" | Uninstall dialog offers deletion (default on); records at the provider stay untouched | 2 | 2 | 1 | 4 | vDSM (`preuninst` with the wizard flag) |
| 25 | Service runs, but DSM thinks it is stopped | A second service starts, or an update leaves the old one running | `service.pid` deleted | The service rewrites its pid file every few seconds; start/stop/status also find the service through `/proc` | 3 | 1 | 1 | 3 | vDSM (pid file removed, stop, start twice) |
| 26 | Name resolves on the internet but not at home | LAN devices get no address, services fail with lookup errors | Router DNS rebind protection drops answers pointing into the home network (the NAS's global IPv6 counts) | After each run the name is asked at the router and a public resolver; public has it, router answers NOERROR without data, but resolves a control name outside the home network (one.one.one.one) → warning; a router that returns that record type for no name at all is reported as "check skipped", not as rebind in the overview and log with the exception to set | 3 | 3 | 1 | 9 | `test_rebind_protection_detected_and_cleared`, `test_resolver_without_aaaa_is_no_rebind`, vDSM, real FRITZ!Box/1.1.1.1 parser check |
| 27 | Disks never go to sleep | Noise, wear, power use | State written to the data volume on every check; unchanged chmod updates the inode | Working state in RAM (`/dev/shm/advdns-<package>`, private, owner checked); the data volume is written only when the durable part of the state changes; chmod only when the mode differs; streak capped; root CLI drops privileges before loading modules so it uses the same RAM state and lock | 2 | 1 | 2 | 4 | `test_quiet_runs_do_not_write_the_data_volume`, `test_lasting_dslite_stops_changing_state`, vDSM (`/proc/<pid>/io` write_bytes 0 over 7 min) |
| 28 | A name of another device is moved to the NAS | That device is no longer reachable by name | Name ticked in the list of existing names without noticing where it pointed | The list shows the current A/AAAA values of every name and warns when the AAAA points to an address that is not the NAS's; names already managed cannot be ticked again | 3 | 2 | 2 | 12 | `test_hosts_lists_existing_names`, dev UI |
| 29 | Port sharing opens a device by mistake | A service becomes reachable from the internet | Wrong device or port chosen | Every change is shown before saving with an explicit warning; the target list marks this NAS; the FRITZ!Box may ask for a confirmation on the box; every change is logged; IPv4 sharings on DS-Lite are flagged as useless | 4 | 2 | 2 | 16 | `test_sharing_add_switch_remove`, vDSM job |
| 30 | FRITZ!Box password leaks or a fake box gets it | Router settings changed by others | Logs, process list, man-in-the-middle | Password only in secrets/ (0600), never sent (digest/PBKDF2); certificate pinned at saving, a different certificate stops before any byte is sent; jobs carry no password | 5 | 1 | 2 | 10 | `test_cgi_job_and_secrets`, code review |
| 31 | Change hangs waiting for the confirmation | UI waits forever, change half done | Nobody at the box | Background job with 2-minute limit, authenticator code field (a wrong code is reported and can be retried), cancel button, the box's own confirmation is stopped; "lost" jobs are reported after 5 minutes | 2 | 2 | 1 | 4 | `test_second_factor_not_given`, `test_authenticator_code`, `test_authenticator_through_job`, vDSM |
| 32 | Rebind exception set wrongly | Network settings of the box changed | Form fields guessed | Not automated: only a diagnosis of the field names (no values, read only) until the real page is known | 4 | 1 | 1 | 4 | `test_page_fields_names_only` |

## Residual risks

- **Router reports a wrong WAN address** (firmware bug): the verdict relies on
  it. Removal needs several consistent checks, and the per-record "keep"
  setting turns removal off completely.
- **The API key can do more than DNS updates**: IONOS keys are not limited to
  single zones. Anyone with root on the NAS can read it; DSM backups of the
  package data contain it.
- **Second NAT or VPN for outgoing traffic**: reported as "unknown"; A records
  are then left alone and the IPv4 mode can be set by hand.
- **No inbound reachability test**: Advanced DNS cannot test from outside
  whether a port is open; "reachable" means "the router has this public IPv4".
