<h1 align="center">Advanced DNS for Synology DSM</h1>

<p align="center">
  <img src="assets/icon.svg" width="128" alt="Advanced DNS logo">
</p>

[Deutsche Version](README.de.md)

A clean dynamic DNS updater for Synology DSM 7, built for today's lines:
**IPv6 first, and never an IPv4 that nobody can reach.**

Many cable and fibre lines (DS-Lite, carrier-grade NAT) no longer have an own
public IPv4 address. The IPv4 a website sees belongs to the provider and is
shared by many customers; nothing gets in over it. Classic DynDNS clients
still write that address into the A record, so every IPv4 client waits until
it times out, while the AAAA record (IPv6) would have worked. Advanced DNS
detects this and leaves the A record out, or removes it.

## Features

- **AAAA from the NAS itself**: the NAS's own stable global IPv6 address, not
  the router's and not a temporary privacy address. Optionally a fixed
  interface, or the interface identifier of another device in the same /64.
- **A only when reachable**: the IPv4 seen from the internet is compared with
  the WAN address the router reports over UPnP. On DS-Lite or CGNAT the router
  has none (or a 192.0.0.0/29 or 100.64.0.0/10 address), so no A record is
  published, and an existing one is removed (per record: remove or keep).
- **Careful removal**: only after several checks in a row (default 3, at
  least a minute apart); if reachability cannot be determined, A records are
  never touched.
- **Updates only on change**: without a local change the provider is read at
  most once an hour (adjustable); IPv6 changes are noticed within 30 seconds.
- **Resolution check (DNS rebind)**: after each run the names are looked up
  through the router and a public resolver. Many routers (FRITZ!Box,
  dnsmasq, Unbound) hide answers that point into the home network, and the
  NAS's own global IPv6 counts as home network: devices at home then get no
  address although the record is right. Advanced DNS warns and explains the
  exception to set (FRITZ!Box: *DNS Rebind Protection*).
- **Lets the disks sleep**: the service keeps its working state in RAM
  (`/dev/shm`) and writes to the data volume only when something changes (a
  new address, a status or an error). Measured in Virtual DSM: 0 bytes
  written to the disks over several quiet check intervals. Checks themselves
  only use the network.
- **Retries with backoff** (1 → 60 minutes, `Retry-After` honoured; 6 hours
  for a rejected key) and DSM notifications on errors and removals.
- **Status and log in DSM**: overview of the connection and every record,
  readable event log, "Update now".
- **Several names per account**, several accounts. The form for new records
  reads the names that already have A/AAAA records in the DNS account and
  lists them to tick (names already managed are marked; a name whose AAAA
  points to another device gets a warning); new subdomains can be added in
  the same step, one per line, with shared settings.
- **Anonymized view**: the eye button next to the page title masks addresses
  and names everywhere (overview, records, zones, log), e.g. for screenshots.
- **Safe key storage**: the API key is stored readable only by the package,
  never shown again, never logged and never passed on a command line.
- **Provider interface**: providers are small modules
  (`src/lib/advdns/providers/`). Version 0.1 ships IONOS; Cloudflare, Hetzner,
  deSEC, INWX, DuckDNS and generic DynDNS2/RFC 2136 are planned.
- English and German user interface; the appearance follows the operating
  system (light or dark) unless set otherwise.

## How the IPv4 decision works

| Seen from outside | Router WAN (UPnP) | Verdict | A record |
|---|---|---|---|
| public address X | X | reachable | set to X |
| public address X | empty, 192.0.0.0/29 | not reachable (DS-Lite) | removed* |
| public address X | 100.64.0.0/10 or private | not reachable (CGNAT) | removed* |
| CGNAT/private address | – | not reachable | removed* |
| none, IPv6 works | – | not reachable (IPv6 only) | removed* |
| public address X | no answer | unknown | unchanged |
| public address X | other public address | unknown (VPN?) | unchanged |
| two services disagree | – | unknown | unchanged |

\* after `delete_after` checks in a row, or kept if the record is set to
"keep". The verdict can also be set by hand in Settings.

On a FRITZ!Box the WAN address is only reported when *Home Network ›
Network › Network Settings › Transmit status information over UPnP* is on.

## FRITZ!Box (optional)

Without a login, Advanced DNS already asks a FRITZ!Box over UPnP whether it
uses a DS-Lite tunnel (`X_AVM_DE_GetDsliteStatus`) – the clearest sign that
the IPv4 cannot be reached.

With a login (tab *FRITZ!Box*; a FRITZ!Box user with the right "FRITZ!Box
settings") it can also:

- show the type of the internet connection (DS-Lite, carrier-grade NAT,
  dual stack), the UPnP status information and whether the router hides
  published names (DNS rebind protection),
- switch on the UPnP status information (TR-064),
- list, add, switch and remove port sharings for IPv4 and IPv6, for the NAS
  (for example HTTPS on port 443 to the DSM reverse proxy) or another device
  (web interface, the same fields the FRITZ!Box page sends).

The box's own certificate is pinned when the login is saved; the password is
never sent (HTTP digest for TR-064, PBKDF2 challenge for the web interface)
and is stored like the DNS keys. Changes the FRITZ!Box wants confirmed show
the instructions: enter the code from the authenticator app (if one is set up
on the box), press a button on the box or dial a code. They run as a
background job and wait up to two minutes; a wrong code can be corrected.
TR-064 (only used for the UPnP switch) offers button and telephone only. Setting DNS rebind exceptions is
not automated yet; a diagnosis button shows the field names of the network
settings page (no values) so it can be added safely.

## IONOS

Advanced DNS uses the official IONOS DNS API
(<https://developer.hosting.ionos.de/docs/dns>). Create an API key at
<https://developer.hosting.ionos.de/keys> and paste the complete key
(`prefix.secret`). The IONOS DynDNS endpoint is deliberately not used: it is
called over IPv4 and its effect on existing A records is not documented.

Advanced DNS manages the A and AAAA records of the names you enter. If a name
has several records of one type, they are replaced by the one address (the
old values are logged). Records disabled in the IONOS panel are left alone.

## Installation

1. Download `AdvancedDNS-<version>-noarch.spk`.
2. DSM: **Package Center › Manual Install**, choose the file, accept the
   third-party notice.
3. **Switch off any other DynDNS updater for the same names first** (DSM
   *External Access › DDNS*, other packages or containers). Two updaters
   overwrite each other.
4. Open Advanced DNS, add the IONOS key under *DNS accounts*, then add the
   names under *Records*.

Requires DSM 7 with its built-in Python 3.8 or newer (checked on install).

## Command line (SSH)

```
advanced-dns run [--force]   one update run now
advanced-dns status          configuration and state as JSON (no secrets)
advanced-dns log [N]         last N log events
```

## Security

- The web API accepts only POST requests from signed-in DSM administrators
  with the custom header `X-ADVDNS` (CSRF protection).
- Everything runs as the unprivileged package user, never as root.
- API keys are in `/var/packages/AdvancedDNS/var/secrets/` (mode 0600). They
  are sent from the browser once, in the request body, and used inside the
  Python process; they never appear in the process list, the log or the UI.
- Only the Python standard library is used; no third-party code.

## Project layout

```
src/bin/advanced-dns          command line and service
src/lib/advdns/               engine, address detection, providers
src/ui/                       DSM app (index.html, app.js, api.cgi, i18n)
package/                      SPK scripts, icons, descriptions, uninstall dialog
tests/                        unit/integration tests, mock server, dev UI
docs/FMEA.md                  failure mode and effects analysis
```

## Building

```
./build.sh                    # -> dist/AdvancedDNS-<version>-noarch.spk
tools/render-icons.sh         # PNG icons from assets/icon.svg
```

## Tests

```
python3 -m unittest discover -s tests -v   # 48 tests, mock IONOS API and DNS, no network
python3 tests/check_i18n.py                # translation catalogs
python3 tests/dev_env.py 8098              # UI with mock data on http://127.0.0.1:8098
```

The tests run with Python 3.8 (as on DSM) and newer. The package was tested
in Virtual DSM 7.4.1 against the mock server: install, service start as the
package user, API with DSM authentication checks, DS-Lite detection, AAAA
creation and the delayed removal of the unreachable A record.

## Status and limitations

Beta (0.1). Not tested yet:

- a real IONOS zone (only the mock; the live API was reached only with a
  dummy key, which it rejected with 401 as expected),
- a real NAS with native IPv6 (the IPv6 detection was tested with recorded
  `/proc/net/if_inet6` data),
- routers other than the FRITZ!Box answer format (the UPnP request is the
  standard `GetExternalIPAddress`),
- DSM 7.0–7.3, the DSM GUI window with a real DSM sign-in, the uninstall
  dialog, DSM notifications,
- languages other than English and German.

See [docs/FMEA.md](docs/FMEA.md) for the failure analysis.

## License

GPL-3.0, see [LICENSE](LICENSE).
