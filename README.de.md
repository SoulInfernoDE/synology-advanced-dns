<h1 align="center">Advanced DNS für Synology DSM</h1>

<p align="center">
  <img src="assets/icon.svg" width="128" alt="Logo von Advanced DNS">
</p>

[English version](README.md)

Ein sauberer DynDNS-Updater für Synology DSM 7, gebaut für heutige Anschlüsse:
**IPv6 zuerst, und nie eine IPv4, die niemand erreichen kann.**

Viele Kabel- und Glasfaseranschlüsse (DS-Lite, Carrier-Grade-NAT) haben keine
eigene öffentliche IPv4-Adresse mehr. Die IPv4, die eine Website sieht,
gehört dem Anbieter und wird von vielen Kunden geteilt; darüber kommt nichts
herein. Klassische DynDNS-Clients schreiben diese Adresse trotzdem in den
A-Eintrag, also wartet jeder IPv4-Client bis zur Zeitüberschreitung, obwohl
der AAAA-Eintrag (IPv6) funktioniert hätte. Advanced DNS erkennt das und lässt
den A-Eintrag weg oder entfernt ihn.

## Funktionen

- **AAAA von der NAS selbst**: die eigene stabile globale IPv6-Adresse der
  NAS, nicht die des Routers und keine temporäre Privacy-Adresse. Wahlweise
  eine feste Schnittstelle oder der Schnittstellen-Anteil eines anderen Geräts
  im selben /64.
- **A nur, wenn erreichbar**: Die von außen gesehene IPv4 wird mit der
  WAN-Adresse verglichen, die der Router über UPnP meldet. Bei DS-Lite oder
  CGNAT hat der Router keine (oder eine Adresse aus 192.0.0.0/29 bzw.
  100.64.0.0/10), also wird kein A-Eintrag veröffentlicht und ein vorhandener
  entfernt (pro Eintrag: entfernen oder behalten).
- **Vorsichtiges Entfernen**: erst nach mehreren Prüfungen hintereinander
  (Standard 3, jeweils mindestens eine Minute auseinander); lässt sich die
  Erreichbarkeit nicht feststellen, bleiben A-Einträge unberührt.
- **Aktualisierung nur bei Änderung**: Ohne lokale Änderung wird der Anbieter
  höchstens einmal pro Stunde gelesen (einstellbar); IPv6-Änderungen fallen
  innerhalb von 30 Sekunden auf.
- **Auflösungsprüfung (DNS-Rebind)**: Nach jedem Lauf werden die Namen über
  den Router und einen öffentlichen Resolver nachgeschlagen. Viele Router
  (FRITZ!Box, dnsmasq, Unbound) verbergen Antworten, die ins Heimnetz zeigen,
  und die eigene globale IPv6 der NAS zählt als Heimnetz: Geräte zu Hause
  bekommen dann keine Adresse, obwohl der Eintrag stimmt. Advanced DNS warnt
  und nennt die nötige Ausnahme (FRITZ!Box: *DNS-Rebind-Schutz*).
- **Lässt die Festplatten schlafen**: Der Dienst hält seinen Arbeitszustand
  im Arbeitsspeicher (`/dev/shm`) und schreibt nur dann auf das Datenvolume,
  wenn sich etwas ändert (neue Adresse, Status oder Fehler). In Virtual DSM
  gemessen: 0 Bytes auf die Platten über mehrere ruhige Prüfintervalle. Die
  Prüfungen selbst nutzen nur das Netzwerk.
- **Wiederholungen mit Backoff** (1 → 60 Minuten, `Retry-After` wird
  beachtet; 6 Stunden bei abgelehntem Schlüssel) und DSM-Benachrichtigungen
  bei Fehlern und Entfernungen.
- **Status und Protokoll in DSM**: Übersicht über Verbindung und jeden
  Eintrag, verständliches Ereignisprotokoll, „Jetzt aktualisieren“.
- **Mehrere Namen pro Konto**, mehrere Konten. Das Formular für neue
  Einträge liest die Namen, die im DNS-Konto schon A-/AAAA-Einträge haben, und
  listet sie zum Ankreuzen (schon verwaltete Namen sind markiert; zeigt der
  AAAA-Eintrag eines Namens auf ein anderes Gerät, erscheint eine Warnung);
  neue Subdomains lassen sich im selben Schritt eintragen, eine pro Zeile, mit
  gemeinsamen Einstellungen.
- **Anonymisierte Ansicht**: Das Augen-Symbol neben dem Seitentitel maskiert
  Adressen und Namen überall (Übersicht, Einträge, Zonen, Protokoll), etwa für
  Bildschirmfotos.
- **Sichere Schlüsselablage**: Der API-Schlüssel ist nur für das Paket lesbar,
  wird nie wieder angezeigt, nie protokolliert und nie auf einer
  Kommandozeile übergeben.
- **Anbieter-Schnittstelle**: Anbieter sind kleine Module
  (`src/lib/advdns/providers/`). Version 0.1 bringt IONOS mit; Cloudflare,
  Hetzner, deSEC, INWX, DuckDNS und generisches DynDNS2/RFC 2136 sind geplant.
- Oberfläche auf Englisch und Deutsch; das Erscheinungsbild folgt dem
  Betriebssystem (hell oder dunkel), sofern nicht anders eingestellt.

## So fällt die IPv4-Entscheidung

| Von außen gesehen | Router-WAN (UPnP) | Ergebnis | A-Eintrag |
|---|---|---|---|
| öffentliche Adresse X | X | erreichbar | wird X |
| öffentliche Adresse X | leer, 192.0.0.0/29 | nicht erreichbar (DS-Lite) | entfernt* |
| öffentliche Adresse X | 100.64.0.0/10 oder privat | nicht erreichbar (CGNAT) | entfernt* |
| CGNAT-/private Adresse | – | nicht erreichbar | entfernt* |
| keine, IPv6 funktioniert | – | nicht erreichbar (nur IPv6) | entfernt* |
| öffentliche Adresse X | keine Antwort | unbekannt | unverändert |
| öffentliche Adresse X | andere öffentliche Adresse | unbekannt (VPN?) | unverändert |
| zwei Dienste widersprechen sich | – | unbekannt | unverändert |

\* nach `delete_after` Prüfungen hintereinander, oder behalten, wenn der
Eintrag auf „behalten“ steht. Das Ergebnis lässt sich in den Einstellungen
auch von Hand festlegen.

Eine FRITZ!Box meldet die WAN-Adresse nur, wenn *Heimnetz › Netzwerk ›
Netzwerkeinstellungen › Statusinformationen über UPnP übertragen*
eingeschaltet ist.

## FRITZ!Box (optional)

Ohne Anmeldung fragt Advanced DNS eine FRITZ!Box schon über UPnP, ob sie
einen DS-Lite-Tunnel nutzt (`X_AVM_DE_GetDsliteStatus`) – das klarste Zeichen,
dass die IPv4 nicht erreichbar ist.

Mit Anmeldung (Reiter *FRITZ!Box*; ein FRITZ!Box-Benutzer mit dem Recht
„FRITZ!Box Einstellungen“) kann es außerdem:

- die Art des Internetanschlusses (DS-Lite, Carrier-Grade-NAT, Dual Stack),
  die UPnP-Statusinformationen und verborgene veröffentlichte Namen
  (DNS-Rebind-Schutz) anzeigen,
- die UPnP-Statusinformationen einschalten (TR-064),
- Portfreigaben für IPv4 und IPv6 auflisten, anlegen, schalten und entfernen,
  für die NAS (zum Beispiel HTTPS auf Port 443 zum DSM-Reverse-Proxy) oder ein
  anderes Gerät (Weboberfläche, mit denselben Feldern wie die FRITZ!Box-Seite).

Das eigene Zertifikat der Box wird beim Speichern der Anmeldung festgehalten;
das Kennwort wird nie übertragen (HTTP-Digest für TR-064,
PBKDF2-Challenge für die Weboberfläche) und wie die DNS-Schlüssel gespeichert.
Änderungen, die die FRITZ!Box bestätigt haben will, zeigen die Anweisung:
Code aus der Authenticator-App eingeben (wenn an der Box eingerichtet), Taste
an der Box drücken oder Code am Telefon wählen. Sie laufen als
Hintergrundauftrag und warten bis zu zwei Minuten; ein falscher Code lässt
sich korrigieren. TR-064 (nur für den UPnP-Schalter genutzt) kennt nur Taste
und Telefon. Rebind-Ausnahmen setzen ist noch nicht
automatisiert; ein Diagnose-Knopf zeigt die Feldnamen der Seite
Netzwerkeinstellungen (keine Werte), damit es sicher ergänzt werden kann.

## IONOS

Advanced DNS nutzt die offizielle IONOS-DNS-API
(<https://developer.hosting.ionos.de/docs/dns>). Legen Sie unter
<https://developer.hosting.ionos.de/keys> einen API-Schlüssel an und fügen Sie
den vollständigen Schlüssel (`Präfix.Geheimnis`) ein. Den DynDNS-Endpunkt von
IONOS nutzt Advanced DNS bewusst nicht: Er wird über IPv4 aufgerufen, und
seine Wirkung auf vorhandene A-Einträge ist nicht dokumentiert.

Advanced DNS verwaltet die A- und AAAA-Einträge der eingetragenen Namen. Hat
ein Name mehrere Einträge eines Typs, werden sie durch die eine Adresse
ersetzt (die alten Werte stehen im Protokoll). Im IONOS-Panel deaktivierte
Einträge bleiben unberührt.

## Installation

1. `AdvancedDNS-<Version>-noarch.spk` herunterladen.
2. DSM: **Paket-Zentrum › Manuelle Installation**, Datei wählen, den Hinweis
   auf Drittanbieter bestätigen.
3. **Vorher jeden anderen DynDNS-Updater für dieselben Namen abschalten**
   (DSM *Externer Zugriff › DDNS*, andere Pakete oder Container). Zwei Updater
   überschreiben sich gegenseitig.
4. Advanced DNS öffnen, unter *DNS-Konten* den IONOS-Schlüssel hinzufügen,
   dann unter *Einträge* die Namen.

Voraussetzung: DSM 7 mit seinem eingebauten Python 3.8 oder neuer (wird bei
der Installation geprüft).

## Kommandozeile (SSH)

```
advanced-dns run [--force]   sofort einen Aktualisierungslauf
advanced-dns status          Konfiguration und Zustand als JSON (ohne Geheimnisse)
advanced-dns log [N]         die letzten N Protokollereignisse
```

## Sicherheit

- Die Web-API nimmt nur POST-Anfragen angemeldeter DSM-Administratoren mit
  dem eigenen Header `X-ADVDNS` an (CSRF-Schutz).
- Alles läuft als unprivilegierter Paketbenutzer, nie als root.
- API-Schlüssel liegen in `/var/packages/AdvancedDNS/var/secrets/` (Modus
  0600). Sie kommen einmal im Request-Body vom Browser und werden im
  Python-Prozess benutzt; sie erscheinen nie in der Prozessliste, im
  Protokoll oder in der Oberfläche.
- Es wird nur die Python-Standardbibliothek benutzt, kein fremder Code.

## Projektaufbau

```
src/bin/advanced-dns          Kommandozeile und Dienst
src/lib/advdns/               Logik, Adresserkennung, Anbieter
src/ui/                       DSM-App (index.html, app.js, api.cgi, i18n)
package/                      SPK-Skripte, Icons, Beschreibungen, Deinstallationsdialog
tests/                        Unit-/Integrationstests, Mock-Server, Dev-Oberfläche
docs/FMEA.de.md               Fehlermöglichkeits- und Einflussanalyse
```

## Bauen

```
./build.sh                    # -> dist/AdvancedDNS-<Version>-noarch.spk
tools/render-icons.sh         # PNG-Icons aus assets/icon.svg
```

## Tests

```
python3 -m unittest discover -s tests -v   # 48 Tests, IONOS-API und DNS als Mock, ohne Netz
python3 tests/check_i18n.py                # Übersetzungskataloge
python3 tests/dev_env.py 8098              # Oberfläche mit Mock-Daten auf http://127.0.0.1:8098
```

Die Tests laufen mit Python 3.8 (wie auf DSM) und neuer. Das Paket wurde in
Virtual DSM 7.4.1 gegen den Mock-Server getestet: Installation, Dienststart
als Paketbenutzer, API mit den DSM-Anmeldeprüfungen, DS-Lite-Erkennung,
Anlegen des AAAA-Eintrags und das verzögerte Entfernen des unerreichbaren
A-Eintrags.

## Stand und Grenzen

Beta (0.1). Noch nicht getestet:

- eine echte IONOS-Zone (nur der Mock; die echte API wurde nur mit einem
  Dummy-Schlüssel erreicht, den sie wie erwartet mit 401 ablehnte),
- eine echte NAS mit nativem IPv6 (die IPv6-Erkennung wurde mit
  aufgezeichneten `/proc/net/if_inet6`-Daten getestet),
- andere Router als das Antwortformat der FRITZ!Box (die UPnP-Anfrage ist das
  Standard-`GetExternalIPAddress`),
- DSM 7.0–7.3, das DSM-Fenster mit echter DSM-Anmeldung, der
  Deinstallationsdialog, DSM-Benachrichtigungen,
- andere Sprachen als Englisch und Deutsch.

Die Fehleranalyse steht in [docs/FMEA.de.md](docs/FMEA.de.md).

## Lizenz

GPL-3.0, siehe [LICENSE](LICENSE).
