# Advanced DNS – Fehlermöglichkeits- und Einflussanalyse (FMEA)

*English version: [FMEA.md](FMEA.md)*

Umfang: Version 0.1.0, Anbieter IONOS (DNS-API), DSM 7. Bedeutung (B),
Auftreten (A) und Entdeckung (E) sind nach der Gegenmaßnahme von 1 (gering)
bis 5 (hoch) bewertet; RPZ = B × A × E. „Test“ nennt den automatischen Test
(`tests/test_core.py`) oder die Prüfung in der Virtual DSM (vDSM).

| # | Fehler | Folge | Ursache | Gegenmaßnahme | B | A | E | RPZ | Test |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Geteilte Carrier-IPv4 als A-Eintrag veröffentlicht | IPv4-Clients warten bis zur Zeitüberschreitung | DS-Lite/CGNAT, Adressdienste melden die Carrier-Adresse | A nur bei „erreichbar“: öffentliche Außenadresse **und** der Router meldet über UPnP dieselbe öffentliche WAN-Adresse | 4 | 1 | 2 | 8 | `test_classify`, `test_dslite_…`, vDSM |
| 2 | A-Eintrag entfernt, obwohl die IPv4 erreichbar ist | Dienst für reine IPv4-Clients weg | Kurzer IPv4-Ausfall, Router meldet kurz keine WAN-Adresse | Entfernen erst nach `delete_after` (Standard 3) „nicht erreichbar“-Prüfungen hintereinander, je ≥ 60 s Abstand; Router muss „Connected“ melden; „unbekannt“ entfernt nie; pro Eintrag „behalten“ möglich; jede Entfernung mit alter Adresse protokolliert und gemeldet | 4 | 1 | 2 | 8 | `test_dslite_…`, `test_keep_mode_never_deletes`, `test_classify` |
| 3 | Router antwortet nicht über UPnP | Vorhandener CGNAT-A-Eintrag bleibt | UPnP-Statusinformationen aus, anderer Router | Ergebnis „unbekannt“, A bleibt unverändert, Hinweis in der Oberfläche, IPv4-Modus von Hand einstellbar | 3 | 3 | 2 | 18 | `test_unknown_verdict_leaves_a_alone` |
| 4 | Adressdienste widersprechen sich oder lügen | Falscher A-Eintrag | Defekter oder manipulierter Dienst | Zwei HTTPS-Dienste müssen übereinstimmen; eine falsche Antwort wird nur veröffentlicht, wenn der Router dieselbe Adresse meldet | 4 | 1 | 2 | 8 | `test_classify` (echo_mismatch) |
| 5 | Temporäre Privacy-IPv6 veröffentlicht | AAAA bricht, wenn die Adresse abläuft | Mehrere Adressen pro Schnittstelle | Temporäre, veraltete, vorläufige und DAD-fehlgeschlagene Adressen ausgeschlossen; EUI-64/statisch bevorzugt; veröffentlichte Adresse bleibt, solange gültig | 3 | 1 | 2 | 6 | `test_pick_skips_temporary_…`, `test_prefer_published` |
| 6 | IPv6 eines Containers oder Tunnels veröffentlicht | AAAA zeigt auf unerreichbare Adresse | docker/veth/Bridge/Tunnel mit globaler Adresse | Diese Schnittstellen werden übersprungen; Schnittstelle mit IPv6-Standardroute gewinnt; feste Schnittstellenwahl möglich | 3 | 1 | 2 | 6 | `test_pick_skips_…`, `test_pick_iface` |
| 7 | NAS verliert zeitweise ihre IPv6 | AAAA würde entfernt | Router-Neustart, Präfix-Erneuerung | Fehlende IPv6 entfernt nie einen AAAA-Eintrag; Status „keine globale IPv6“ | 3 | 2 | 1 | 6 | `test_missing_ipv6_keeps_aaaa` |
| 8 | Neues IPv6-Präfix kommt spät an | Name zeigt auf altes Präfix | Präfixwechsel durch den Provider | Adressen alle 30 s beobachtet, Änderung löst sofort einen Lauf aus; TTL standardmäßig 60 | 3 | 2 | 1 | 6 | `test_prefix_change_updates` |
| 9 | API-Schlüssel gelangt nach außen | Angreifer kann die DNS-Zone ändern | Protokolle, Prozessliste, Oberfläche, Fehlertexte | Schlüssel in `var/secrets/<id>.json` (0600, Paketbenutzer); CGI liest ihn aus dem Request-Body; HTTPS im Prozess (keine curl-Kommandozeile); nie an die Oberfläche zurück, nie ins Protokoll; Fehler enthalten nur Status und IONOS-Fehlercode | 5 | 1 | 2 | 10 | `test_secret_never_in_files_or_status`, vDSM-Prozessprüfung |
| 10 | Nicht-Admin oder fremde Website ändert Einstellungen | DNS durch Dritte geändert | CSRF, andere DSM-Benutzer | Nur POST, eigener Header `X-ADVDNS`, DSM-Sitzungsprüfung (authenticate.cgi), Mitgliedschaft in `administrators` | 5 | 1 | 2 | 10 | vDSM (403 ohne Sitzung/Header, `guest` abgelehnt) |
| 11 | Anbieter durch Wiederholungen überlastet | Ratenbegrenzung, Sperre | Fehler werden in enger Schleife wiederholt | Exponentielles Backoff 1 → 60 Min., `Retry-After` beachtet, Schreiben nur bei Änderung, Lesen höchstens alle `verify_interval` | 2 | 1 | 2 | 4 | `test_server_error_retries_soon`, `test_rate_limit`, `test_update_only_on_change` |
| 12 | Falscher oder widerrufener Schlüssel endlos wiederholt | Protokoll-Flut, Sperre beim Anbieter | Schlüssel bei IONOS gelöscht | 401/403: 6 Std. Pause, eine Benachrichtigung, Zustand wird beim Schlüsselwechsel zurückgesetzt | 2 | 2 | 1 | 4 | `test_auth_failure_backs_off` |
| 13 | Mehrere AAAA/A eines Namens ersetzt | Gewollte Zusatzeinträge weg | Name mit anderen Hosts geteilt | Dokumentiert: Advanced DNS verwaltet A/AAAA der eingetragenen Namen; PATCH ersetzt sie in einem Schritt, alte Werte im Protokoll | 3 | 2 | 2 | 12 | `test_multiple_aaaa_replaced` |
| 14 | Beim Anbieter deaktivierter Eintrag geändert | Bewusste Abschaltung rückgängig gemacht | Im IONOS-Panel deaktiviert | Deaktivierte Einträge werden nie geändert; Status „beim Anbieter deaktiviert“ | 2 | 1 | 1 | 2 | `test_disabled_record_untouched` |
| 15 | Anderer Eintrag berührt | Falscher DNS-Eintrag geändert | API-Filter verhält sich anders | Vor jeder Änderung erneut nach exaktem Namen und Typ gefiltert | 5 | 1 | 2 | 10 | `test_dslite_…` (anderer Eintrag unverändert) |
| 16 | Zwei Läufe gleichzeitig | Doppelte Einträge, verlorener Zustand | Dienstlauf und „Jetzt aktualisieren“ überschneiden sich | Exklusives `flock` auf `run.lock`; Konfigurationsänderungen nehmen dieselbe Sperre | 3 | 1 | 2 | 6 | vDSM (Dienst + Handläufe) |
| 17 | Lauf stürzt ab | Dienst aktualisiert nicht mehr | Unerwartete Daten, Fehler | Jeder Lauf ist gekapselt; die Dienstschleife protokolliert `run_crashed` und läuft weiter; DSM zeigt den Dienststatus | 3 | 1 | 2 | 6 | Review |
| 18 | Konfigurations- oder Zustandsdatei beschädigt | Falsche Entscheidungen | Stromausfall beim Schreiben | Atomares Schreiben (Temp-Datei, fsync, rename); unlesbarer Zustand beginnt neu, unlesbare Konfiguration heißt: keine Einträge (nichts wird geändert) | 3 | 1 | 2 | 6 | Review |
| 19 | Alter Updater läuft noch | Zwei Updater kämpfen, A-Eintrag kommt zurück | domain-connect-dyndns oder DSM-DDNS noch aktiv | README: alten Client zuerst abschalten; Protokoll zeigt jede Änderung mit altem Wert; Einträge werden regelmäßig neu gelesen | 4 | 3 | 2 | 24 | manuell (Übergabeschritt) |
| 20 | Python fehlt oder zu alt | Paket funktioniert nicht | Sehr alter DSM-7-Stand | preinst verweigert die Installation ohne Python ≥ 3.8 | 2 | 1 | 1 | 2 | vDSM-Installation |
| 21 | IONOS ändert die API | Aktualisierung scheitert | API-Änderung | Unerwartete Antworten sind Fehler (`bad_response`), nichts wird geschrieben; Backoff und Benachrichtigung | 3 | 2 | 1 | 6 | Review |
| 22 | „Jetzt aktualisieren“ mehrfach gedrückt, um zu entfernen | A zu früh entfernt | Ungeduld | Prüfungen zählen für `delete_after` nur mit ≥ 60 s Abstand | 3 | 1 | 1 | 3 | Review |
| 23 | Protokoll oder Benachrichtigungen fluten | Speicherverbrauch, ignorierte Warnungen | Langer Ausfall | Protokoll rotiert bei 512 KB (2 Dateien); Benachrichtigung nur beim ersten Fehler und bei Entfernungen | 1 | 2 | 1 | 2 | Review |
| 24 | Daten bleiben nach der Deinstallation | Schlüssel bleibt auf der NAS | Deinstallation ohne „Daten löschen“ | Deinstallationsdialog bietet Löschen an (standardmäßig an); Einträge beim Anbieter bleiben unberührt | 2 | 2 | 1 | 4 | vDSM (`preuninst` mit Wizard-Schalter) |
| 25 | Dienst läuft, DSM hält ihn für gestoppt | Zweiter Dienst startet, oder ein Update lässt den alten weiterlaufen | `service.pid` gelöscht | Der Dienst schreibt seine PID-Datei alle paar Sekunden neu; Start/Stopp/Status finden den Dienst auch über `/proc` | 3 | 1 | 1 | 3 | vDSM (PID-Datei gelöscht, Stopp, zweimal Start) |
| 26 | Name wird im Internet aufgelöst, zu Hause nicht | Geräte im LAN bekommen keine Adresse, Dienste scheitern mit Lookup-Fehlern | DNS-Rebind-Schutz des Routers verwirft Antworten ins Heimnetz (die globale IPv6 der NAS zählt dazu) | Nach jedem Lauf wird der Name beim Router und bei einem öffentlichen Resolver erfragt; öffentlich vorhanden, Router antwortet NOERROR ohne Daten, löst aber einen Kontrollnamen außerhalb des Heimnetzes auf (one.one.one.one) → Warnung; ein Router, der diesen Eintragstyp für gar keinen Namen liefert, wird als „Prüfung übersprungen“ gemeldet, nicht als Rebind in Übersicht und Protokoll mit der nötigen Ausnahme | 3 | 3 | 1 | 9 | `test_rebind_protection_detected_and_cleared`, `test_resolver_without_aaaa_is_no_rebind`, vDSM, Parserprüfung an echter FRITZ!Box/1.1.1.1 |
| 27 | Festplatten gehen nie in den Ruhezustand | Geräusch, Verschleiß, Stromverbrauch | Zustand bei jeder Prüfung auf das Datenvolume geschrieben; unverändertes chmod ändert den Inode | Arbeitszustand im RAM (`/dev/shm/advdns-<Paket>`, privat, Eigentümer geprüft); das Datenvolume wird nur geschrieben, wenn sich der dauerhafte Teil des Zustands ändert; chmod nur bei abweichendem Modus; Zähler begrenzt; root-CLI gibt Rechte vor dem Laden der Module ab und nutzt so denselben RAM-Zustand und dieselbe Sperre | 2 | 1 | 2 | 4 | `test_quiet_runs_do_not_write_the_data_volume`, `test_lasting_dslite_stops_changing_state`, vDSM (`/proc/<pid>/io` write_bytes 0 über 7 Min.) |
| 28 | Name eines anderen Geräts wird auf die NAS umgestellt | Das Gerät ist unter seinem Namen nicht mehr erreichbar | Name in der Liste vorhandener Namen angekreuzt, ohne zu sehen, wohin er zeigte | Die Liste zeigt die aktuellen A-/AAAA-Werte jedes Namens und warnt, wenn der AAAA-Eintrag nicht auf die NAS zeigt; schon verwaltete Namen lassen sich nicht erneut ankreuzen | 3 | 2 | 2 | 12 | `test_hosts_lists_existing_names`, Dev-Oberfläche |

## Restrisiken

- **Router meldet eine falsche WAN-Adresse** (Firmwarefehler): Das Ergebnis
  stützt sich darauf. Entfernen braucht mehrere übereinstimmende Prüfungen,
  und „behalten“ pro Eintrag schaltet das Entfernen ganz ab.
- **Der API-Schlüssel kann mehr als DNS-Updates**: IONOS-Schlüssel lassen sich
  nicht auf einzelne Zonen beschränken. Wer root auf der NAS hat, kann ihn
  lesen; DSM-Sicherungen der Paketdaten enthalten ihn.
- **Zweites NAT oder VPN für ausgehenden Verkehr**: wird als „unbekannt“
  gemeldet; A-Einträge bleiben dann unverändert, der IPv4-Modus lässt sich von
  Hand setzen.
- **Kein Erreichbarkeitstest von außen**: Advanced DNS kann nicht von außen
  prüfen, ob ein Port offen ist; „erreichbar“ heißt „der Router hat diese
  öffentliche IPv4“.
