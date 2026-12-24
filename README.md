# plugin-ldap – LDAP und Active Directory für Runnel

Offizielles [Runnel](https://github.com/runnelhq/runnel)-Plugin: sucht in Verzeichnissen (Active Directory, OpenLDAP
u. a.), prüft Anmeldungen, ändert Einträge, liest Einträge als Datensätze in Pipelines und ergänzt Datensätze um die Attribute des passenden Eintrags. Gebaut mit dem [Go-SDK](https://github.com/runnelhq/sdk-go) und
[go-ldap](https://github.com/go-ldap/ldap) (MIT).

| | |
|---|---|
| Namensraum | `ldap` |
| Connection-Typ | `ldap` (mit „Test connection“ im Editor) |
| Actions | `ldap.search`, `ldap.authenticate`, `ldap.add`, `ldap.modify`, `ldap.delete` |
| Transforms | `ldap.input` (Eingabe mit „Detect fields“), `ldap.lookup` (Nachschlagen je Datensatz) |
| Runnel | ab 1.0 (Dateien und Namen nach ADR 0032, `requires: ">=1.0"`); Version 0.1.0 des Plugins für die Vorabversionen davor |
| Lizenz | MIT; Lizenzen der Abhängigkeiten in `THIRD_PARTY_NOTICES` und in der SBOM (`.cdx.json`) jedes Archivs |

## Installieren

Das Plugin ist ein Ordner `ldap/` mit der Datei `ldap.plugin.yaml` in einem Runnel-Projekt; wo der Ordner liegt, ist
frei, Vorschlag ist `plugins/`. Es braucht Runnel 1.0 oder neuer (`requires: ">=1.0"`): Ältere Versionen suchen noch
`plugin.yaml` und finden das Plugin nicht. Runnel startet es erst, wenn es auf dem Rechner für
dieses Projekt freigegeben ist. Beispiel unter Windows mit dem Projekt `D:\flows`:

**1. Archiv laden und prüfen.** Von den [Releases](https://github.com/runnelhq/plugin-ldap/releases) das Archiv für das
System laden, dazu `SHA256SUMS`:

| System | Archiv |
|---|---|
| Windows (x64) | `runnel-plugin-ldap_<version>_windows_amd64.zip` |
| Linux (x64) | `runnel-plugin-ldap_<version>_linux_amd64.zip` |

Das sind die Systeme, für die es Runnel gibt. Das Archiv eines anderen Systems hilft nicht: Die `ldap.plugin.yaml`
darin nennt nur das Programm ihres Systems.

```powershell
Get-FileHash .\runnel-plugin-ldap_0.2.0_windows_amd64.zip -Algorithm SHA256
# muss mit der Zeile in SHA256SUMS übereinstimmen
```

Wer mehr Sicherheit will, prüft zusätzlich die Herkunft mit der GitHub-CLI:
`gh attestation verify runnel-plugin-ldap_0.2.0_windows_amd64.zip --repo runnelhq/plugin-ldap`. Zu jedem Archiv gibt
es eine SBOM (`.cdx.json`, CycloneDX) mit allen eingebauten Komponenten und ihren Lizenzen.

**2. In das Projekt entpacken,** sodass `plugins/ldap/ldap.plugin.yaml` entsteht:

```powershell
Expand-Archive .\runnel-plugin-ldap_0.2.0_windows_amd64.zip -DestinationPath D:\flows\plugins
```

```text
D:\flows\
├─ project.yaml
└─ plugins\
   └─ ldap\
      ├─ ldap.plugin.yaml
      ├─ README.md            # diese Anleitung, im Editor lesbar
      ├─ bin\ldap.exe
      ├─ LICENSE
      └─ THIRD_PARTY_NOTICES
```

**3. Freigeben.** Runnel zeigt Name, Version, Namensraum, Programm und den Hash des Ordners und fragt nach; `y` gibt frei
(`--yes` für Skripte):

```powershell
runnel plugins trust D:\flows --plugin ldap
```

Läuft Runnel als Windows-Dienst, zusätzlich mit `--service` in einer Konsole „Als Administrator“: Die Freigaben des
Dienstes sind getrennt von denen des Benutzers. Im Editor geht die Freigabe auch über den Hinweis „Trust“ am Plugin.

**4. Prüfen:**

```powershell
runnel plugins D:\flows
```

Das Plugin steht dort als `trusted` mit seinen Typen. Danach stehen sie in Workflows und Pipelines und in der Palette des
Editors bereit (die Actions in der Gruppe „Plugin: ldap“, `ldap.input` unter den Eingaben, `ldap.lookup` unter „Combine“); `runnel validate D:\flows` prüft die Dateien, die sie nutzen.

**5. Connection anlegen.** Die Actions, `ldap.input` und `ldap.lookup` brauchen eine Connection vom Typ `ldap`, z. B.
`connections/ad.connection.yaml` (siehe [Connection](#connection)); im Editor prüft „Test connection“ die Anmeldung.

**Update:** den Ordner `plugins/ldap/` durch den Inhalt des neuen Archivs ersetzen und erneut
`runnel plugins trust` ausführen. Jede Änderung im Ordner hebt die Freigabe auf; bis dahin meldet Runnel das Plugin als
`changed since trusted` und startet keine Läufe, die es brauchen.

**Entfernen:** `runnel plugins untrust D:\flows --plugin ldap`, dann den Ordner löschen.

## Connection

`connections/ad.connection.yaml` (Name `ad` aus dem Dateinamen, der Ordner ist frei):

```yaml
kind: Connection
apiVersion: runnel/v1
type: ldap
with:
  url: ldaps://dc1.example.com          # oder ldap://dc1.example.com mit startTls: true
  bindDn: svc-runnel@example.com        # DN oder bei Active Directory user@domain; leer: anonym
  password: ${secret:ad-password}
  baseDn: DC=example,DC=com             # Start der Suchen, wenn eine Action keinen nennt
  # caFile: certs/example-ca.pem        # CA des Servers, falls der Rechner ihr nicht vertraut
  # serverName: dc1.example.com         # Name im Zertifikat, falls er vom Host in url abweicht
  # timeout: 30s                        # Verbindungsaufbau und je Anfrage
```

| Feld | Bedeutung |
|---|---|
| `url` | `ldaps://host[:636]` (TLS) oder `ldap://host[:389]` |
| `bindDn`, `password` | Anmeldung; `password` nur als Secret (`format: runnel-secret`). Ohne `bindDn` anonym |
| `startTls` | `ldap://`-Verbindung vor der Anmeldung auf TLS umstellen |
| `caFile`, `serverName` | eigene CA (PEM, relativ zum Projektordner) und Name im Zertifikat; TLS mindestens 1.2, Zertifikate werden immer geprüft |
| `allowUnencrypted` | Anmeldung mit Passwort über `ldap://` ohne TLS erlauben – das Passwort geht lesbar durchs Netz, nur für Tests |
| `timeout` | Standard `30s` |

**Sicherheit:** Ohne TLS lehnt das Plugin eine Anmeldung mit Passwort ab (`allowUnencrypted` nur für Tests). Ein leeres
Passwort wird nie gesendet, weil viele Server das als anonyme Anmeldung annehmen. „Test connection“ meldet sich nur an
und liest den Root DSE (Version des Servers); geschrieben wird nichts.

## Actions

Alle Actions nennen die Connection in `connection:`. Fehler des Servers erscheinen mit Bedeutung und Code, z. B.
`change uid=jdoe,…: no permission (LDAP result 50): …`.

### `ldap.search` – suchen

```yaml
- id: find
  type: ldap.search
  with:
    connection: ad
    baseDn: OU=Users,DC=example,DC=com    # leer: baseDn der Connection
    filter: (&(objectClass=user)(sAMAccountName={user}))
    filterValues:
      user: ${USER}                       # wird für LDAP maskiert
    attributes: [displayName, mail, memberOf]
    scope: sub                            # sub, one oder base
    sizeLimit: 1000                       # mehr Treffer: Fehler (höchstens 100000)
    pageSize: 500                         # Paged Results; 0: ohne
```

Ergebnis (`results.find.output`):

```json
{"count": 1, "entries": [{"dn": "CN=Jane Doe,OU=Users,DC=example,DC=com",
  "attributes": {"displayName": ["Jane Doe"], "mail": ["jdoe@example.com"], "memberOf": ["CN=Staff,…"]}}]}
```

- **Werte immer über `filterValues`**, nie direkt in `filter` (`(uid=${USER})`): Ein Wert wie `*)(uid=*` würde sonst den
  Filter ändern. `{name}` ohne Eintrag in `filterValues` ist ein Fehler.
- Jedes Attribut ist eine Liste (LDAP-Attribute können mehrere Werte haben), z. B.
  `{{ results.find.output.entries[0].attributes.mail[0] }}`.
- `objectGUID` und SIDs (`objectSid`, `tokenGroups`, `sidHistory`) kommen in der üblichen Schreibweise
  (`6f9619ff-8b86-…`, `S-1-5-21-…`), andere binäre Werte (z. B. `thumbnailPhoto`) als Base64.
- Mit `pageSize` liest das Plugin seitenweise; so liefert auch Active Directory mehr als 1000 Einträge.

### `ldap.authenticate` – Anmeldung prüfen

Sucht den Benutzer mit der Connection und meldet sich dann auf einer eigenen Verbindung als dieser Benutzer an.

```yaml
- id: login
  type: ldap.authenticate
  with:
    connection: ad
    username: ${USER}
    password: ${PASSWORD}
    attributes: [displayName, memberOf]   # nach erfolgreicher Anmeldung zurückgeben
    # userFilter: (|(uid={username})(sAMAccountName={username})(userPrincipalName={username}))
```

Ergebnis: `authenticated` (`true`/`false`), `dn`, `attributes`, `error`. Ein unbekannter Benutzer, ein falsches oder
leeres Passwort ergeben `authenticated: false` mit `error: invalid user or password` – ohne zu verraten, was davon
zutrifft. Findet `userFilter` mehrere Benutzer, scheitert die Action.

### `ldap.add`, `ldap.modify`, `ldap.delete` – ändern

```yaml
- id: create
  type: ldap.add
  with:
    connection: ldap-admin
    dn: uid=jdoe,ou=people,dc=example,dc=org
    attributes:
      objectClass: [inetOrgPerson]
      cn: Jane Doe                        # ein Wert oder eine Liste
      sn: Doe
      mail: [jdoe@example.org]

- id: change
  type: ldap.modify
  with:
    connection: ldap-admin
    dn: uid=jdoe,ou=people,dc=example,dc=org
    replace: { telephoneNumber: "+49 30 1234" }   # leere Liste entfernt das Attribut
    add: { mail: jane.doe@example.org }
    delete: { description: [] }                   # leere Liste: alle Werte

- id: remove
  type: ldap.delete
  with:
    connection: ldap-admin
    dn: uid=jdoe,ou=people,dc=example,dc=org
    ignoreMissing: true                   # fehlender Eintrag ist kein Fehler
```

Ergebnis: `dn` und `changed` (bei `ldap.delete` mit `ignoreMissing` `false`, wenn es den Eintrag nicht gab). Die
Reihenfolge in `ldap.modify` ist `delete`, `add`, `replace`, je Attribut alphabetisch.

### Transform `ldap.input` – Einträge als Datensätze

Eine Eingabe für Pipelines: liest die Einträge einer Suche seitenweise und gibt sie als Datensätze weiter. Weil die
Pipeline über Kredite bremst, liegt immer nur etwa eine Seite im Speicher – auch bei 100.000 Benutzern.

```yaml
transforms:
  - id: users
    type: ldap.input
    with:
      connection: ad
      baseDn: OU=Users,DC=example,DC=com
      filter: (&(objectClass=user)(department={dept}))
      filterValues: { dept: ${DEPARTMENT} }
      pageSize: 500                 # Standard; 0: ohne Paging
      # sizeLimit: 1000             # höchstens so viele Einträge; 0 (Standard): alle
      fields:
        - { name: login, from: sAMAccountName }
        - { name: dn }              # der DN des Eintrags
        - { name: mail }
        - { name: groups, from: memberOf, type: json }
        - { name: lastLogon, from: lastLogonTimestamp, type: datetime }
        - { name: guid, from: objectGUID }
  - id: write
    type: csv.output
    with: { path: users.csv }
links:
  - { from: users, to: write }
```

| Typ | Wert |
|---|---|
| `string` (Standard) | Text; mehrere Werte verbunden mit `separator` (Standard `; `); GUID/SID lesbar, andere binäre Werte Base64 |
| `int`, `bool` | erster Wert als Zahl bzw. `TRUE`/`FALSE` |
| `datetime` | LDAP-Zeit (`20261124103000Z`) oder Datei-Zeit von Active Directory (`pwdLastSet`, `lastLogonTimestamp`, `accountExpires`; `0` und „nie“ werden leer) |
| `binary` | erster Wert als Bytes (z. B. `thumbnailPhoto`) |
| `json` | Liste aller Werte |

- Fehlt ein Attribut, ist das Feld leer (`null`). Passt ein Wert nicht zum Typ, geht der Datensatz auf den
  **Fehler-Link** (`_error`, `_errorField`).
- Ohne `fields` kommen `dn` und alle Attribute des Eintrags als Text; die Felder hinter der Eingabe sind dann offen.
- **„Detect fields“** im Editor liest die ersten Einträge (mit allen Attributen) und schlägt je Attribut einen Typ vor:
  `json` bei mehreren Werten, `datetime` bei LDAP- und Datei-Zeiten, `int`, `bool`, `binary`, sonst `string`.
- `runnel validate` prüft über `transform.init` Filter, `scope` und `fields` (Namen doppelt, unbekannter Typ), ohne
  sich zu verbinden; die Felder sind danach für folgende Transforms bekannt.

### Transform `ldap.lookup` – Datensätze um einen Eintrag ergänzen

Sucht je Datensatz den passenden Eintrag und hängt dessen Attribute als Felder an – wie ein Left Join, ähnlich
`db.lookup`. `{name}` im Filter steht für den Wert des Feldes `name` im Datensatz, maskiert für LDAP; Werte von außen
kommen so nie ungeprüft in den Filter.

```yaml
transforms:
  - id: orders
    type: csv.input
    with: { path: orders.csv, fields: [{ name: orderId }, { name: email }] }
  - id: user
    type: ldap.lookup
    with:
      connection: ad
      baseDn: OU=Users,DC=example,DC=com
      filter: (&(objectClass=user)(mail={email}))
      fields:                       # Aufbau wie bei ldap.input
        - { name: login, from: sAMAccountName }
        - { name: department }
        - { name: groups, from: memberOf, type: json }
      notFound: keep                # keep (Standard): Felder leer; drop; error: Fehler-Link
      multiple: first               # first (Standard): erster Eintrag des Servers; error: Fehler-Link
      # cache: 1000                 # Antworten im Speicher, je Filter; 0: jede Suche zum Server
  - id: write
    type: csv.output
    with: { path: orders-with-users.csv }
  - id: unknown
    type: csv.output
    with: { path: unknown-users.csv }
links:
  - { from: orders, to: user }
  - { from: user, to: write }
  - { from: user, to: unknown, type: error }
```

- `fields` und ihre Typen wie bei `ldap.input`; ein Feld mit dem Namen eines vorhandenen Feldes ersetzt es.
- Ist ein Feld im Filter leer (`null` oder leerer Text), passt kein Eintrag – ohne Suche. Zahlen, `TRUE`/`FALSE`,
  Zeiten (als LDAP-Zeit `20261124103000Z`) und binäre Werte (Byte für Byte, z. B. für `objectGUID`) werden passend
  geschrieben; eine Liste oder ein Objekt im Filter schickt den Datensatz auf den Fehler-Link.
- Auf den **Fehler-Link** (`_error`, `_errorField`) gehen Datensätze unverändert bei `notFound: error` oder
  `multiple: error` und wenn ein gefundener Wert nicht zum Typ seines Feldes passt; ohne Fehler-Link hält die
  Pipeline an.
- Jede Suche liest höchstens zwei Einträge (einen zum Übernehmen, einen zweiten, um „mehrere“ zu erkennen). Gleiche
  Filter beantwortet der Cache (Standard 1000 Antworten); am Ende steht im Log, wie viele Datensätze gefunden wurden
  und wie viele Suchen nötig waren. `copies` in der Pipeline startet mehrere Kopien mit je eigener Verbindung.
- `runnel validate` prüft über `transform.init` Filter, `scope` und `fields` und ob die Felder im Filter in den
  Datensätzen vorkommen, ohne sich zu verbinden.

Nicht enthalten (Ideen für später): Passwörter in Active Directory setzen (`unicodePwd`), Einträge umbenennen oder
verschieben (`modifyDN`), Kerberos/NTLM-Anmeldung.

## Entwickeln

| Zweck | Befehl |
|---|---|
| Bauen | `make build` → `bin/ldap` |
| Tests (mit Race-Detector) | `make test` – die Tests mit Server starten ein eigenes OpenLDAP (`slapd`, unter Debian/Ubuntu `apt-get install slapd`) auf freien Ports von `127.0.0.1` mit TLS; ohne `slapd` werden sie übersprungen |
| Tests gegen Runnel | `make runnel-test RUNNEL_BIN=../runnel/bin/runnel` |
| Lint (golangci-lint v2.15.0) | `make lint` (ohne passendes golangci-lint: `make bin/tools/golangci-lint lint GOLANGCI_LINT=bin/tools/golangci-lint`) |
| Fuzzing | `make fuzz FUZZTIME=1m` |
| Benchmark | `make bench` |
| Testabdeckung | `make cover` → `bin/cover.html` (auch über Paketgrenzen; ohne `RUNNEL_BIN` fehlen die Tests gegen Runnel, ohne `slapd` die mit LDAP-Server) |
| Schwachstellen | `make vulncheck` (govulncheck v1.9.0 wie in der CI; Go-Version aus `go.mod`) |
| Release-Archive | `make dist` → `dist/*.zip` mit erzeugten `THIRD_PARTY_NOTICES`, je Archiv eine SBOM (`*.cdx.json`, CycloneDX) und `dist/SHA256SUMS`; scheitert, wenn eine Abhängigkeit keine oder keine erlaubte Lizenz hat (MIT, BSD-2/3-Clause, Apache-2.0, ISC) |
| Lizenzhinweise ansehen | `make notices` |
| Release veröffentlichen | `version` in `ldap.plugin.yaml` und `main.go` erhöhen, mergen, dann Tag `v<version>` pushen oder den Workflow „Release“ auf `main` mit der Version starten; er prüft die Version, testet, baut die Archive mit Herkunftsnachweis und legt das GitHub-Release an |

Unter Ubuntu verhindert das AppArmor-Profil von `slapd` den Zugriff auf temporäre Ordner; die CI schaltet es ab. Gegen
ein echtes Active Directory gibt es keine automatischen Tests – dafür einmal von Hand (Suche mit Paging,
`objectGUID`/`objectSid`, Anmeldung mit `user@domain`).

Die Version in `ldap.plugin.yaml` und `version` in `main.go` passen zum Tag (`v0.2.0`); ein Test prüft das. Änderungen
stehen in [CHANGELOG.md](CHANGELOG.md).
