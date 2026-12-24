# Änderungen

## Unveröffentlicht

### Behoben

- Gebaut mit Go 1.26.12 statt 1.26.11: GO-2026-7052 in `net/http` der Standardbibliothek (über `go-ldap` und
  `go-ntlmssp` im Plugin enthalten).

## v0.2.0 (2026-12-08)

### Bruch

- Dateien nach ADR 0032 von Runnel: Die Datei des Plugins heißt `ldap.plugin.yaml` statt `plugin.yaml` und hat kein
  Feld `name` mehr (der Name ist der Dateiname). Das Archiv enthält `ldap/ldap.plugin.yaml`; der Ordner `ldap/` kann an
  beliebiger Stelle im Projekt liegen (Vorschlag `plugins/`). Das Plugin braucht damit Runnel 1.0 oder neuer
  (`requires: ">=1.0"`); ältere Versionen finden es nicht. Connections vom Typ `ldap` sind Dateien
  `<name>.connection.yaml` ohne `name` (README). Beim Update den alten Ordner ganz ersetzen und neu freigeben.

### Neu

- SDK `v0.4.0`.
- Transform `ldap.lookup`: ergänzt jeden Datensatz um die Attribute des passenden Eintrags (wie `db.lookup`). Der
  Filter nimmt Felder des Datensatzes über `{name}` auf, maskiert für LDAP; `fields` wie bei `ldap.input`;
  `notFound` (`keep`, `drop`, `error`), `multiple` (`first`, `error`), Cache der Antworten (`cache`, Standard 1000),
  Fehler-Link, Prüfung über `transform.init` und Referenz für Katalog und Hilfe.

## v0.1.0 (2026-11-26)

- Erste Version: Connection-Typ `ldap` (ldaps, StartTLS, eigene CA, Test im Editor), Actions `ldap.search` (Paged
  Results, maskierte Filterwerte, GUID/SID), `ldap.authenticate`, `ldap.add`, `ldap.modify`, `ldap.delete`.
- Transform `ldap.input`: Einträge seitenweise als Datensätze, Typen `string`, `int`, `bool`, `datetime` (auch
  Datei-Zeiten von Active Directory), `binary`, `json`, Fehler-Link; `transform.init` und „Detect fields“.
- Die Actions haben keine Kategorie mehr und stehen in Runnel (ab runnel#236) in der eigenen Gruppe
  „Plugin: ldap“ der Palette. `ldap.input` bleibt unter den Eingaben.
- Referenz für alle Bausteine (SDK `v0.3.0`, Runnel ab E15b): Ergebnis der Actions mit Pfad und Typ, Felder und
  Datensätze von `ldap.input`, wann sie scheitern und ihre Grenzen (`sizeLimit`, `pageSize`, `timeout`); zu sehen im
  Katalog des Projekts (`runnel serve`, `/api/v1/catalog`) und in der Hilfe des Editors. Ein Test hält die Angaben mit den Ergebnis-Structs
  gleich.
- Release-Archive für Windows und Linux (x64), wie Runnel selbst.
