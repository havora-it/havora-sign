# havora-sign

Elektronische Unterschrift für Havora Workspace auf Basis von
[Documenso](https://github.com/documenso/documenso) (Community Edition,
AGPL-3.0), mit Ablage im Dokumentenarchiv (havora-dms, Paperless-ngx).
**Testmodul, nur havora-testing** (ADR 0044 in freehold-docs).

- Vertrag als PDF-Vorlage mit Platzhaltern (`{{text, r1, readOnly=true, label=Kunde}}`),
  je Kunde vorausfüllen und per Mail unterschreiben lassen (einfache
  elektronische Signatur, Siegel, Zeitstempel). Gestaltungsleitfaden und
  Grenzen (Schriftform, QES): freehold-docs `kunden/vertraege-gestalten.md`,
  `kunden/qes-ueber-vda.md`. Keine Rechtsberatung.
- CPU: Das Image von Documenso braucht auf amd64 **x86-64-v3 (AVX2)**: sharp
  verlangt mindestens v2, die mitgelieferte Skia-Bibliothek
  (`skia.linux-x64-musl.node`) stürzt ohne AVX2 mit „invalid opcode“ ab
  (VM-E2E 2026-11-12). Aktuelle VPS erfüllen das; bei Proxmox-VMs den CPU-Typ
  `x86-64-v3` oder `host` wählen, nicht `kvm64` bzw. `x86-64-v2-AES`.
  **Hardware älter als Intel Haswell bzw. AMD Zen wird für havora-sign nicht
  unterstützt** (Entscheidung 2026-11-12): `requires_cpu: {x86_64: x86-64-v3}`
  in `module.yaml` (havora-core ≥ 0.136.0) lässt `havora module enable sign`,
  `validate` und `apply` ohne diese CPU mit einem FEHLER abbrechen; in einer VM
  nennt die Meldung den CPU-Typ der VM. arm64 (aarch64) ist nicht betroffen.
- Signierseiten öffentlich, Verwaltung und Anmeldung (nur SSO) nur intern
  (exposure `sign.signing`). Die API v2 (`/api/v2/*`, API-Token) ist ein
  eigener Dienst `sign.api` (ab 0.4.0), siehe „API für andere Programme“;
  `/api/v1` bleibt aus (404).
- Die Brücke legt jeden fertigen Vertrag in Paperless ab: Korrespondent aus der
  `externalId` (`havora:kunde=<Kunde>:vertrag=<Nummer>`), Felder Signaturstatus,
  Unterzeichnet am, Unterzeichner, Signatur-Vorgang, Vertragsnummer; das
  Prüfprotokoll als eigenes, verknüpftes Dokument; neue Version eines Entwurfs
  mit gleicher Vertragsnummer.
- Sichtprüfung: Text der Vorlage unter einem Feld (umbrochener Platzhalter)
  meldet die Brücke als Notiz, Tag `sichtpruefung-warnung` und in
  `havora status`. Vorab für einen Vorgang oder eine Vorlage:
  `runuser -u hv-sign -- /usr/share/havora/modules/sign/bin/bridge check <envelope-id>`.
- Platzhalter im Text: Documenso deckt `{{…}}` beim Hochladen nur weiß ab, der
  Text bleibt im Textlayer des PDF (Kopieren, `pdftotext`). Das signierte PDF
  ändert die Brücke nicht (Siegel); sie entfernt die Platzhalter aber aus dem
  Volltext in Paperless (`content`), damit die Suche sie nicht findet.
- Ausgehend (Documenso, Port 80): Zeitstempel (`timestamp.digicert.com`,
  `timestamp.sectigo.com`; ab 0.6.0 zwei Dienste, je Versiegelung zufällig
  einer) und für die Langzeitprüfung (LTV) OCSP und Aussteller-Zertifikate der
  TSA (`ocsp.digicert.com`, `cacerts.digicert.com`, ggf. `crl*.digicert.com`,
  entsprechend `*.sectigo.com`), über
  wechselnde CDN-Adressen. Rootless-Container gehen über pasta mit den Sockets
  des Hosts nach außen; die Host-Firewall schränkt das nicht ein. Wer ausgehend
  filtert, muss diese Namen freigeben (bzw. die eigene TSA aus
  `sign.timestamp_authority` und deren OCSP/AIA).

- Versiegelung: Scheitert der Zeitstempel, bleibt ein fertig unterschriebener
  Umschlag `PENDING`. `havora status` meldet das als CRIT („Unterschrift
  Versiegelung“), die Einrichtung stößt die Versiegelung wie „Reseal“ erneut
  an (Backoff bis 24 h, höchstens 12 Versuche, `sign.reseal`).
- Branding: Firma und Anschrift aus `customer.legal` in der Fußzeile der Mails
  statt der Anschrift von Documenso in San Francisco (`sign.branding`).
- Signiermails in Sie-Form: Das gemeinsame Team heißt wie die Firma
  (`sign.team_name`), Standardbetreff „Bitte unterschreiben Sie:
  {document.name}“ und ein kurzer Text (`sign.email_subject`,
  `sign.email_message`). Documenso kennt dafür keine Einstellung je
  Organisation: ein Trigger auf `"DocumentMeta"` setzt den Standard in jeden
  neuen Umschlag ohne eigenen Betreff, bestehende Vorlagen und Entwürfe
  bekommen ihn von der Einrichtung. Ein Fehler im Trigger (etwa eine fehlende
  Spalte nach einem Update von Documenso) verhindert nie das Anlegen eines
  Dokuments: Die Funktion tut dann nichts und schreibt eine Warnung ins Log von
  PostgreSQL. Die Einrichtung prüft alle 15 min mit einer Probe (Zeile in
  einer zurückgerollten Transaktion), ob der Trigger greift; `havora status`
  warnt, wenn er fehlt oder nicht greift.
- Sie-Form überall (ab 0.8.0, Entscheidung Thorsten 2026-12-17): Documenso
  spricht Empfänger auf Deutsch immer mit „Sie“ an, auch in Einladung,
  Erinnerung, Abschluss und auf der Signierseite. Die rund 100 Du-Formen des
  deutschen Katalogs ersetzt `i18n/de-sie.po` (Quelle, je Eintrag mit dem
  bisherigen Text). Siehe „Sie-Form der deutschen Texte“.

## Einschalten (Testserver)

1. Nichts von Hand im AD: Die Gruppen aus `sign.access.user_groups` (Standard
   `havora-sign-users`) und `sign.access.admin_groups` (Standard
   `havora-sign-admins`) deklariert das Modul unter `directory` in
   `module.yaml` (ADR 0052); havora-identity legt sie beim apply in
   `OU=Groups,OU=Havora` an und nimmt die Admins der Antwortdatei (`users` mit
   `admin: true`) einmalig in die jeweils erste auf. Weitere Konten per
   SAMADCON eintragen.
2. `havora module enable sign` (braucht dms).
3. `https://sign.<domain>` intern öffnen, mit „Havora-Anmeldung“ anmelden. Nach
   spätestens 15 min ist das Konto Mitglied der Organisation; Verträge im
   gemeinsamen Team (Name wie die Firma, `sign.team_name`) oder einem anderen
   Team anlegen.

### Ablage nach Paperless: alle Teams (ab 0.5.2)

Abgeschlossene Verträge **jedes Teams** kommen nach Paperless: alle Teams der
gemeinsamen Organisation (auch später in der Oberfläche angelegte, z. B.
„Beta“) und die persönlichen Teams der Nutzer. Nicht abgedeckt sind die
internen Konten von Documenso und gesperrte Konten (deren offene Abschlüsse
holt der Abgleich erst nach, wenn das Konto wieder aktiv ist).

- Ein API-Token gilt in Documenso nur für ein Team. Die Einrichtung (alle
  15 min) legt deshalb in jedem Team ein Token `havora-sign-bridge` und den
  Webhook der Brücke an (Inhaber: Inhaber der Organisation). Eigene Webhooks
  und Tokens der Nutzer bleiben unangetastet; Documenso erlaubt mehrere je
  Team.
- Das Haupt-Team nutzt das Token aus `bridge.json`, jedes weitere ein davon
  abgeleitetes (HMAC über die Team-ID). Die Liste der Teams steht in
  `<home>/bridge-teams.json`; Abgleich und Abruf gehen über alle.
- Ein neues Team ist nach spätestens 15 min abgedeckt; Abschlüsse aus der
  Zeit davor holt der stündliche Abgleich nach.
- Der Abgleich sucht in der Wurzel und in allen Dokument-Ordnern jedes Teams
  (ab 0.5.4).
- Erstelldatum aller abgelegten Dokumente ist der Abschluss in Documenso (ab
  0.5.5); der Abgleich korrigiert es einmal bei früher abgelegten, nur bei
  eigenen Dokumenten.
- Worker der Brücke und Abgleich legen nie gleichzeitig ab (Sperre
  `bridge.lock`); jeder Upload ist je Vorgang und Art (Vertrag, Prüfprotokoll,
  Anlage) im Zustand vermerkt und wird nicht wiederholt (ab 0.5.4).
- Ist ein Team nicht lesbar (z. B. Token in der Oberfläche gelöscht), legt
  der Abgleich die übrigen trotzdem ab und endet mit Fehler; der nächste
  Lauf der Einrichtung legt das Token neu an.

### Admins (`/admin` und gemeinsame Organisation)

Instanz-Admin von Documenso und zugleich **ADMIN der gemeinsamen
Organisation** ist, wer Mitglied einer Gruppe aus
`sign.access.admin_groups` ist (auch über verschachtelte Gruppen; nur aktive
AD-Konten mit Mailadresse), dazu die Mailadressen aus `sign.access.admins`
(feste Liste, Standard leer). Anmelden dürfen sich die Mitglieder beider
Gruppenlisten.

- Start: die Admins der Antwortdatei (einmalig in `havora-sign-admins`, auch auf
  Bestandsservern beim ersten apply mit 0.3.0).
- Delegieren: Ein Admin nimmt per SAMADCON weitere Konten in
  `havora-sign-admins` auf; Entfernen nimmt die Rolle wieder weg.
- Die Einrichtung (`havora-sign-setup.timer`, alle 15 min und nach apply) liest
  die Mitglieder per `ldbsearch` über `havora-samba-exec` und setzt die Rolle
  ADMIN genau auf diese Konten. Ein Konto gibt es in Documenso erst nach der
  ersten Anmeldung; die Rolle folgt beim nächsten Lauf.
- In der Organisation (ab 0.5.1) steht ein Admin in der internen Gruppe
  ADMIN statt MEMBER. Damit darf er Teams anlegen (z. B. „Beta“) und darin
  eigene API-Tokens und Webhooks einrichten, Mitglieder und Einstellungen der
  Organisation verwalten. Wer die Gruppe verlässt, kommt beim nächsten Lauf
  zurück in die Gruppe MEMBER (Teams, Tokens und Webhooks, die er angelegt
  hat, bleiben). MANAGER, von Hand in der Oberfläche vergeben, lässt der
  Abgleich stehen; eigene Gruppen der Organisation fasst er nicht an.
- Inhaber der Organisation ist das Dienstkonto `havora-sign@<domain>`; es
  bleibt immer ADMIN, auch wenn es in keiner Gruppe steht. Das gilt auch für
  ein Konto, dem die Inhaberschaft übertragen wurde.
- Ist das AD nicht lesbar, bleiben die Rollen unverändert; der Fehler steht im
  Zustand (`/var/lib/havora-sign/setup.json`, `havora status`).
- Die Rolle ADMIN in der Oberfläche von Documenso zu ändern hält nicht: Der
  nächste Lauf stellt den Stand aus dem AD wieder her.

## API für andere Programme (`sign.api`, ab 0.4.0)

Die API v2 von Documenso (`https://sign.<domain>/api/v2/…`, Anmeldung mit
API-Token im Kopf `Authorization`) ist der Exposure-Dienst `sign.api`: Klasse
`optional`, Standard **intern** (WireGuard, interne Netze). Weboberfläche,
`/signin`, `/admin` und tRPC bleiben nach `sign.signing` intern, auch wenn die
API offen ist.

Soll ein fremdes Programm von außen Dokumente anlegen (z. B. ein
Antragsformular über `/api/v2/template/use`), ohne dass seine Adresse als
intern gilt, bekommt der Dienst eine **Absender-Allowlist** (havora-core ≥
0.176.0, havora-proxy ≥ 0.35.0):

```sh
havora exposure set sign.api internal --allow 203.0.113.7/32
```

bzw. in der Antwortdatei:

```yaml
access:
  exposure:
    sign.api:
      allow: [203.0.113.7/32]
```

- Nur diese Absender kommen zusätzlich zu den internen Netzen an `/api/v2/*`;
  sie gelten für keinen anderen Dienst als intern, die Firewall ändert sich
  nicht.
- Geprüft wird die Adresse, die Caddy sieht. Hinter einem vorgeschalteten
  Proxy mit PROXY-Protokoll (`proxy.proxy_protocol.trusted`) ist das die
  Adresse aus dem Header; der Proxy selbst (Verbindung ohne Header) ist nie
  erlaubt.
- CrowdSec und ein Rate-Limit (300 Anfragen je Minute und Absender) bleiben
  auf dem Pfad. Den Pfad vergleicht Caddy bereinigt und gibt ihn bereinigt
  weiter (`/x/../api/v2/…` landet als `/api/v2/…` bei Documenso).
- `havora exposure set sign.api public` öffnet die API für alle (Token bleibt
  Pflicht); `default` bzw. `internal` ohne `--allow` nimmt die Liste weg.

## Aufbau

| Teil | Wo |
|---|---|
| Documenso (Container `havora-sign-documenso`, 127.0.0.1:8236) | `module/quadlet`, `module/templates/documenso.env.j2` |
| Einrichtung (root, alle 15 min): Siegel, Organisation, Team, API-Token und Webhook je Team, Paperless-Felder | `module/bin/setup`, `module/lib/*_setup.*` |
| Brücke (hv-sign, 127.0.0.1:8237; Paket-Update startet sie neu, falls sie läuft) und Abgleich (stündlich) | `module/bin/bridge`, `module/lib/sign_bridge.py`, `debian/havora-sign.postinst` |
| Status | `module/bin/status` |

Siegel (`sign.seal.mode: pki`, Standard): `module/bin/setup` holt es mit `havora-pki issue-seal` (havora-pki ≥ 0.10.0) von der Siegel-Zwischen-CA des Servers (nur EKU Document Signing, von der Root signiert, ADR 0027 Abschnitt 10) nach `<home>/seal-pki` (root) und baut daraus das PKCS#12 mit Kette für Documenso. Solange havora-pki noch keine Siegel-Zwischen-CA hat (Exit 3), endet die Einrichtung mit 75 und versucht es beim nächsten Lauf. Eine eigene Siegel-CA aus 0.1.x (`<home>/seal-ca`) entfernt sie danach.

**Was Prüfprogramme zum Siegel zeigen** (Entscheidung Thorsten 2026-11-16):
- Adobe Acrobat/Reader und EU DSS werten die EKU Document Signing aus. Ist die Root des Servers dort als vertrauenswürdig eingetragen (Seite „Zertifikat einrichten“), zeigen sie das Siegel als gültig. Ohne Root ist die Signatur gültig, der Aussteller aber „nicht vertrauenswürdig“.
- NSS-basierte Programme (pdfsig, Thunderbird, Firefox) melden das Zertifikat auch mit importierter Root als unbekannt („Unknown issue with Certificate“). Die Signatur selbst bleibt gültig.
  - Grund: NSS erkennt Signaturzertifikate nur mit der EKU emailProtection an, und zwar am Siegel und an der ausstellenden CA.
  - Das ist **bewusst so**: Siegel und Siegel-Zwischen-CA tragen nur Document Signing. Damit kann die Siegel-CA keine S/MIME-Zertifikate ausstellen.

Tests: `sh tests/run-in-container.sh` (nur auf pvebuild bzw. in der CI).

### Sie-Form der deutschen Texte

Documenso lädt die übersetzten Texte zur Laufzeit aus Katalog-Modulen, je Sprache eine Datei: `build/server/hono/packages/lib/translations/de/web.mjs` (Mails, Jobs), `build/server/assets/web-<hash>.js` (Seiten auf dem Server) und `build/client/assets/web-<hash>.js` (Browser). Die Texte sind nicht in die übrigen Bundles einkompiliert. havora-sign legt deshalb eine eigene Fassung des deutschen Katalogs nur lesend über diese Dateien (`Volume=` im Quadlet); das Image bleibt unverändert und wird nicht gespiegelt (ADR 0044).

- Quelle: `i18n/de-sie.po` (msgid englisch, msgstr in Sie-Form, Kommentar `#. alt:` mit dem bisherigen deutschen Text), Lizenz wie die Übersetzungen von Documenso (AGPL-3.0).
- Erzeugen: `tools/build-sie-catalogs` (auf pvebuild, braucht podman) startet das Image aus dem Quadlet ohne Netz mit `tools/sie-catalogs.mjs`: deutsche Kataloge suchen (gleicher Inhalt wie die hono-Datei), Einträge ersetzen (ID und Kompilieren mit `@lingui/message-utils` aus dem Image), `module/documenso-i18n/web-de-sie.js` und `manifest.json` schreiben und die `Volume=`-Zeilen im Quadlet eintragen. Fehlt eine msgid oder hat sich der deutsche Text upstream geändert, bricht es ab.
- **Update von Documenso:** neuer Digest im Quadlet → `tools/build-sie-catalogs` → Diff prüfen. Neue Du-Formen im Katalog von upstream nachtragen (Suche nach du/dich/dein/Imperativ im `de/web.po` des Tags). `tests/test_sie_catalogs.py` prüft, dass Kataloge, `de-sie.po`, Digest und Quadlet zusammenpassen.
- Browser, die eine Katalogdatei schon zwischengespeichert haben (Dateiname mit Hash, lange Cache-Dauer), zeigen die alte Fassung bis zum Ablauf ihres Caches.

## Zielgruppe und bestimmungsgemäße Verwendung

Havora Workspace ist eine Software für Unternehmen, Selbstständige und Organisationen (Unternehmer im Sinne von § 14 BGB). Sie ist dafür bestimmt, von fachkundigem Personal oder einem IT-Dienstleister auf einem eigenen Server installiert und betrieben zu werden, und ausschließlich für berufliche Zwecke gedacht. Ein Angebot an Verbraucher besteht nicht.

Der Quellcode in diesem Repository wird unentgeltlich unter der AGPL-3.0-or-later veröffentlicht, ohne Gewährleistung im Rahmen dieser Lizenz. Wer die Software aus diesem Repository selbst installiert und betreibt, tut das in eigener Verantwortung; Support, Updates und Betrieb sind nur Gegenstand eines gesonderten Vertrags mit Spille IT Solutions oder einem anderen Dienstleister.

Eine Haftung ist ausgeschlossen, soweit dies gesetzlich zulässig ist; die zwingende gesetzliche Haftung, insbesondere nach dem Produkthaftungsgesetz, bleibt unberührt.

### Sicherheitsregeln

Der Betrieb setzt voraus, dass der Betreiber diese Regeln einhält:

- Betrieb nur mit eingerichteter und regelmäßig geprüfter Datensicherung.
- Automatische Updates und Snapshots nicht abschalten.
- Dienste nur bewusst nach außen freigeben.

Einzelheiten stehen im Handbuch für Administratoren unter „Sicherheitskonzept“ (freehold-docs: `handbuch/admin/sicherheitskonzept.md`).

### Sicherheitslücken melden

Vermutete Sicherheitslücken bitte vertraulich an security@havora-it.de melden, nicht als öffentliches Ticket. Ablauf und unterstützte Versionen stehen in [SECURITY.md](SECURITY.md).

### Intended use

Havora Workspace is intended for businesses, self-employed professionals and organisations, for professional use only, installed and operated by qualified staff or an IT service provider. It is not offered to consumers. The source code is published free of charge under AGPL-3.0-or-later without warranty as set out in that licence; self-installation from this repository is at your own responsibility. Liability is excluded to the extent permitted by law; mandatory statutory liability, in particular under product liability law, remains unaffected.

Security rules for operators: run the server only with a configured and regularly tested backup; do not disable automatic updates and snapshots; expose services to the internet only deliberately. Details: administrator handbook, “Security concept” (freehold-docs: `handbuch/admin/sicherheitskonzept.md`).

Please report suspected vulnerabilities privately to security@havora-it.de, not as a public issue; see [SECURITY.md](SECURITY.md).
