# Sicherheitsrichtlinie

Diese Richtlinie gilt für alle Repositories von Havora Workspace in der Organisation `freehold-office` (Codename freehold) und für die daraus gebauten Pakete und Images.

## Sicherheitslücken melden

Bitte melden Sie vermutete Sicherheitslücken vertraulich per E-Mail an **security@havora-it.de**, nicht als öffentliches Ticket, Pull Request oder Diskussionsbeitrag.

Hilfreich sind:

- betroffenes Repository, Paket oder Image und die Version,
- Beschreibung der Lücke und ihrer Auswirkung,
- Schritte zum Nachvollziehen, gegebenenfalls ein Proof of Concept,
- ob und wann Sie die Lücke veröffentlichen möchten und ob Sie namentlich genannt werden möchten.

Bitte nutzen Sie eine Lücke nur so weit aus, wie es für den Nachweis nötig ist: kein Zugriff auf fremde Daten, keine Beeinträchtigung fremder Systeme, keine Angriffe auf Server von Kunden.

Betrifft die Lücke ein eingesetztes Fremdprojekt (z. B. Debian, Stalwart, OpenCloud, Collabora, Synapse), melden Sie sie bitte auch dort. Wir stimmen uns auf Wunsch mit dem jeweiligen Projekt ab.

## Unterstützte Versionen

| Was | Sicherheitsupdates |
|---|---|
| Aktuelle Paketversion aus `apt.havora-it.de` bzw. aktuelles Image aus `registry.havora-it.de` | ja |
| Aktueller Stand auf `main` (Repositories ohne Paket, z. B. Dokumentation) | ja |
| Ältere Paket- und Imageversionen | nein, Korrekturen kommen als neue Version |

Havora-Pakete werden fortlaufend veröffentlicht; Sicherheitskorrekturen erscheinen als neue Paket- bzw. Imageversion und kommen über die automatischen Updates auf die Server.

Eine Generation von Havora ist an eine Debian-Version gebunden, derzeit **Debian 13 (trixie)**. Havora liefert Sicherheitsupdates, solange die genutzte Debian-Version Sicherheitsupdates bekommt. Die Unterstützung einer Generation endet ein Jahr nach Veröffentlichung der nächsten Generation; für den Wechsel gibt es einen In-place-Upgrade-Pfad. Einzelheiten stehen im Handbuch für Administratoren unter „Sicherheitskonzept“ (freehold-docs: `handbuch/admin/sicherheitskonzept.md`).

## Ablauf

1. **Eingangsbestätigung:** Wir bestätigen den Eingang Ihrer Meldung. Ziel: innerhalb von 3 Werktagen.
2. **Bewertung:** Wir prüfen die Meldung, bewerten den Schweregrad und teilen Ihnen das Ergebnis mit. Ziel: innerhalb von 10 Werktagen.
3. **Behebung:** Wir beheben die Lücke so schnell, wie Schweregrad und Aufwand es zulassen, und halten Sie über den Stand auf dem Laufenden. Die Korrektur erscheint als neue Paket- bzw. Imageversion.
4. **Veröffentlichung:** Wir veröffentlichen die Lücke abgestimmt mit Ihnen, nachdem die Korrektur verfügbar ist. Ziel: spätestens 90 Tage nach der Meldung; ein anderer Zeitpunkt nach Absprache. Auf Wunsch nennen wir Sie als Finder.

Die Zeitangaben sind Ziele, keine zugesicherten Fristen. Ein Prämienprogramm (Bug Bounty) gibt es nicht.

## English

Please report suspected vulnerabilities privately by e-mail to **security@havora-it.de**, not as a public issue, pull request or discussion. Include the affected repository, package or image and version, a description and impact, steps to reproduce, and your disclosure plans.

Supported: the current package version from `apt.havora-it.de`, the current image from `registry.havora-it.de` and the current state of `main`. Older versions receive no fixes; fixes are released as new versions and reach servers through automatic updates. A Havora generation is tied to a Debian release (currently Debian 13 “trixie”) and receives security updates as long as that Debian release does; support for a generation ends one year after the next generation is released, and an in-place upgrade path is provided.

Process: we acknowledge receipt (target: 3 working days), assess the report (target: 10 working days), fix it as fast as severity and effort allow, and disclose in coordination with you once a fix is available (target: no later than 90 days after the report). These are targets, not guaranteed deadlines. There is no bug bounty.
