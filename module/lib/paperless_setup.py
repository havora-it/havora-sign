"""Dienstnutzer, Felder, Typen, Tags und Ansicht für Verträge in Paperless-ngx.

Läuft im Container havora-dms-paperless (havora-dms) über
  python3 manage.py shell -v 0 -c "<Lader>"
(bin/setup von havora-sign per podman exec). Der Lader liest von stdin ein
JSON {"code": <dieser Text>, "spec": {...}} und führt den Code mit SPEC
aus, also mit geladenem Django. Idempotent. Letzte Zeile der Ausgabe: JSON
mit dem Ergebnis, ohne Secrets.

SPEC:
  {"token": "<40 Zeichen>", "document_type": "Vertrag",
   "audit_document_type": "Prüfprotokoll"}

Angelegt bzw. abgeglichen (Entscheidung E6, Vorarbeit
recherche-vertragsmanagement.md):
- Nutzer havora-sign (kein Superuser, keine Anmeldung per Passwort) mit
  API-Token und nur den Rechten, die die Brücke braucht: Dokumente
  ansehen, hochladen, ändern, Notizen; Korrespondenten, Typen, Tags und
  Felder ansehen.
- Dokumenttypen Vertrag und Prüfprotokoll; Tags signiert-elektronisch,
  zuordnen, sichtpruefung-warnung.
- Custom Fields der Verträge (Signatur und Laufzeit); Auswahlfelder mit
  festen Optionen (fehlende werden ergänzt, vorhandene nie gelöscht).
- Gespeicherte Ansicht „Verträge je Kunde“ (Typ Vertrag, sortiert nach
  Korrespondent), sichtbar für alle Gruppen in Paperless.
"""
import json

from django.contrib.auth.models import Group, Permission, User
from django.db import transaction
from documents.models import CustomField, DocumentType, SavedView, SavedViewFilterRule, Tag
from rest_framework.authtoken.models import Token

USERNAME = "havora-sign"

TEXT, DATE, SELECT, LINK = (CustomField.FieldDataType.STRING, CustomField.FieldDataType.DATE,
                            CustomField.FieldDataType.SELECT, CustomField.FieldDataType.DOCUMENTLINK)
FIELDS = [
    ("Signaturstatus", SELECT, ["versendet", "teilweise", "unterzeichnet", "abgelehnt", "storniert", "abgelaufen"]),
    ("Unterzeichnet am", DATE, None),
    ("Unterzeichner", TEXT, None),
    ("Signatur-Vorgang", TEXT, None),
    ("Vertragsnummer", TEXT, None),
    ("Vorlage/Fassung", TEXT, None),
    ("Prüfprotokoll", LINK, None),
    ("Vertragsbeginn", DATE, None),
    ("Laufzeitende", DATE, None),
    ("Kündigungsfrist", SELECT, ["1 Monat", "1 Monat zum Monatsende", "3 Monate", "3 Monate zum Monatsende",
                                 "3 Monate zum Quartalsende", "6 Monate", "6 Monate zum Monatsende",
                                 "12 Monate"]),
    ("Verlängerung", SELECT, ["keine", "um 1 Monat", "um 12 Monate", "um 24 Monate", "unbefristet"]),
    ("Kündigen bis", DATE, None),
    ("Vertragsstatus", SELECT, ["Entwurf", "Freigabe", "aktiv", "gekündigt", "beendet"]),
]
TAGS = ["signiert-elektronisch", "zuordnen", "sichtpruefung-warnung"]
VIEW = "Verträge je Kunde"
# Rechte des Dienstnutzers (app_label, codename)
PERMS = ([("documents", f"{a}_document") for a in ("view", "add", "change")]
         + [("documents", f"{a}_note") for a in ("view", "add")]
         + [("documents", f"view_{m}") for m in ("correspondent", "documenttype", "tag", "customfield",
                                                  "paperlesstask")]
         + [("documents", "add_customfieldinstance"), ("documents", "change_customfieldinstance"),
            ("documents", "view_customfieldinstance")])


def select_options(field, labels):
    """Fehlende Optionen ergänzen (Format ab Paperless 2.15: Liste aus {id, label})."""
    extra = dict(field.extra_data or {})
    opts = list(extra.get("select_options") or [])
    have = {o["label"] if isinstance(o, dict) else o for o in opts}
    added = False
    for label in labels:
        if label not in have:
            opts.append({"id": label.lower().replace(" ", "-"), "label": label})
            added = True
    if added:
        extra["select_options"] = opts
        field.extra_data = extra
        field.save(update_fields=["extra_data"])
    return added


def run(spec):
    out = {"changed": []}
    with transaction.atomic():
        user, created = User.objects.get_or_create(username=USERNAME, defaults={
            "first_name": "Havora", "last_name": "Sign", "is_active": True})
        if created:
            user.set_unusable_password()
            user.save()
            out["changed"].append("user")
        if user.is_superuser or user.is_staff or not user.is_active:
            user.is_superuser = user.is_staff = False
            user.is_active = True
            user.save()
        wanted = [Permission.objects.get(content_type__app_label=a, codename=c) for a, c in PERMS]
        if set(user.user_permissions.all()) != set(wanted):
            user.user_permissions.set(wanted)
            out["changed"].append("permissions")
        token = Token.objects.filter(user=user).first()
        if token is None or token.key != spec["token"]:
            Token.objects.filter(user=user).delete()
            Token.objects.create(user=user, key=spec["token"])
            out["changed"].append("token")

        types = {}
        for name in (spec["document_type"], spec["audit_document_type"]):
            obj, created = DocumentType.objects.get_or_create(name=name, defaults={"matching_algorithm": 0})
            types[name] = obj.id
            if created:
                out["changed"].append(f"document_type:{name}")
        tags = {}
        for name in TAGS:
            obj, created = Tag.objects.get_or_create(name=name, defaults={"matching_algorithm": 0})
            tags[name] = obj.id
            if created:
                out["changed"].append(f"tag:{name}")
        fields = {}
        for name, kind, options in FIELDS:
            obj, created = CustomField.objects.get_or_create(name=name, defaults={"data_type": kind})
            if obj.data_type != kind:
                raise SystemExit(f"Feld {name!r} hat den Typ {obj.data_type}, erwartet {kind}")
            if options and select_options(obj, options):
                out["changed"].append(f"options:{name}")
            if created:
                out["changed"].append(f"field:{name}")
            fields[name] = obj.id

        view = SavedView.objects.filter(name=VIEW, owner=None).first()
        if view is None:
            # show_on_dashboard/show_in_sidebar gibt es nur bis Paperless 2.14
            # (danach Oberflächen-Einstellung je Nutzer): nur setzen, was das
            # Modell kennt
            known = {f.name for f in SavedView._meta.get_fields()}
            extra = {k: v for k, v in {"show_on_dashboard": False, "show_in_sidebar": True}.items() if k in known}
            view = SavedView.objects.create(
                name=VIEW, owner=None, **extra,
                sort_field="correspondent__name", sort_reverse=False,
                display_fields=["title", "correspondent", f"custom_field_{fields['Signaturstatus']}",
                                f"custom_field_{fields['Unterzeichnet am']}",
                                f"custom_field_{fields['Laufzeitende']}",
                                f"custom_field_{fields['Kündigen bis']}"])
            # rule_type 4: Dokumenttyp ist
            SavedViewFilterRule.objects.create(saved_view=view, rule_type=4,
                                               value=str(types[spec["document_type"]]))
            out["changed"].append("saved_view")
        try:
            from guardian.shortcuts import assign_perm
            for group in Group.objects.all():
                assign_perm("view_savedview", group, view)
        except ImportError:
            pass
    out.update({"user": user.id, "document_types": types, "tags": tags, "fields": fields, "view": view.id})
    return out


# SPEC setzt der Lader (bin/setup)
print(json.dumps(run(globals()["SPEC"])))
