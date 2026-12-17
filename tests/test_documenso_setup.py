"""lib/documenso_setup.mjs mit Ersatzmodulen statt Documenso (tests/documenso_fake).

Schwerpunkt: Rollen in der gemeinsamen Organisation über die internen
Gruppen (ADMIN für die Admins, Entzug, Inhaber unangetastet, idempotent).
Braucht node (Debian-Paket nodejs); die CI installiert es, lokal ohne node
übersprungen.
"""
import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "module/lib"))
import sign_bridge  # noqa: E402
SCRIPT = ROOT / "module/lib/documenso_setup.mjs"
FAKE = ROOT / "tests/documenso_fake"

if not shutil.which("node"):
    if os.environ.get("CI"):
        raise RuntimeError("node fehlt (nodejs), in der CI Pflicht")
    pytest.skip("node fehlt", allow_module_level=True)

ROLES = {"ADMIN": "grp_admin", "MANAGER": "grp_manager", "MEMBER": "grp_member"}


def user(uid, email, roles=("USER",)):
    return {"id": uid, "email": email, "roles": list(roles), "disabled": False}


def seed():
    users = [user("svc", "havora-sign@muster.de"), user("anna", "anna@muster.de"),
             user("ex", "ex@muster.de", ("USER", "ADMIN")), user("olaf", "olaf@muster.de"),
             user("mia", "mia@muster.de"), user("max", "max@muster.de"), user("neu", "Neu@muster.de"),
             user("bea", "bea@muster.de")]
    # Mitglieder mit ihrer internen Gruppe; neu und bea sind noch keine
    members = {"svc": "ADMIN", "anna": "MEMBER", "ex": "ADMIN", "olaf": "ADMIN", "mia": "MANAGER", "max": "MANAGER"}
    groups = [{"id": gid, "organisationId": "org1", "type": "INTERNAL_ORGANISATION", "organisationRole": role}
              for role, gid in ROLES.items()]
    # Eigene Gruppe (CUSTOM) mit ADMIN-Rolle: gehört nicht dem Abgleich
    groups.append({"id": "grp_custom", "organisationId": "org1", "type": "CUSTOM", "organisationRole": "ADMIN"})
    return {
        "user": users,
        "organisation": [{"id": "org1", "url": "havora", "name": "Muster GmbH", "ownerUserId": "olaf",
                          "organisationClaimId": "claim1", "organisationGlobalSettingsId": "set1"}],
        "organisationGroup": groups,
        "organisationMember": [{"id": f"m_{u}", "userId": u, "organisationId": "org1"} for u in members],
        "organisationGroupMember": [{"id": f"gm_{u}", "organisationMemberId": f"m_{u}", "groupId": ROLES[r]}
                                    for u, r in members.items()]
        + [{"id": "gm_ex_custom", "organisationMemberId": "m_ex", "groupId": "grp_custom"}],
        "team": [{"id": "team1", "url": "havora-vertraege", "organisationId": "org1"}],
        "organisationClaim": [{"id": "claim1", "teamCount": 0, "memberCount": 0,
                               "flags": {"signingReminders": True, "allowCustomBranding": False,
                                         "hidePoweredBy": False}}],
        "organisationGlobalSettings": [{"id": "set1", "documentLanguage": "de", "documentTimezone": "Europe/Berlin",
                                        "documentDateFormat": "dd.MM.yyyy", "includeAuditLog": True,
                                        "includeSigningCertificate": True, "includeSenderDetails": True,
                                        "brandingEnabled": False, "brandingCompanyDetails": ""}],
        "apiToken": [], "webhook": [],
    }


SPEC = {"service_email": "havora-sign@muster.de", "organisation_name": "Muster GmbH", "team_name": "Verträge",
        "team_url": "havora-vertraege", "org_url": "havora",
        "admins": ["anna@muster.de", "max@muster.de", "neu@muster.de"],
        "api_token": "api_basis", "webhook_url": "http://169.254.1.3:8237/hook/documenso",
        "webhook_secret": "w", "timezone": "Europe/Berlin", "branding": True, "hide_footer": True,
        "company_details": "Muster GmbH\nHauptstraße 1\n12345 Musterstadt", "website_url": "https://www.muster.de"}
SEAL_SCRIPT = ROOT / "module/lib/documenso_seal.mjs"


def run(tmp_path, db, spec=SPEC, script=SCRIPT, extra_env=None):
    path = tmp_path / "db.json"
    path.write_text(json.dumps(db))
    env = dict(os.environ, HAVORA_DOCUMENSO_BASE=str(FAKE), HAVORA_FAKE_DB=str(path), **(extra_env or {}))
    done = subprocess.run(["node", "--input-type=module", "-e", script.read_text()], input=json.dumps(spec),
                          env=env, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout.splitlines()[-1]), json.loads(path.read_text())


def internal_role(db, uid):
    ids = {gm["groupId"] for gm in db["organisationGroupMember"] if gm["organisationMemberId"] in
           {m["id"] for m in db["organisationMember"] if m["userId"] == uid}}
    return sorted(role for role, gid in ROLES.items() if gid in ids)


def roles(db, uid):
    return next(u["roles"] for u in db["user"] if u["id"] == uid)


def test_admins_become_organisation_admins(tmp_path):
    result, db = run(tmp_path, seed())
    # Bestehendes Mitglied und MANAGER wechseln in die interne ADMIN-Gruppe (genau eine interne Gruppe)
    assert internal_role(db, "anna") == ["ADMIN"] and internal_role(db, "max") == ["ADMIN"]
    # Neues Konto kommt gleich als ADMIN in die Organisation, Mailadresse ohne Groß/klein
    assert internal_role(db, "neu") == ["ADMIN"] and "neu" in result["members_added"]
    assert internal_role(db, "bea") == ["MEMBER"]
    assert sorted(result["org_admins_set"]) == ["anna", "max", "neu"]
    assert "ADMIN" in roles(db, "anna") and "ADMIN" in roles(db, "neu")


def test_revoke_organisation_admin(tmp_path):
    result, db = run(tmp_path, seed())
    # ex steht nicht mehr in der Liste: zurück nach MEMBER, Instanz-Admin weg
    assert internal_role(db, "ex") == ["MEMBER"] and "ADMIN" not in roles(db, "ex")
    assert result["org_admins_removed"] == ["ex"]
    # Eigene Gruppen (CUSTOM) fasst der Abgleich nicht an
    assert {"id": "gm_ex_custom", "organisationMemberId": "m_ex", "groupId": "grp_custom"} in \
        db["organisationGroupMember"]
    # MANAGER ohne Admin-Gruppe bleibt MANAGER
    assert internal_role(db, "mia") == ["MANAGER"]


def test_owner_and_service_untouched(tmp_path):
    before = seed()
    _, db = run(tmp_path, copy.deepcopy(before))
    # Inhaber olaf steht nicht in der Liste, bleibt aber ADMIN der Organisation
    assert internal_role(db, "olaf") == ["ADMIN"]
    assert internal_role(db, "svc") == ["ADMIN"]
    assert db["organisation"][0]["ownerUserId"] == "olaf"
    keep = [gm for gm in before["organisationGroupMember"] if gm["id"] in ("gm_olaf", "gm_svc")]
    assert all(gm in db["organisationGroupMember"] for gm in keep)


def test_idempotent(tmp_path):
    _, db = run(tmp_path, seed())
    result, again = run(tmp_path, db)
    assert result["org_admins_set"] == result["org_admins_removed"] == []
    assert result["admins_set"] == result["members_added"] == result["changed"] == []
    assert again == db


def test_ad_unreadable_keeps_roles(tmp_path):
    """admins null (AD nicht lesbar): weder Instanz- noch Organisationsrollen ändern; neue Konten als MEMBER."""
    result, db = run(tmp_path, seed(), dict(SPEC, admins=None))
    assert internal_role(db, "ex") == ["ADMIN"] and "ADMIN" in roles(db, "ex")
    assert internal_role(db, "anna") == ["MEMBER"] and internal_role(db, "max") == ["MANAGER"]
    assert internal_role(db, "neu") == ["MEMBER"]
    assert result["org_admins_set"] == result["org_admins_removed"] == result["admins_set"] == []


def sha512(text):
    return hashlib.sha512(text.encode()).hexdigest()


HOOK = "http://169.254.1.3:8237/hook/documenso"


def seed_teams():
    """Weitere Teams: Team beta der gemeinsamen Organisation (mit eigenem Webhook des Nutzers),
    persönliches Team von anna, persönliche Organisationen interner und gesperrter Konten."""
    db = seed()
    db["user"] += [user("del", "deleted-account@sign.muster.de"), user("sa", "serviceaccount@sign.muster.de"),
                   dict(user("weg", "weg@muster.de"), disabled=True)]
    db["organisation"] += [{"id": f"org_{u}", "url": f"org_{u}", "name": "Personal Organisation",
                            "type": "PERSONAL", "ownerUserId": u} for u in ("anna", "del", "sa", "weg")]
    db["organisation"][0]["type"] = "ORGANISATION"
    db["team"] += [{"id": "team2", "url": "beta", "name": "Beta", "organisationId": "org1"},
                   {"id": "team_anna", "url": "personal_anna", "name": "Personal Team", "organisationId": "org_anna"},
                   {"id": "team_del", "url": "del", "name": "Personal Team", "organisationId": "org_del"},
                   {"id": "team_sa", "url": "sa", "name": "Personal Team", "organisationId": "org_sa"},
                   {"id": "team_weg", "url": "weg", "name": "Personal Team", "organisationId": "org_weg"}]
    db["webhook"] = [{"id": "eigen", "webhookUrl": "https://www.muster.de/api/beta/webhook",
                      "eventTriggers": ["DOCUMENT_COMPLETED"], "secret": "s", "enabled": True,
                      "userId": "anna", "teamId": "team2"}]
    db["apiToken"] = [{"id": "fremd", "name": "DOCUMENSO_TOKEN", "token": "cd" * 64, "teamId": "team2",
                       "userId": "anna"}]
    return db


def test_bridge_token_and_webhook_in_every_team(tmp_path):
    before = seed_teams()
    result, db = run(tmp_path, copy.deepcopy(before))
    # Haupt-Team zuerst, dann alle Teams der Organisationen aktiver Nutzer; interne und gesperrte nicht
    assert [(t["id"], t["main"], t["personal"]) for t in result["teams"]] == \
        [("team1", True, False), ("team2", False, False), ("team_anna", False, True)]
    tokens = {t["teamId"]: t for t in db["apiToken"] if t["name"] == "havora-sign-bridge"}
    assert set(tokens) == {"team1", "team2", "team_anna"}
    # Haupt-Team: Token aus bridge.json, weitere: abgeleitet wie in der Brücke (team_token)
    assert tokens["team1"]["token"] == sha512("api_basis")
    assert tokens["team2"]["token"] == sha512(sign_bridge.team_token("api_basis", "team2"))
    assert tokens["team_anna"]["token"] == sha512(sign_bridge.team_token("api_basis", "team_anna"))
    assert len({t["token"] for t in tokens.values()}) == 3
    # Token und Webhook gehören dem Inhaber der Organisation (Mitglied jedes Teams)
    assert tokens["team2"]["userId"] == "olaf" and tokens["team_anna"]["userId"] == "anna"
    hooks = {h["teamId"]: h for h in db["webhook"] if h["webhookUrl"] == HOOK}
    assert set(hooks) == {"team1", "team2", "team_anna"}
    assert all(h["secret"] == "w" and h["enabled"] and "DOCUMENT_COMPLETED" in h["eventTriggers"]
               for h in hooks.values())
    # Eigener Webhook und eigenes Token des Nutzers bleiben
    assert before["webhook"][0] in db["webhook"] and before["apiToken"][0] in db["apiToken"]
    assert "api_token:beta" in result["changed"] and "webhook:personal_anna" in result["changed"]
    # Idempotent
    again, db2 = run(tmp_path, db)
    assert again["changed"] == [] and db2 == db


def test_new_team_and_changed_token(tmp_path):
    _, db = run(tmp_path, seed_teams())
    # Neues Team in der Oberfläche, Webhook der Brücke abgeschaltet, Token neu (Secret gedreht)
    db["team"].append({"id": "team3", "url": "einkauf", "name": "Einkauf", "organisationId": "org1"})
    next(h for h in db["webhook"] if h["teamId"] == "team2" and h["webhookUrl"] == HOOK)["enabled"] = False
    result, db = run(tmp_path, db, dict(SPEC, api_token="api_neu"))
    assert "team3" in [t["id"] for t in result["teams"]]
    tokens = {t["teamId"]: t["token"] for t in db["apiToken"] if t["name"] == "havora-sign-bridge"}
    assert tokens["team1"] == sha512("api_neu")
    assert tokens["team3"] == sha512(sign_bridge.team_token("api_neu", "team3"))
    assert tokens["team2"] == sha512(sign_bridge.team_token("api_neu", "team2"))
    assert all(h["enabled"] for h in db["webhook"] if h["webhookUrl"] == HOOK)
    assert "webhook:beta" in result["changed"] and "webhook:einkauf" in result["changed"]


# --- Branding (Fußzeile der Mails) ----------------------------------------------------
def test_branding_organisation_and_claim(tmp_path):
    """Firmenangaben statt „Documenso, Inc., San Francisco“; hidePoweredBy nach hide_footer."""
    result, db = run(tmp_path, seed())
    s = db["organisationGlobalSettings"][0]
    assert s["brandingEnabled"] is True and s["brandingUrl"] == "https://www.muster.de"
    assert s["brandingCompanyDetails"] == "Muster GmbH\nHauptstraße 1\n12345 Musterstadt"
    flags = db["organisationClaim"][0]["flags"]
    assert flags["allowCustomBranding"] is True and flags["hidePoweredBy"] is True and flags["signingReminders"]
    assert "settings" in result["changed"] and "claim" in result["changed"]
    again, db2 = run(tmp_path, db)
    assert again["changed"] == [] and db2 == db


def test_branding_keeps_powered_by_when_asked(tmp_path):
    _, db = run(tmp_path, seed(), dict(SPEC, hide_footer=False))
    flags = db["organisationClaim"][0]["flags"]
    assert flags["allowCustomBranding"] is True and flags["hidePoweredBy"] is False
    assert db["organisationGlobalSettings"][0]["brandingEnabled"] is True


def test_branding_off_leaves_ui_settings(tmp_path):
    """branding false: eigene Einstellungen aus der Oberfläche bleiben."""
    db = seed()
    db["organisationGlobalSettings"][0].update(brandingEnabled=True, brandingCompanyDetails="Von Hand",
                                               brandingUrl="https://hand.de")
    db["organisationClaim"][0]["flags"].update(allowCustomBranding=True, hidePoweredBy=True)
    _, after = run(tmp_path, copy.deepcopy(db), dict(SPEC, branding=False))
    assert after["organisationGlobalSettings"][0]["brandingCompanyDetails"] == "Von Hand"
    assert after["organisationClaim"][0]["flags"]["hidePoweredBy"] is True


def test_branding_teams_inherit_and_other_organisations(tmp_path):
    db = seed_teams()
    # Team beta hat Branding „aus“ (false): erbt wieder; persönliche Organisation von anna ohne Branding
    db["team"][1]["teamGlobalSettingsId"] = "ts2"
    db["team"][0]["teamGlobalSettingsId"] = "ts1"
    db["teamGlobalSettings"] = [{"id": "ts1", "brandingEnabled": None}, {"id": "ts2", "brandingEnabled": False}]
    anna = next(o for o in db["organisation"] if o["id"] == "org_anna")
    anna.update(organisationClaimId="claim_anna", organisationGlobalSettingsId="set_anna")
    db["organisationClaim"].append({"id": "claim_anna", "teamCount": 1, "memberCount": 1, "flags": {}})
    db["organisationGlobalSettings"].append({"id": "set_anna", "brandingEnabled": False,
                                             "brandingCompanyDetails": "", "brandingUrl": ""})
    result, after = run(tmp_path, db)
    ts = {s["id"]: s["brandingEnabled"] for s in after["teamGlobalSettings"]}
    assert ts == {"ts1": None, "ts2": None} and "branding_inherit:beta" in result["changed"]
    own = next(s for s in after["organisationGlobalSettings"] if s["id"] == "set_anna")
    assert own["brandingEnabled"] is True and own["brandingCompanyDetails"].startswith("Muster GmbH")
    claim = next(c for c in after["organisationClaim"] if c["id"] == "claim_anna")
    # Grenzen der persönlichen Organisation bleiben, nur die Branding-Flags
    assert claim["flags"] == {"allowCustomBranding": True, "hidePoweredBy": True} and claim["teamCount"] == 1
    # Eigenes Branding einer weiteren Organisation bleibt
    own.update(brandingCompanyDetails="Anna privat")
    again, after2 = run(tmp_path, after)
    assert again["changed"] == []
    assert next(s for s in after2["organisationGlobalSettings"] if s["id"] == "set_anna")[
        "brandingCompanyDetails"] == "Anna privat"


# --- Versiegelung überwachen und erneut anstoßen (lib/documenso_seal.mjs) -------------
NOW = "2026-12-14T12:00:00.000Z"


def envelope(eid, num, status="PENDING", deleted=None):
    return {"id": eid, "secondaryId": f"document_{num}", "title": f"Vertrag {num}", "status": status,
            "type": "DOCUMENT", "deletedAt": deleted}


def rcpt(eid, status, signed, role="SIGNER"):
    return {"envelopeId": eid, "role": role, "signingStatus": status, "signedAt": signed}


def seal_db():
    return {
        "envelope": [envelope("env_alt", 1), envelope("env_neu", 2), envelope("env_offen", 3),
                     envelope("env_fertig", 4, "COMPLETED"), envelope("env_abgelehnt", 5),
                     envelope("env_geloescht", 6, deleted="2026-12-14T08:00:00.000Z"),
                     envelope("env_lauf", 7)],
        "recipient": [
            # alle unterschrieben, seit 3 h: hängt; CC zählt nicht
            rcpt("env_alt", "SIGNED", "2026-12-14T08:00:00.000Z"), rcpt("env_alt", "SIGNED", "2026-12-14T09:00:00.000Z"),
            rcpt("env_alt", "NOT_SIGNED", None, role="CC"),
            # gerade erst unterschrieben (10 min): noch nicht
            rcpt("env_neu", "SIGNED", "2026-12-14T11:50:00.000Z"),
            # einer fehlt noch
            rcpt("env_offen", "SIGNED", "2026-12-14T08:00:00.000Z"), rcpt("env_offen", "NOT_SIGNED", None),
            rcpt("env_fertig", "SIGNED", "2026-12-14T08:00:00.000Z"),
            # Ablehnung versiegelt ebenfalls
            rcpt("env_abgelehnt", "REJECTED", "2026-12-14T09:00:00.000Z"), rcpt("env_abgelehnt", "NOT_SIGNED", None),
            rcpt("env_geloescht", "SIGNED", "2026-12-14T08:00:00.000Z"),
            # Job läuft gerade
            rcpt("env_lauf", "SIGNED", "2026-12-14T08:00:00.000Z"),
        ],
        "backgroundJob": [
            {"jobId": "internal.seal-document", "status": "FAILED", "payload": {"documentId": 1},
             "updatedAt": "2026-12-14T09:30:00.000Z"},
            {"jobId": "internal.seal-document", "status": "FAILED", "payload": {"documentId": 4},
             "updatedAt": "2026-12-14T09:30:00.000Z"},
            # älter als 24 h: zählt nicht
            {"jobId": "internal.seal-document", "status": "FAILED", "payload": {"documentId": 1},
             "updatedAt": "2026-12-12T09:30:00.000Z"},
            {"jobId": "internal.seal-document", "status": "PROCESSING", "payload": {"documentId": 7},
             "updatedAt": "2026-12-14T11:55:00.000Z"},
            {"jobId": "internal.send-signing-email", "status": "FAILED", "payload": {"documentId": 1},
             "updatedAt": "2026-12-14T09:30:00.000Z"},
        ],
    }


def run_seal(tmp_path, db, **spec):
    spec = {"stuck_after_min": 30, "failed_hours": 24, "reseal": True, "blocked": [], **spec}
    return run(tmp_path, db, spec, SEAL_SCRIPT, {"HAVORA_NOW": NOW, "HAVORA_SEAL_WAIT_MS": "0"})


def test_seal_finds_stuck_and_failed(tmp_path):
    result, db = run_seal(tmp_path, seal_db(), reseal=False)
    assert [s["id"] for s in result["stuck"]] == ["env_alt", "env_abgelehnt", "env_lauf"]
    alt = result["stuck"][0]
    assert alt["document_id"] == 1 and alt["since"] == "2026-12-14T09:00:00.000Z" and alt["title"] == "Vertrag 1"
    assert result["failed_jobs"] == 1 and result["failed_jobs_resolved"] == 1
    assert result["triggered"] == [] and "triggered" not in db


def test_seal_triggers_like_reseal_button(tmp_path):
    result, db = run_seal(tmp_path, seal_db(), blocked=["env_abgelehnt"])
    # wie trpc admin reseal: internal.seal-document, isResealing false (Umschlag noch offen)
    assert db["triggered"] == [{"name": "internal.seal-document", "payload": {"documentId": 1, "isResealing": False}}]
    assert result["triggered"] == ["env_alt"] and result["running"] == ["env_lauf"]
    # Status nie per SQL umgestellt
    assert [e["status"] for e in db["envelope"]] == [e["status"] for e in seal_db()["envelope"]]


def test_seal_trigger_error_reported(tmp_path):
    path = tmp_path / "db.json"
    path.write_text(json.dumps(seal_db()))
    env = dict(os.environ, HAVORA_DOCUMENSO_BASE=str(FAKE), HAVORA_FAKE_DB=str(path), HAVORA_NOW=NOW,
               HAVORA_SEAL_WAIT_MS="0", HAVORA_FAKE_TRIGGER_FAIL="1")
    spec = {"reseal": True, "blocked": []}
    done = subprocess.run(["node", "--input-type=module", "-e", SEAL_SCRIPT.read_text()], input=json.dumps(spec),
                          env=env, capture_output=True, text=True, timeout=60)
    result = json.loads(done.stdout.splitlines()[-1])
    assert result["triggered"] == [] and result["errors"][0].startswith("env_alt: Test: Auftrag abgelehnt")


# --- Teamname und Standardbetreff/-text in Sie-Form (0.6.1) ------------------------
SUBJECT = "Bitte unterschreiben Sie: {document.name}"
MESSAGE = "Guten Tag {signer.name},\n\nbitte unterschreiben Sie.\n\nMit freundlichen Grüßen\nMuster GmbH"


def seed_meta():
    db = seed()
    db["envelope"] = [
        {"id": "tpl", "teamId": "team1", "type": "TEMPLATE", "status": "DRAFT", "deletedAt": None,
         "documentMetaId": "m_tpl"},
        {"id": "draft", "teamId": "team1", "type": "DOCUMENT", "status": "DRAFT", "deletedAt": None,
         "documentMetaId": "m_draft"},
        {"id": "sent", "teamId": "team1", "type": "DOCUMENT", "status": "PENDING", "deletedAt": None,
         "documentMetaId": "m_sent"},
        {"id": "own", "teamId": "team1", "type": "TEMPLATE", "status": "DRAFT", "deletedAt": None,
         "documentMetaId": "m_own"},
    ]
    db["documentMeta"] = [{"id": "m_tpl", "subject": None, "message": None},
                          {"id": "m_draft", "subject": "", "message": None},
                          {"id": "m_sent", "subject": None, "message": None},
                          {"id": "m_own", "subject": "Eigener Betreff", "message": "Eigener Text"}]
    return db


def metas(db):
    return {m["id"]: (m["subject"], m["message"]) for m in db["documentMeta"]}


def test_team_name_is_company(tmp_path):
    db = seed()
    db["team"][0]["name"] = "Verträge"
    result, after = run(tmp_path, db, dict(SPEC, team_name="Muster GmbH"))
    assert after["team"][0]["name"] == "Muster GmbH" and "team_name" in result["changed"]
    again, _ = run(tmp_path, after, dict(SPEC, team_name="Muster GmbH"))
    assert "team_name" not in again["changed"]


def test_email_defaults_in_templates_and_drafts(tmp_path):
    spec = dict(SPEC, email_subject=SUBJECT, email_message=MESSAGE, previous_subject=None, previous_message=None)
    result, db = run(tmp_path, seed_meta(), spec)
    m = metas(db)
    # Vorlage und Entwurf bekommen den Standard, versendete und eigene bleiben
    assert m["m_tpl"] == (SUBJECT, MESSAGE) and m["m_draft"] == (SUBJECT, MESSAGE)
    assert m["m_sent"] == (None, None) and m["m_own"] == ("Eigener Betreff", "Eigener Text")
    assert sorted(c for c in result["changed"] if c.startswith("email_defaults")) == \
        ["email_defaults:draft", "email_defaults:tpl"]
    # Trigger für neue Umschläge mit den Standards in havora_email_defaults
    assert db["havora_email_defaults"] == {"subject": SUBJECT, "message": MESSAGE} and db["trigger"]
    assert {"email_default:subject", "email_default:message", "email_default:trigger"} <= set(result["changed"])
    assert any(s.startswith("CREATE OR REPLACE FUNCTION havora_email_defaults_fill") for s in db["sql"])
    again, db2 = run(tmp_path, db, dict(spec, previous_subject=SUBJECT, previous_message=MESSAGE))
    assert not [c for c in again["changed"] if c.startswith("email_default")]
    assert metas(db2) == metas(db) and db2["havora_email_defaults"] == db["havora_email_defaults"]
    # Geänderter Standard ersetzt nur den bisherigen Standard
    new = dict(spec, email_subject="Neu: {document.name}", previous_subject=SUBJECT, previous_message=MESSAGE)
    _, db3 = run(tmp_path, db, new)
    assert metas(db3)["m_tpl"] == ("Neu: {document.name}", MESSAGE) and metas(db3)["m_own"][0] == "Eigener Betreff"
    # Leer: zurück zum Standard von Documenso (Feld leer)
    _, db4 = run(tmp_path, db3, dict(new, email_subject="", previous_subject="Neu: {document.name}"))
    assert metas(db4)["m_tpl"][0] is None and db4["havora_email_defaults"]["subject"] == ""


def test_email_defaults_untouched_with_old_config(tmp_path):
    _, db = run(tmp_path, seed_meta(), dict(SPEC, email_subject=None, email_message=None))
    assert metas(db) == metas(seed_meta()) and "havora_email_defaults" not in db and not db.get("sql")


def test_email_defaults_probe_ok(tmp_path):
    spec = dict(SPEC, email_subject=SUBJECT, email_message=MESSAGE, previous_subject=None, previous_message=None)
    result, db = run(tmp_path, seed_meta(), spec)
    assert result["email_defaults"] == {"trigger": True, "probe": "ok", "error": None}
    # Abgeschalteter Trigger wird wieder eingeschaltet
    result2, db2 = run(tmp_path, dict(db, trigger_enabled="D"), spec)
    assert "email_default:trigger_enabled" in result2["changed"] and result2["email_defaults"]["probe"] == "ok"


def test_email_defaults_probe_reports_broken_trigger(tmp_path):
    spec = dict(SPEC, email_subject=SUBJECT, email_message=MESSAGE, previous_subject=None, previous_message=None)
    _, db = run(tmp_path, seed_meta(), spec)
    result, _ = run(tmp_path, dict(db, trigger_broken=True), spec)
    assert result["email_defaults"]["probe"].startswith("greift nicht")


def test_email_defaults_error_does_not_stop_setup(tmp_path):
    """Scheitert der Trigger (z. B. "DocumentMeta" umbenannt), läuft die übrige Einrichtung weiter."""
    spec = dict(SPEC, email_subject=SUBJECT, email_message=MESSAGE, previous_subject=None, previous_message=None)
    db = dict(seed_meta(), sql_error="CREATE OR REPLACE FUNCTION")
    result, after = run(tmp_path, db, spec)
    assert result["email_defaults"]["trigger"] is False and "gescheitert" in result["email_defaults"]["error"]
    assert result["team"] and metas(after)["m_tpl"] == (SUBJECT, MESSAGE)


def _trigger_sql():
    """SQL der Triggerfunktion aus documenso_setup.mjs (Konstante EMAIL_DEFAULTS_FUNCTION)."""
    text = SCRIPT.read_text()
    start = text.index("const EMAIL_DEFAULTS_FUNCTION = `") + len("const EMAIL_DEFAULTS_FUNCTION = `")
    return text[start:text.index("`;", start)]


@pytest.mark.skipif(not os.environ.get("PGHOST") or not shutil.which("psql"),
                    reason="nur mit PostgreSQL (tests/ci.sh: pg_virtualenv)")
def test_email_defaults_trigger_in_postgres():
    """Echte Triggerfunktion: füllt leere Felder; fehlende Spalte oder Tabelle verhindert nie das Einfügen."""
    def psql(sql):
        done = subprocess.run(["psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1"], input=sql,
                              capture_output=True, text=True, timeout=60)
        assert done.returncode == 0, done.stderr
        return done.stdout.strip()

    psql('DROP TABLE IF EXISTS "DocumentMeta", havora_email_defaults; '
         'CREATE TABLE "DocumentMeta" (id text PRIMARY KEY, subject text, message text, language text DEFAULT \'de\');'
         'CREATE TABLE havora_email_defaults (key text PRIMARY KEY, value text NOT NULL);'
         "INSERT INTO havora_email_defaults VALUES ('subject', 'Bitte unterschreiben Sie'), ('message', '');")
    psql(_trigger_sql() + ";\n" + 'CREATE TRIGGER havora_email_defaults BEFORE INSERT ON "DocumentMeta" '
         "FOR EACH ROW EXECUTE FUNCTION havora_email_defaults_fill();")
    assert psql("""INSERT INTO "DocumentMeta" (id) VALUES ('a') RETURNING coalesce(subject, '-') || '|' || coalesce(message, '-');""") \
        == "Bitte unterschreiben Sie|-"
    assert psql("""INSERT INTO "DocumentMeta" (id, subject) VALUES ('b', 'Eigen') RETURNING subject;""") == "Eigen"
    # Tabelle der Standards fehlt: Dokument wird trotzdem angelegt
    psql("DROP TABLE havora_email_defaults;")
    assert psql("""INSERT INTO "DocumentMeta" (id) VALUES ('c') RETURNING coalesce(subject, '-');""") == "-"
    # Upstream benennt die Spalte um: Dokument wird trotzdem angelegt
    psql('ALTER TABLE "DocumentMeta" RENAME COLUMN subject TO email_subject;')
    assert psql("""INSERT INTO "DocumentMeta" (id) VALUES ('d') RETURNING id;""") == "d"
    psql('DROP TABLE "DocumentMeta";')
