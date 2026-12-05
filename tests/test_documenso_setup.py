"""lib/documenso_setup.mjs mit Ersatzmodulen statt Documenso (tests/documenso_fake).

Schwerpunkt: Rollen in der gemeinsamen Organisation über die internen
Gruppen (ADMIN für die Admins, Entzug, Inhaber unangetastet, idempotent).
Braucht node (Debian-Paket nodejs); die CI installiert es, lokal ohne node
übersprungen.
"""
import copy
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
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
        "api_token_hash": "ab" * 64, "webhook_url": "http://169.254.1.3:8237/hook/documenso",
        "webhook_secret": "w", "timezone": "Europe/Berlin", "hide_footer": False, "company_details": "Muster GmbH"}


def run(tmp_path, db, spec=SPEC):
    path = tmp_path / "db.json"
    path.write_text(json.dumps(db))
    env = dict(os.environ, HAVORA_DOCUMENSO_BASE=str(FAKE), HAVORA_FAKE_DB=str(path))
    done = subprocess.run(["node", "--input-type=module", "-e", SCRIPT.read_text()], input=json.dumps(spec),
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
