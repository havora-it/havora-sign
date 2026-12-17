"""Modul sign: Vertrag, Schema, Templates, Quadlet, Brücke, Einrichtung, Status.

Rendert wie havora-core (Jinja2, StrictUndefined, Globals hostname, secret,
database, smtp, visibility), aber mit Stubs statt des Pakets. Den
Modulvertrag gegen das echte havora-core prüft die CI mit havora module
lint.
"""
import configparser
import copy
import datetime
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path

import jinja2
import jsonschema
import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
MODULE = ROOT / "module"
META = yaml.safe_load((MODULE / "module.yaml").read_text())
SCHEMA = json.loads((MODULE / "schema.json").read_text())
sys.path.insert(0, str(MODULE / "lib"))
import sign_bridge  # noqa: E402

# Wie smtp() von havora-core: sender mit Anzeigename (smtp.name des Moduls)
RELAY = {"host": "mail.muster.de", "port": 587, "encryption": "starttls", "username": "havora-smtp-sign",
         "password": "Pw0rd", "sender": "Elektronische Unterschrift <noreply@muster.de>",
         "sender_name": "Elektronische Unterschrift", "sender_address": "noreply@muster.de", "local": True}


def defaults(schema, value=None):
    value = {} if value is None else copy.deepcopy(value)
    for key, sub in schema.get("properties", {}).items():
        if key not in value and "default" in sub:
            value[key] = copy.deepcopy(sub["default"])
        if isinstance(value.get(key), dict) and "properties" in sub:
            value[key] = defaults(sub, value[key])
    return value


def config(sign=None, mail=True):
    cfg = {
        "customer": {"id": "muster", "name": "Muster GmbH", "timezone": "Europe/Berlin"},
        "domain": {"primary": "muster.de", "hostnames": {}},
        "sign": defaults(SCHEMA["properties"]["sign"], sign or {}),
    }
    if mail:
        cfg["mail"] = {}
    return cfg


def render(path, cfg, visibility="public", relay=RELAY, api="internal", api_allow=()):
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True)
    env.globals.update(
        config=cfg,
        hostname=lambda label: f"{label}.{cfg['domain']['primary']}",
        secret=lambda name: f"secret-{name}-" + "x" * 50,
        database=lambda: {"name": "sign", "user": "sign", "port": 5432, "password": "Pw0rd 123"},
        smtp=lambda: relay,
        visibility=lambda label: visibility,
        exposure=lambda service: {"sign.api": api, "sign.signing": "public"}[service],
        exposure_allow=lambda service: list(api_allow) if service == "sign.api" and api == "internal" else [],
        home="/srv/hv/sign",
    )
    return env.from_string(path.read_text()).render()


def env_file(text):
    out = {}
    for raw in text.splitlines():
        if raw and not raw.startswith("#"):
            key, _, value = raw.partition("=")
            out[key] = value
    return out


# --- Vertrag und Templates ------------------------------------------------------
def test_schema_defaults_valid():
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    cfg = config()
    jsonschema.validate({"sign": cfg["sign"]}, SCHEMA)
    assert cfg["sign"]["access"]["user_groups"] == ["havora-sign-users"]
    assert cfg["sign"]["seal"]["mode"] == "pki"
    # Zwei Zeitstempeldienste (Rückfall), Branding und erneutes Versiegeln an
    assert cfg["sign"]["timestamp_authority"] == "http://timestamp.digicert.com,http://timestamp.sectigo.com/qualified"
    assert cfg["sign"]["hide_documenso_footer"] is True and cfg["sign"]["branding"] is True
    assert cfg["sign"]["reseal"] is True
    for ok in ("", "http://a", "http://a,https://b/x"):
        jsonschema.validate({"sign": {"timestamp_authority": ok}}, SCHEMA)
    for bad in ("http://a,", "http://a, http://b", "ftp://a"):
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate({"sign": {"timestamp_authority": bad}}, SCHEMA)


def test_module_contract():
    assert META["name"] == "sign" and META["package"] == "havora-sign"
    assert META["tier"] == "optional" and META["user"] == "hv-sign"
    assert {"db", "identity", "proxy", "dms", "pki"} <= set(META["requires"])
    assert META["databases"] == ["sign"]
    assert "hostnames" not in META and "internal_hostnames" not in META
    signing, api = META["exposure"]
    assert signing["class"] == "required" and signing["hostnames"] == ["sign"]
    # API v2 (ab 0.4.0): schaltbar, Standard intern, Absender-Allowlist
    assert (api["id"], api["class"], api.get("default", "internal"), api["allowlist"]) == \
        ("api", "optional", "internal", True)
    assert [p["path"] for p in api["paths"]] == ["/api/v2/"] and "ports" not in api
    zones = {p["path"]: p["zone"] for p in signing["paths"]}
    assert zones["/"] == "internal" and zones["/sign/"] == "public" and zones["/api/v1/"] == "off"
    (client,) = META["oidc_clients"]
    assert client["id_token_claims"] == ["email", "email_verified", "name"]
    assert client.get("require_pkce", True) is True
    rotate = {s["name"]: s.get("rotate") for s in META["secrets"]}
    assert rotate["sign_encryption_key"] == rotate["sign_encryption_secondary_key"] == "never"
    assert set(META["enable"]) == {"havora-sign-bridge.service", "havora-sign-reconcile.timer",
                                   "havora-sign-setup.timer"}


def test_directory_groups():
    """AD-Gruppen nur deklariert (ADR 0052), havora-identity legt sie an."""
    users, admins = META["directory"]["groups"]
    assert users["name"] == {"config": "sign.access.user_groups"}
    assert admins["name"] == {"config": "sign.access.admin_groups"}
    for group in (users, admins):
        assert group["kind"] == "access" and group["initial_members"] == "admins"
        assert group["description"].startswith("Havora: ")
    assert admins["description"] == "Havora: Instanz-Admins der elektronischen Unterschrift (havora-sign)"
    assert config()["sign"]["access"]["admin_groups"] == ["havora-sign-admins"]
    # Authelia lässt Mitglieder beider Listen herein
    expr = META["oidc_clients"][0]["allowed_groups"]
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    cfg = config({"access": {"user_groups": ["u1", "u2"], "admin_groups": ["a1"]}})
    assert env.compile_expression(expr)(config=cfg) == ["u1", "u2", "a1"]
    text = (MODULE / "module.yaml").read_text() + (ROOT / "README.md").read_text()
    assert "samba-tool group add" not in text


def test_env_no_telemetry_sso_only():
    env = env_file(render(MODULE / "templates/documenso.env.j2", config()))
    # Keine Verbindungen nach außen außer TSA (Spike)
    assert env["DOCUMENSO_DISABLE_TELEMETRY"] == "true"
    assert env["CHECKPOINT_DISABLE"] == "1" and env["NPM_CONFIG_UPDATE_NOTIFIER"] == "false"
    for key in ("NEXT_PRIVATE_DOCUMENSO_LICENSE_KEY", "NEXT_PUBLIC_POSTHOG_KEY", "NEXT_PUBLIC_TURNSTILE_SITE_KEY",
                "NEXT_PRIVATE_DOCUMENT_CONVERSION_URL", "NEXT_PUBLIC_FEATURE_BILLING_ENABLED"):
        assert env[key] == ""
    assert not any(k.startswith(("GOOGLE_VERTEX", "NEXT_PRIVATE_GOOGLE_CLIENT", "NEXT_PRIVATE_MICROSOFT_CLIENT"))
                   for k in env)
    assert env["NEXT_PRIVATE_SIGNING_TIMESTAMP_AUTHORITY"] == \
        "http://timestamp.digicert.com,http://timestamp.sectigo.com/qualified"
    assert env["NEXT_PUBLIC_DISABLE_EMAIL_PASSWORD_SIGNIN"] == "true"
    assert env["NEXT_PUBLIC_DISABLE_EMAIL_PASSWORD_SIGNUP"] == "true"
    assert env["NEXT_PRIVATE_OIDC_WELL_KNOWN"] == "https://sso.muster.de/.well-known/openid-configuration"
    assert env["NEXT_PRIVATE_OIDC_CLIENT_ID"] == "sign"
    assert env["NEXT_PUBLIC_WEBAPP_URL"] == "https://sign.muster.de"
    assert env["NODE_ENV"] == "production"
    url = urllib.parse.urlsplit(env["NEXT_PRIVATE_DATABASE_URL"])
    assert (url.hostname, url.port, url.username, url.path) == ("169.254.1.3", 5432, "sign", "/sign")
    assert urllib.parse.unquote(url.password) == "Pw0rd 123"
    assert env["NEXT_PRIVATE_WEBHOOK_SSRF_BYPASS_HOSTS"] == "169.254.1.3"
    assert env["NEXT_PRIVATE_SMTP_HOST"] == "mail.muster.de" and env["NEXT_PRIVATE_SMTP_SECURE"] == "false"
    assert env["NEXT_PRIVATE_SIGNING_LOCAL_FILE_PATH"] == "/opt/havora/seal/cert.p12"
    assert env["NEXT_PRIVATE_SIGNING_REASON"] == "Elektronisch unterzeichnet – Muster GmbH"


def test_env_tsa_off_and_no_relay():
    env = env_file(render(MODULE / "templates/documenso.env.j2", config({"timestamp_authority": ""}), relay=None))
    assert env["NEXT_PRIVATE_SIGNING_TIMESTAMP_AUTHORITY"] == ""
    assert "NEXT_PRIVATE_SMTP_PASSWORD" not in env


def test_env_rejects_newline():
    with pytest.raises(jinja2.UndefinedError):
        render(MODULE / "templates/documenso.env.j2", config({"signing_reason": "a\nNODE_ENV=dev"}))


def test_caddy_public_paths_and_blocked():
    text = render(MODULE / "templates/proxy.caddy.j2", config())
    assert "sign.muster.de {" in text and "import havora-public" in text
    blocked = next(line for line in text.splitlines() if "@sign_off path" in line)
    for p in ("/api/v1/*", "/api/jobs/*", "/ingest/*", "/api/csc/*", "/api/ai/*"):
        assert p in blocked
    public = next(line for line in text.splitlines() if "@sign_public path" in line).split()[2:]
    assert "/sign/*" in public and "/api/trpc/*" in public
    # Verwaltung, Anmeldung und API v2 nie öffentlich
    for p in ("/api/v2/*", "/api/auth/*", "/admin/*", "/t/*", "/o/*", "/settings/*", "/signin"):
        assert p not in public
    # 404 als eigener handle-Block vor allen anderen (handle vor respond)
    assert text.index("handle @sign_off {") < text.index("handle @sign_public {") < text.index("handle {")
    assert "respond @sign_off" not in text
    rest = text.split("\thandle {", 1)[1]
    assert rest.strip().startswith("import havora-only-internal")
    assert text.count("header_up X-Forwarded-For {remote_host}") == 3


def api_block(text):
    block = text.split("handle @sign_api {", 1)[1]
    return block[:block.index("\n\t}\n")]


def test_caddy_api():
    """sign.api (ab 0.4.0): nur /api/v2 (bereinigt), Standard intern; mit Allowlist zusätzlich die
    Absender, öffentlich ohne Sperre. Rate-Limit immer; /api/v1 bleibt 404."""
    text = render(MODULE / "templates/proxy.caddy.j2", config())
    assert "@sign_api path_regexp sign_api ^/api/v2(/.*)?$" in text
    assert text.index("handle @sign_off {") < text.index("handle @sign_api {") < text.index("handle @sign_public {")
    block = api_block(text)
    lines = [line.strip() for line in block.splitlines() if line.strip()]
    assert lines[:3] == ["import havora-only-internal", "import havora-ratelimit sign_api 300 1m",
                         "rewrite * /api/v2{re.sign_api.1}?{query}"]
    assert "reverse_proxy 127.0.0.1:8236 {" in block
    allowed = api_block(render(MODULE / "templates/proxy.caddy.j2", config(),
                               api_allow=["192.0.2.254/32", "2001:db8::/64"]))
    assert "import havora-only-internal-allow 192.0.2.254/32 2001:db8::/64\n" in allowed
    assert "import havora-only-internal\n" not in allowed
    public = api_block(render(MODULE / "templates/proxy.caddy.j2", config(), api="public"))
    assert "havora-only-internal" not in public and "import havora-ratelimit sign_api" in public
    # Übrige Site unverändert intern, /api/v1 weiter aus
    assert "/api/v1 /api/v1/*" in next(line for line in text.splitlines() if "@sign_off path" in line)


def test_quadlet_rules():
    text = render(MODULE / "quadlet/havora-sign-documenso.container", config())
    q = configparser.ConfigParser(strict=False, interpolation=None)
    q.optionxform = str
    q.read_string(text)
    c, s = q["Container"], q["Service"]
    # Herstellerimage per Digest, kein Spiegel und kein AutoUpdate (ADR 0024/0044)
    assert c["Image"] == "docker.io/documenso/documenso@sha256:0a3221a7075fd88f029bfb132c1bf863f70cc8b2c2302535b983b6b47eca52c2"
    assert "AutoUpdate" not in c
    assert c["PublishPort"].startswith("127.0.0.1:8236:")
    assert c["Notify"] == "healthy" and c["HealthOnFailure"] == "kill"
    assert c["ReadOnly"] == "true" and c["DropCapability"] == "all"
    assert "exec node" in c["Exec"]
    assert s["Restart"] == "on-failure" and s["RestartSec"] == "10s"
    assert s["MemoryHigh"] and s["MemoryMax"]
    assert "AddHost=mail.muster.de:169.254.1.3" in text
    # nodemailer löst per DNS auf (resolve4): Container-DNS von havora-core
    # >= 0.174.0 beantwortet mail.<domain> nur, wenn pasta den Host unter
    # 169.254.1.3 einblendet und kein eigenes DNS= gesetzt ist
    assert c["Network"].startswith("pasta:") and "--map-host-loopback,169.254.1.3" in c["Network"]
    assert "DNS" not in c
    control = (MODULE.parent / "debian/control").read_text()
    import re
    minimum = {p: tuple(int(x) for x in v.split(".")) for p, v in re.findall(r"(havora-[a-z]+) \(>= ([0-9.]+)\)", control)}
    assert minimum["havora-core"] >= (0, 174, 0) and minimum["havora-host"] >= (0, 174, 0)


def test_bridge_and_setup_json():
    bridge = json.loads(render(MODULE / "templates/bridge.json.j2", config()))
    assert bridge["documenso_token"].startswith("api_secret-sign_api_token")
    assert len(bridge["paperless_token"]) == 40
    assert bridge["paperless_url"] == "https://dms.muster.de" and bridge["listen"] == "127.0.0.1:8237"
    setup = json.loads(render(MODULE / "templates/setup.json.j2", config()))
    assert "secret-" not in json.dumps(setup)
    assert setup["seal"] == {"mode": "pki", "file": None, "passphrase_file": None,
                             "subject": "Muster GmbH Dokumentensiegel"}
    assert setup["webhook_url"] == "http://169.254.1.3:8237/hook/documenso"


USERS = [{"username": "anna", "email": "anna@muster.de", "admin": True},
         {"username": "bert", "email": "bert@muster.de", "admin": False}]


@pytest.mark.parametrize("access,want_admins,want_groups", [
    (None, [], ["havora-sign-admins"]),                       # Standard: nur die Gruppe
    ({"admins": []}, [], ["havora-sign-admins"]),
    ({"admins": ["x@muster.de"]}, ["x@muster.de"], ["havora-sign-admins"]),   # zusätzlich fest
    ({"admin_groups": []}, [], []),
    ({"admin_groups": ["a", "b"]}, [], ["a", "b"]),
])
def test_setup_admins_and_groups(access, want_admins, want_groups):
    """Die Admins der Antwortdatei kommen nur noch über initial_members in die Gruppe."""
    assert config()["sign"]["access"]["admins"] is None
    cfg = config({"access": access} if access else None)
    jsonschema.validate({"sign": cfg["sign"]}, SCHEMA)
    cfg["users"] = USERS
    setup = json.loads(render(MODULE / "templates/setup.json.j2", cfg))
    assert setup["admins"] == want_admins and setup["admin_groups"] == want_groups


# --- Instanz-Admins aus dem AD (bin/setup) -----------------------------------------
# ldbsearch-Ausgabe des Fakes: Gruppen bzw. Mitglieder
GROUPS_LDIF = """# record 1
dn: CN=havora-sign-admins,OU=Groups,OU=Havora,DC=ad,DC=muster,DC=de
sAMAccountName: havora-sign-admins

# returned 1 records
"""
MEMBERS_LDIF = """# record 1
dn: CN=Anna,OU=Users,OU=Havora,DC=ad,DC=muster,DC=de
mail: Anna@Muster.de
userAccountControl: 512

# record 2
dn: CN=Gesperrt,OU=Users,OU=Havora,DC=ad,DC=muster,DC=de
mail: weg@muster.de
userAccountControl: 514

# record 3
dn: CN=Ohne Mail,OU=Users,OU=Havora,DC=ad,DC=muster,DC=de
userAccountControl: 512

# record 4
dn:: Q049SsO8cmdlbixPVT1Vc2VycyxPVT1IYXZvcmEsREM9YWQsREM9bXVzdGVyLERDPWRl
mail:: asO8cmdlbkBtdXN0ZXIuZGU=
userAccountControl: 66048
"""


def fake_samba(tmp_path, rc=0):
    """havora-samba-exec: ldbsearch -H <sam> <filter> <attr…>; Aufrufe in samba-calls."""
    (tmp_path / "groups.ldif").write_text(GROUPS_LDIF)
    (tmp_path / "members.ldif").write_text(MEMBERS_LDIF)
    script = tmp_path / "fake-samba"
    script.write_text(f"""#!/bin/sh
printf '%s\\n' "$4" >> {tmp_path}/samba-calls
[ {rc} -eq 0 ] || {{ echo "DC nicht erreichbar" >&2; exit {rc}; }}
case "$4" in
  *objectClass=group*) cat {tmp_path}/groups.ldif ;;
  *) cat {tmp_path}/members.ldif ;;
esac
""")
    script.chmod(0o755)
    return script


def run_setup(tmp_path, access=None, samba_rc=0):
    """bin/setup mit Fakes; (Ergebnis, Eingaben an Documenso, Zustand)."""
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    (home / "bridge.json").write_text(json.dumps({"documenso_token": "api_x", "webhook_secret": "w",
                                                  "paperless_token": "p" * 40}))
    conf = json.loads(render(MODULE / "templates/setup.json.j2", config({"access": access} if access else None)))
    conf["home"] = str(home)
    (tmp_path / "setup.json").write_text(json.dumps(conf))
    fake = tmp_path / "fake-exec"
    # Zweiter Aufruf im Container (lib/documenso_seal.mjs) schreibt die Eingabe nicht
    fake.write_text(f"#!/bin/sh\ncase \"$1 $5\" in *internal.seal-document*) cat > /dev/null ;;\n"
                    f"havora-sign-documenso*) cat > {tmp_path}/documenso-spec ;;\n*) cat > /dev/null ;;\nesac\n"
                    f"echo '{{\"changed\": []}}'\n")
    fake.chmod(0o755)
    env = dict(os.environ, HAVORA_SIGN_SETUP=str(tmp_path / "setup.json"), HAVORA_SIGN_STATE=str(tmp_path / "st"),
               HAVORA_SIGN_EXEC=str(fake), HAVORA_SIGN_NO_CHOWN="1", HAVORA_PKI_BIN=str(fake_pki(tmp_path)),
               HAVORA_SAMBA_EXEC=str(fake_samba(tmp_path, samba_rc)))
    done = subprocess.run([sys.executable, str(MODULE / "bin/setup")], env=env, capture_output=True, text=True)
    spec = json.loads((tmp_path / "documenso-spec").read_text())
    return done, spec, json.loads((tmp_path / "st/setup.json").read_text())


def test_setup_admins_from_group(tmp_path):
    """Aktive Mitglieder mit Mail (klein, Base64 dekodiert) plus feste Liste; verschachtelt per IN_CHAIN."""
    done, spec, state = run_setup(tmp_path, {"admins": ["Fest@muster.de"]})
    assert done.returncode == 0, done.stdout + done.stderr
    assert spec["admins"] == ["anna@muster.de", "fest@muster.de", "jürgen@muster.de"]
    assert state["admins"] == {"groups": ["havora-sign-admins"], "fixed": 1, "group_members": 2,
                               "missing_groups": []}
    groups, members = (tmp_path / "samba-calls").read_text().splitlines()
    assert groups == "(&(objectClass=group)(|(sAMAccountName=havora-sign-admins)))"
    assert members == ("(&(objectClass=user)(sAMAccountType=805306368)(|(memberOf:1.2.840.113556.1.4.1941:="
                       "CN=havora-sign-admins,OU=Groups,OU=Havora,DC=ad,DC=muster,DC=de)))")


def test_setup_admins_missing_group(tmp_path):
    """Gruppe (noch) nicht im AD: keine Mitglieder, gemeldet; nur die feste Liste."""
    done, spec, state = run_setup(tmp_path, {"admin_groups": ["fehlt"], "admins": ["x@muster.de"]})
    assert done.returncode == 0, done.stdout + done.stderr
    # Der Fake liefert havora-sign-admins, gesucht war fehlt
    assert spec["admins"] == ["x@muster.de"]
    assert state["admins"]["missing_groups"] == ["fehlt"]
    assert len((tmp_path / "samba-calls").read_text().splitlines()) == 1


def test_setup_admins_no_groups_no_ad(tmp_path):
    done, spec, state = run_setup(tmp_path, {"admin_groups": []})
    assert done.returncode == 0, done.stdout + done.stderr
    assert spec["admins"] == [] and not (tmp_path / "samba-calls").exists()


def test_setup_admins_ad_unreadable_keeps_roles(tmp_path):
    """AD nicht lesbar: admins null (Rollen bleiben), Fehler im Zustand, Exit 1; Documenso und Paperless laufen."""
    done, spec, state = run_setup(tmp_path, samba_rc=1)
    assert done.returncode == 1
    assert spec["admins"] is None
    assert any("Admins aus dem AD nicht lesbar" in e and "DC nicht erreichbar" in e for e in state["errors"])
    assert "documenso" in state and "paperless" in state


def test_documenso_setup_admins_null_skips_roles():
    code = (MODULE / "lib/documenso_setup.mjs").read_text()
    assert "if (admins === null) continue;" in code
    assert "Array.isArray(spec.admins)" in code


# --- Sichtprüfung -----------------------------------------------------------------
def word(text, x0, y0, x1, y1):
    return {"text": text, "x0": x0, "y0": y0, "x1": x1, "y1": y1}


def test_covered_text_wrapped_placeholder():
    """Umbrochener Platzhalter: Abdeckung über zwei Zeilen verdeckt die Überschrift dazwischen."""
    page = [word("§", 10, 20, 12, 22), word("4", 13, 20, 14, 22), word("Paket.", 15, 20, 22, 22),
            word("Gewählt:", 23, 20, 32, 22), word("{{checkbox,", 70, 20, 90, 22),
            word("r1}}", 10, 23, 15, 25), word("§", 10, 30, 12, 32), word("5", 13, 30, 14, 32)]
    field = {"page": 1, "positionX": 10, "positionY": 20, "width": 80, "height": 5}
    assert sign_bridge.covered_text([page], [field]) == [(1, "§ 4 Paket. Gewählt:")]
    # Platzhalter allein in der Zeile: nichts verdeckt
    ok_field = {"page": 1, "positionX": 70, "positionY": 20, "width": 20, "height": 2}
    assert sign_bridge.covered_text([page], [ok_field]) == []


def test_pdf_words_parses_bbox(monkeypatch):
    html = ('<doc><page width="200.0" height="100.0"><word xMin="20.0" yMin="10.0" xMax="40.0" yMax="20.0">'
            'A&amp;B</word></page></doc>')

    def fake_run(cmd, **kw):
        assert cmd[:2] == ["pdftotext", "-bbox"]
        return subprocess.CompletedProcess(cmd, 0, html, "")
    monkeypatch.setattr(sign_bridge.subprocess, "run", fake_run)
    (page,) = sign_bridge.pdf_words(b"%PDF")
    assert page == [{"x0": 10.0, "y0": 10.0, "x1": 20.0, "y1": 20.0, "text": "A&B"}]


# --- Brücke: Hilfsfunktionen, Warteschlange ---------------------------------------
def test_parse_external_and_signers():
    assert sign_bridge.parse_external("havora:kunde=K-0042:vertrag=V-2026-0042") == {
        "kunde": "K-0042", "vertrag": "V-2026-0042"}
    assert sign_bridge.parse_external("fremd") == {} and sign_bridge.parse_external(None) == {}
    text = sign_bridge.signer_text([
        {"name": "Max", "email": "max@kunde.de", "role": "SIGNER", "signedAt": "2026-11-11T09:30:00.000Z"},
        {"name": "Buchhaltung", "email": "bh@muster.de", "role": "CC"}], "Europe/Berlin")
    assert text == "Max <max@kunde.de> (unterschreibt, 11.11.2026 10:30)"
    assert sign_bridge.local_date("2026-11-11T23:30:00Z", "Europe/Berlin") == "2026-11-12"


def test_queue_idempotent_and_backoff(tmp_path):
    q = sign_bridge.Queue(str(tmp_path / "s"))
    assert oct(os.stat(tmp_path / "s" / "queue.db").st_mode & 0o777) == "0o600"
    q.add("envelope_a", "DOCUMENT_COMPLETED", now=100)
    q.add("envelope_a", "DOCUMENT_COMPLETED", now=101)
    (row,) = q.due(now=200)
    q.retry(row[0], row[3], row[4], "Paperless weg", now=200)
    assert q.due(now=250) == [] and len(q.due(now=261)) == 1
    q.retry(row[0], row[3], 5, "weg", now=100 + 25 * 3600)
    assert q.summary()["failed"] == 1
    # Neuer Webhook für einen gescheiterten Vorgang: wieder offen
    q.add("envelope_a", "DOCUMENT_COMPLETED", now=100 + 25 * 3600)
    assert q.summary()["pending"] == 1


# --- Webhook-Empfänger -------------------------------------------------------------
@pytest.fixture
def server(tmp_path):
    from http.server import ThreadingHTTPServer
    conf = {"webhook_secret": "geheim"}
    q = sign_bridge.Queue(str(tmp_path / "s"))
    wake = threading.Event()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), sign_bridge.make_handler(conf, q, wake))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", q, wake
    srv.shutdown()


def post(url, body, secret):
    req = urllib.request.Request(url + "/hook/documenso", data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "X-Documenso-Secret": secret})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def test_webhook_secret_queue_and_no_payload_log(server, capsys):
    url, q, wake = server
    body = {"event": "DOCUMENT_COMPLETED", "payload": {"id": 7, "envelopeId": "envelope_abc",
            "recipients": [{"token": "SIGNIER-TOKEN-xyz"}]}}
    assert post(url, body, "falsch") == 401
    assert q.summary()["pending"] == 0
    assert post(url, body, "geheim") == 202
    assert wake.is_set() and q.summary()["pending"] == 1
    assert post(url, {"event": "X", "payload": {"envelopeId": "../etc"}}, "geheim") == 400
    out = capsys.readouterr()
    assert "SIGNIER-TOKEN" not in out.out + out.err
    with urllib.request.urlopen(url + "/healthz", timeout=5) as r:
        assert json.loads(r.read())["pending"] == 1


# --- Ablage mit Attrappen ----------------------------------------------------------
class FakeDocumenso:
    def __init__(self):
        self.env = {"id": "envelope_abc", "status": "COMPLETED", "title": "Vertrag V-1 – Kunde",
                    "externalId": "havora:kunde=K-0042:vertrag=V-1", "completedAt": "2026-11-11T09:30:00Z",
                    "templateId": 3, "envelopeItems": [{"id": "item_1", "title": "Vertrag"}],
                    "recipients": [{"name": "Max", "email": "max@kunde.de", "role": "SIGNER",
                                    "signedAt": "2026-11-11T09:29:00Z"}], "fields": []}

    def envelope(self, eid):
        return self.env

    def item_pdf(self, item, version):
        return b"%PDF-signed" if version == "signed" else b"%PDF-original"

    def audit_pdf(self, eid):
        return b"%PDF-audit"

    def find(self, status):
        return [self.env] if status == "COMPLETED" else []


class FakePaperless:
    def __init__(self):
        self.docs, self.notes, self.uploads, self.versions = {}, [], [], []
        self.drafts = {}

    def by_field(self, name, value):
        return [{"id": i, "document_type": d.get("type")} for i, d in self.docs.items()
                if d["fields"].get(name) == value] + \
            ([{"id": self.drafts[value]}] if name == "Vertragsnummer" and value in self.drafts else [])

    def id_of(self, kind, name):
        return {"correspondents": {"K-0042": 5}, "tags": {"signiert-elektronisch": 1, "zuordnen": 2,
                "sichtpruefung-warnung": 3}, "document_types": {"Vertrag": 10, "Prüfprotokoll": 11}}[kind].get(name)

    def one(self, path, **q):
        return None

    def post(self, content, filename, title, correspondent, document_type, tags, created=None):
        new = 100 + len(self.docs)
        self.docs[new] = {"title": title, "type": document_type, "corr": correspondent, "fields": {}, "tags": tags,
                          "created": created}
        self.uploads.append(new)
        return f"task-{new}"

    def wait(self, task):
        return int(task.split("-")[1])

    def exists(self, doc_id):
        return doc_id in self.docs

    def set_created(self, doc_id, date):
        if doc_id not in self.docs:
            e = sign_bridge.BridgeError("HTTP 404")
            e.code = 404
            raise e
        changed = self.docs[doc_id].get("created") != date
        self.docs[doc_id]["created"] = date
        self.patched_created = getattr(self, "patched_created", []) + ([doc_id] if changed else [])
        return changed

    def new_version(self, doc_id, content, filename):
        self.versions.append(doc_id)
        self.docs.setdefault(doc_id, {"fields": {}, "tags": []})
        return doc_id

    def set_fields(self, doc_id, values, add_tags=()):
        self.docs[doc_id]["fields"].update(values)

    def note(self, doc_id, text):
        self.notes.append((doc_id, text))

    def strip_placeholders(self, doc_id):
        self.stripped = getattr(self, "stripped", []) + [doc_id]
        return 0

    def with_placeholders(self):
        return [{"id": 7}]


def bridge_conf(tmp_path):
    return {"document_type": "Vertrag", "audit_document_type": "Prüfprotokoll", "timezone": "Europe/Berlin",
            "visual_check": False, "state_dir": str(tmp_path / "s")}


def test_archive_new_document_idempotent(tmp_path):
    q = sign_bridge.Queue(str(tmp_path / "s"))
    pl = FakePaperless()
    b = sign_bridge.Bridge(bridge_conf(tmp_path), q, FakeDocumenso(), pl)
    with redirect_stdout(io.StringIO()):
        main = b.archive("envelope_abc")
    doc = pl.docs[main]
    assert doc["corr"] == 5 and doc["type"] == 10
    f = doc["fields"]
    assert f["Signaturstatus"] == "unterzeichnet" and f["Unterzeichnet am"] == "2026-11-11"
    assert f["Vertragsnummer"] == "V-1" and f["Signatur-Vorgang"] == "envelope_abc"
    audit = f["Prüfprotokoll"][0]
    assert pl.docs[audit]["type"] == 11
    assert hashlib.sha256(b"%PDF-signed").hexdigest() in pl.notes[0][1]
    # Zweiter Lauf (Webhook-Wiederholung, Abgleich): nichts Neues
    n = len(pl.uploads)
    assert b.archive("envelope_abc") == "schon abgelegt" and len(pl.uploads) == n


def test_strip_placeholders_text():
    text = ("Kunde: {{text, r1, readOnly=true, label=Kunde}}\n§ 3 Paket. Gewählt: {{text, r1, label=Paketwahl,\n"
            "readOnly=false}} Ende\nUnterschrift Kunde: {{signature, r1}}\nPreis {Netto} bleibt")
    clean, n = sign_bridge.strip_placeholders(text)
    assert n == 3 and "{{" not in clean and "}}" not in clean
    assert clean == "Kunde:\n§ 3 Paket. Gewählt:\nEnde\nUnterschrift Kunde:\nPreis {Netto} bleibt"
    assert sign_bridge.strip_placeholders(clean) == (clean, 0)


def test_strip_placeholders_keeps_interleaved_values():
    # Text aus dem signierten PDF (VM-E2E Lauf 7): Feldwerte zwischen den
    # Teilen der Platzhalter, Platzhalter ineinander verschoben
    text = ("Name Kunde: {{name,\n\n\n\n\nPaul Partner\nUnterschrift Anbieter: {{signature,\n\n\n\n\nPaul r2}}\n"
            "Name Anbieter: {{name, r1}} Anna r2}}\nOrt, Datum: {{date, r1}} 15.11.2026\nGilt a=b weiter")
    clean, n = sign_bridge.strip_placeholders(text)
    assert n == 4 and "{{" not in clean and "}}" not in clean and "r2" not in clean and "r1" not in clean
    for word in ("Paul Partner", "Unterschrift Anbieter:", "Name Anbieter:", "Anna", "15.11.2026", "Gilt a=b weiter"):
        assert word in clean, (word, clean)
    assert "Ort, Datum: 15.11.2026" in clean


def test_paperless_strip_placeholders_patches_content(monkeypatch):
    calls = []

    def fake_request(method, url, headers, data=None, timeout=60, raw=False):
        calls.append((method, url, json.loads(data) if data else None))
        return {"content": "Unterschrift: {{signature, r1}}"} if method == "GET" else {}

    monkeypatch.setattr(sign_bridge, "request", fake_request)
    pl = sign_bridge.Paperless({"paperless_url": "http://pl", "paperless_token": "t"})
    assert pl.strip_placeholders(7) == 1
    assert calls[-1] == ("PATCH", "http://pl/api/documents/7/", {"content": "Unterschrift:"})
    calls.clear()
    monkeypatch.setattr(sign_bridge, "request", lambda *a, **k: calls.append(a) or {"content": "sauber"})
    assert pl.strip_placeholders(7) == 0 and len(calls) == 1


def test_archive_strips_placeholders_from_fulltext(tmp_path):
    pl = FakePaperless()
    b = sign_bridge.Bridge(bridge_conf(tmp_path), sign_bridge.Queue(str(tmp_path / "s")), FakeDocumenso(), pl)
    with redirect_stdout(io.StringIO()):
        main = b.archive("envelope_abc")
    assert pl.stripped == [main]


def test_archive_as_new_version_of_draft(tmp_path):
    pl = FakePaperless()
    pl.drafts["V-1"] = 42
    b = sign_bridge.Bridge(bridge_conf(tmp_path), sign_bridge.Queue(str(tmp_path / "s")), FakeDocumenso(), pl)
    with redirect_stdout(io.StringIO()):
        assert b.archive("envelope_abc") == 42
    assert pl.versions == [42]


def test_archive_refuses_unfinished_and_status_events(tmp_path):
    doc, pl = FakeDocumenso(), FakePaperless()
    doc.env["status"] = "PENDING"
    b = sign_bridge.Bridge(bridge_conf(tmp_path), sign_bridge.Queue(str(tmp_path / "s")), doc, pl)
    with pytest.raises(sign_bridge.BridgeError, match="nicht fertig"):
        b.archive("envelope_abc")
    pl.docs[7] = {"fields": {"Signatur-Vorgang": "envelope_abc"}, "tags": []}
    assert b.process("envelope_abc", "DOCUMENT_REJECTED") == 1
    assert pl.docs[7]["fields"]["Signaturstatus"] == "abgelehnt"


def test_reconcile_enqueues_missing(tmp_path):
    q = sign_bridge.Queue(str(tmp_path / "s"))
    pl = FakePaperless()
    b = sign_bridge.Bridge(bridge_conf(tmp_path), q, FakeDocumenso(), pl)
    with redirect_stdout(io.StringIO()):
        found, stuck = b.reconcile()
    assert found == 1 and stuck == [] and len(pl.uploads) == 2
    assert q.summary()["done"] == 1
    # Volltext-Bereinigung auch für früher abgelegte Verträge
    assert pl.stripped[-1] == 7



# --- Mehrere Teams (Token je Team, Teamliste aus bin/setup) ------------------------
class TeamApi:
    """Ersatz für request(): Documenso mit Vorgängen in mehreren Teams, Token je Team."""

    def __init__(self, base):
        self.tokens = {base: "haupt", sign_bridge.team_token(base, 5): 5, sign_bridge.team_token(base, 4): 4}
        # env_beta liegt in einem Ordner (wie beta-2 auf havora-ws): nur mit folderId gelistet
        self.envs = {"haupt": [], 5: [{"id": "env_beta", "status": "COMPLETED", "teamId": 5, "folderId": "f1",
                                       "envelopeItems": [{"id": 51}]}],
                     4: [{"id": "env_pers", "status": "COMPLETED", "teamId": 4, "envelopeItems": [{"id": 41}]}]}
        # Wie Documenso: Das Dienstkonto (Haupt-Token) hat env_beta angelegt und sieht es als Eigentümer
        # auch über das Haupt-Token, PDF und Prüfprotokoll gibt es aber nur mit dem Token von Team 5
        self.owned = {"haupt": ["env_beta"]}
        self.calls, self.broken = [], set()

    def __call__(self, method, url, headers, data=None, timeout=60, raw=False):
        team = self.tokens.get(headers["Authorization"])
        path = urllib.parse.urlsplit(url).path.removeprefix("/api/v2")
        self.calls.append((team, path))

        def fail(code):
            e = sign_bridge.BridgeError(f"GET {path}: HTTP {code}")
            e.code = code
            raise e
        if team is None or team in self.broken:
            fail(401)
        own = {e["id"]: e for e in self.envs[team]}
        items = {str(i["id"]): e for e in self.envs[team] for i in e["envelopeItems"]}
        visible = dict(own, **{e["id"]: e for t in self.envs.values() for e in t
                               if e["id"] in self.owned.get(team, [])})
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        if path == "/folder":
            folders = sorted({e.get("folderId") for e in self.envs[team]} - {None})
            return {"data": [{"id": f} for f in folders], "totalPages": 1}
        if path == "/envelope":
            status, folder = query["status"][0], query.get("folderId", [None])[0]
            data = [e for e in visible.values() if e["status"] == status and e.get("folderId") == folder]
            return {"data": data, "totalPages": 1}
        if path.endswith("/audit-log/download"):
            return b"audit" if path.split("/")[2] in own else fail(404)
        if path.startswith("/envelope/item/"):
            return b"pdf" if path.split("/")[3] in items else fail(404)
        eid = path.split("/")[2]
        return visible[eid] if eid in visible else fail(404)


def team_documenso(tmp_path, monkeypatch, teams):
    api = TeamApi("api_basis")
    monkeypatch.setattr(sign_bridge, "request", api)
    (tmp_path / "teams.json").write_text(json.dumps(teams))
    doc = sign_bridge.Documenso({"documenso_url": "http://x", "documenso_token": "api_basis",
                                 "teams_file": str(tmp_path / "teams.json")})
    return api, doc


TEAMS = [{"id": 3, "url": "havora-vertraege", "main": True}, {"id": 5, "url": "beta", "main": False},
         {"id": 4, "url": "personal_x", "personal": True, "main": False}]


def test_team_token_fixed():
    """Ableitung wie lib/documenso_setup.mjs (teamToken); geprüft auch in tests/test_documenso_setup.py."""
    import hmac as _hmac
    want = "api_" + _hmac.new(b"api_basis", b"havora-sign-team:5", hashlib.sha256).hexdigest()
    assert sign_bridge.team_token("api_basis", 5) == want != sign_bridge.team_token("api_basis", 4)


def test_find_and_fetch_across_teams(tmp_path, monkeypatch):
    api, doc = team_documenso(tmp_path, monkeypatch, TEAMS)
    assert sorted(e["id"] for e in doc.find("COMPLETED")) == ["env_beta", "env_pers"]
    # Vorgang aus dem Webhook (Team unbekannt): Haupt-Team zuerst, dann die weiteren
    fresh = sign_bridge.Documenso({"documenso_url": "http://x", "documenso_token": "api_basis",
                                   "teams_file": str(tmp_path / "teams.json")})
    api.calls.clear()
    assert fresh.envelope("env_pers")["id"] == "env_pers"
    assert [t for t, _ in api.calls] == ["haupt", 5, 4]
    # PDF und Prüfprotokoll mit dem Token des Teams
    api.calls.clear()
    assert fresh.item_pdf(41, "signed") == b"pdf" and fresh.audit_pdf("env_pers") == b"audit"
    assert [t for t, _ in api.calls] == [4, 4]
    # Nach find kennt der Client das Team (laut teamId, nicht das Token, über das er ihn sah): direkt dorthin
    api.calls.clear()
    doc.envelope("env_beta")
    assert [t for t, _ in api.calls] == [5]
    # Webhook-Vorgang, über das Haupt-Token als Eigentümer sichtbar: Downloads mit dem Token von Team 5
    api.calls.clear()
    assert fresh.envelope("env_beta")["id"] == "env_beta" and fresh.item_pdf(51, "signed") == b"pdf"
    assert fresh.audit_pdf("env_beta") == b"audit"
    assert [t for t, _ in api.calls] == ["haupt", 5, 5]


def test_without_team_list_only_main_team(tmp_path, monkeypatch):
    api, doc = team_documenso(tmp_path, monkeypatch, TEAMS)
    doc.teams_file = str(tmp_path / "fehlt.json")
    api.owned = {}
    assert doc.find("COMPLETED") == [] and {t for t, _ in api.calls} == {"haupt"}
    with pytest.raises(sign_bridge.BridgeError):
        doc.envelope("env_beta")


def test_reconcile_all_teams_and_broken_team(tmp_path, monkeypatch):
    api, doc = team_documenso(tmp_path, monkeypatch, TEAMS)
    for e in api.envs[5] + api.envs[4]:
        e.update({"title": "Beta-Vereinbarung", "recipients": [], "completedAt": "2026-12-05T10:21:49Z"})
    q = sign_bridge.Queue(str(tmp_path / "s"))
    pl = FakePaperless()
    b = sign_bridge.Bridge(bridge_conf(tmp_path), q, doc, pl)
    # Ein Team nicht lesbar (Token in der Oberfläche gelöscht): die anderen werden trotzdem abgelegt,
    # der Lauf meldet den Fehler
    api.broken.add(5)
    with redirect_stdout(io.StringIO()), pytest.raises(sign_bridge.BridgeError, match="Team 5"):
        b.reconcile()
    assert q.archived("env_pers") and not q.archived("env_beta")
    api.broken.clear()
    with redirect_stdout(io.StringIO()):
        found, _ = b.reconcile()
    assert found == 1 and q.archived("env_beta") and len(pl.uploads) == 4

# --- Einrichtung (Siegel, Aufrufe) und Status --------------------------------------
@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl fehlt")
def test_setup_seal_and_steps(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    (home / "bridge.json").write_text(json.dumps({"documenso_token": "api_x", "webhook_secret": "w",
                                                  "paperless_token": "p" * 40}))
    conf = json.loads(render(MODULE / "templates/setup.json.j2", config()))
    conf["home"] = str(home)
    (tmp_path / "setup.json").write_text(json.dumps(conf))
    fake = tmp_path / "fake-exec"
    log = tmp_path / "calls"
    out = json.dumps({"changed": [], "teams": [{"id": 3, "url": "havora-vertraege", "main": True, "x": 1}]})
    fake.write_text(f"#!/bin/sh\necho \"$1\" >> {log}\ncat > /dev/null\necho '{out}'\n")
    fake.chmod(0o755)
    # Eigene Siegel-CA aus 0.1.x: wird nach dem Siegel aus havora-pki entfernt
    (home / "seal-ca").mkdir()
    for name in ("ca.key", "ca.crt", "ca.srl"):
        (home / "seal-ca" / name).write_text("alt")
    env = dict(os.environ, HAVORA_SIGN_SETUP=str(tmp_path / "setup.json"), HAVORA_SIGN_STATE=str(tmp_path / "st"),
               HAVORA_SIGN_EXEC=str(fake), HAVORA_SIGN_NO_CHOWN="1", HAVORA_PKI_BIN=str(fake_pki(tmp_path)),
               HAVORA_SAMBA_EXEC=str(fake_samba(tmp_path)))
    done = subprocess.run([sys.executable, str(MODULE / "bin/setup")], env=env, capture_output=True, text=True)
    assert done.returncode == 0, done.stdout + done.stderr
    assert (tmp_path / "pki-calls").read_text().split("\n")[0] == \
        f"issue-seal --cn Muster GmbH Dokumentensiegel --out {home}/seal-pki"
    assert not (home / "seal-ca").exists()
    assert (home / "seal/cert.p12").exists()
    assert (home / "seal/seal.env").read_text().startswith("NEXT_PRIVATE_SIGNING_PASSPHRASE=")
    state = json.loads((tmp_path / "st/setup.json").read_text())
    assert "Muster GmbH Dokumentensiegel" in state["seal"]["subject"] and not state["errors"]
    # Documenso (Einrichtung), Documenso (Versiegelung), Paperless
    assert log.read_text().split() == ["havora-sign-documenso", "havora-sign-documenso", "havora-dms-paperless"]
    # Einrichtung vollständig: Marke für havora-sign-reconcile
    assert (home / "setup.done").exists()
    # Teamliste für die Brücke (nur die bekannten Schlüssel)
    assert json.loads((home / "bridge-teams.json").read_text()) == [
        {"id": 3, "url": "havora-vertraege", "name": None, "organisation": None, "personal": None, "main": True}]
    # Zertifikat: Document Signing, kein CA
    cert = subprocess.run(["openssl", "pkcs12", "-in", str(home / "seal/cert.p12"), "-nokeys", "-clcerts",
                           "-passin", "pass:" + (home / "seal/seal.env").read_text().split("=", 1)[1].strip()],
                          capture_output=True, check=True).stdout
    text = subprocess.run(["openssl", "x509", "-noout", "-text"], input=cert, capture_output=True,
                          check=True).stdout.decode()
    assert "1.3.6.1.5.5.7.3.36" in text or "Document Signing" in text
    # PKCS#12 mit Kette aus havora-pki (Siegel, Siegel-Zwischen-CA, Root)
    passin = "pass:" + (home / "seal/seal.env").read_text().split("=", 1)[1].strip()
    certs = subprocess.run(["openssl", "pkcs12", "-in", str(home / "seal/cert.p12"), "-nokeys", "-passin", passin],
                           capture_output=True, check=True).stdout
    assert certs.count(b"BEGIN CERTIFICATE") == 3
    # Zweiter Lauf: Siegel bleibt
    before = (home / "seal/cert.p12").read_bytes()
    subprocess.run([sys.executable, str(MODULE / "bin/setup")], env=env, capture_output=True, check=True)
    assert (home / "seal/cert.p12").read_bytes() == before
    # Neues Siegel von havora-pki (z. B. nach renew-seal-ca): neues PKCS#12
    (home / "seal-pki" / "seal.crt").unlink()
    subprocess.run([sys.executable, str(MODULE / "bin/setup")], env=env, capture_output=True, check=True)
    assert (home / "seal/cert.p12").read_bytes() != before


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl fehlt")
@pytest.mark.parametrize("dms_state, want", [
    # dms abgeschaltet (modules.disabled): kein Dienstnutzer, Warten hilft nicht (Volllauf 2026-12-01)
    ("Nutzer hv-dms fehlt", "paperless: havora-dms ist nicht eingerichtet (Nutzer hv-dms fehlt): "
                            "havora module enable dms"),
    ("activating", "paperless: Paperless (havora-dms) läuft noch nicht (activating)"),
])
def test_setup_paperless_not_ready_says_why(tmp_path, dms_state, want):
    home = tmp_path / "home"
    home.mkdir()
    (home / "bridge.json").write_text(json.dumps({"documenso_token": "api_x", "webhook_secret": "w",
                                                  "paperless_token": "p" * 40}))
    conf = json.loads(render(MODULE / "templates/setup.json.j2", config()))
    conf["home"] = str(home)
    (tmp_path / "setup.json").write_text(json.dumps(conf))
    fake = tmp_path / "fake-exec"
    log = tmp_path / "calls"
    fake.write_text(f"#!/bin/sh\necho \"$1\" >> {log}\ncat > /dev/null\necho '{{\"changed\": []}}'\n")
    fake.chmod(0o755)
    env = dict(os.environ, HAVORA_SIGN_SETUP=str(tmp_path / "setup.json"), HAVORA_SIGN_STATE=str(tmp_path / "st"),
               HAVORA_SIGN_EXEC=str(fake), HAVORA_SIGN_NO_CHOWN="1", HAVORA_PKI_BIN=str(fake_pki(tmp_path)),
               HAVORA_SAMBA_EXEC=str(fake_samba(tmp_path)),
               HAVORA_SIGN_UNIT_STATE=json.dumps({"hv-dms": dms_state}))
    done = subprocess.run([sys.executable, str(MODULE / "bin/setup")], env=env, capture_output=True, text=True)
    assert done.returncode == 75, done.stdout + done.stderr
    state = json.loads((tmp_path / "st/setup.json").read_text())
    assert state["errors"] == [want]
    # Documenso eingerichtet, Paperless nicht angefasst, Abgleich noch nicht freigegeben
    assert log.read_text().split() == ["havora-sign-documenso", "havora-sign-documenso"]
    assert not (home / "setup.done").exists()


def fake_pki(tmp_path):
    """Ersatz für havora-pki issue-seal: Test-CA mit Siegel; Exit aus PKI_RC (3: CA nicht eingerichtet)."""
    script = tmp_path / "fake-pki"
    script.write_text(f"""#!{sys.executable}
import json, os, subprocess, sys
open({str(tmp_path / "pki-calls")!r}, "a").write(" ".join(sys.argv[1:]) + "\\n")
if os.environ.get("PKI_RC"):
    print("CA noch nicht eingerichtet", file=sys.stderr)
    sys.exit(int(os.environ["PKI_RC"]))
cn, out = sys.argv[sys.argv.index("--cn") + 1], sys.argv[sys.argv.index("--out") + 1]
os.makedirs(out, mode=0o700, exist_ok=True)
crt = os.path.join(out, "seal.crt")
changed = not os.path.exists(crt)
if changed:
    def ssl(*a):
        subprocess.run(["openssl", *a], check=True, capture_output=True)
    for name, ext in (("root", "basicConstraints=critical,CA:TRUE"),
                      ("ca", "basicConstraints=critical,CA:TRUE,pathlen:0")):
        if name == "root":
            ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout",
                out + "/root.key", "-subj", "/CN=Root", "-days", "30", "-addext", ext, "-out", out + "/root.crt")
        else:
            ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout",
                out + "/ca.key", "-subj", "/CN=Siegel-CA", "-days", "30", "-CA", out + "/root.crt", "-CAkey",
                out + "/root.key", "-addext", ext, "-addext", "extendedKeyUsage=1.3.6.1.5.5.7.3.36",
                "-out", out + "/ca.crt")
    ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", out + "/seal.key", "-subj", "/O=Muster GmbH/CN=" + cn,
        "-days", "30", "-CA", out + "/ca.crt", "-CAkey", out + "/ca.key", "-addext",
        "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=1.3.6.1.5.5.7.3.36", "-out", crt)
    with open(out + "/chain.pem", "wb") as f:
        f.write(open(out + "/ca.crt", "rb").read() + open(out + "/root.crt", "rb").read())
fp = subprocess.run(["openssl", "x509", "-noout", "-fingerprint", "-sha256", "-in", crt], capture_output=True,
                    text=True, check=True).stdout.split("=", 1)[1].strip().replace(":", "").lower()
print(json.dumps({{"changed": changed, "cn": cn, "not_after": "2028-01-01T00:00:00Z", "sha256": fp,
                  "files": {{"key": out + "/seal.key", "cert": crt, "chain": out + "/chain.pem"}}}}))
""")
    script.chmod(0o755)
    return script


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl fehlt")
def test_setup_seal_waits_for_pki(tmp_path):
    """havora-pki ohne (Siegel-Zwischen-)CA, Exit 3: kein Siegel, Exit 75 (später erneut), Schritte laufen."""
    home = tmp_path / "home"
    home.mkdir()
    (home / "bridge.json").write_text(json.dumps({"documenso_token": "api_x", "webhook_secret": "w",
                                                  "paperless_token": "p" * 40}))
    conf = json.loads(render(MODULE / "templates/setup.json.j2", config()))
    conf["home"] = str(home)
    (tmp_path / "setup.json").write_text(json.dumps(conf))
    fake = tmp_path / "fake-exec"
    fake.write_text("#!/bin/sh\ncat > /dev/null\necho '{\"changed\": []}'\n")
    fake.chmod(0o755)
    env = dict(os.environ, HAVORA_SIGN_SETUP=str(tmp_path / "setup.json"), HAVORA_SIGN_STATE=str(tmp_path / "st"),
               HAVORA_SIGN_EXEC=str(fake), HAVORA_SIGN_NO_CHOWN="1", HAVORA_PKI_BIN=str(fake_pki(tmp_path)),
               HAVORA_SAMBA_EXEC=str(fake_samba(tmp_path)), PKI_RC="3")
    done = subprocess.run([sys.executable, str(MODULE / "bin/setup")], env=env, capture_output=True, text=True)
    assert done.returncode == 75, done.stdout + done.stderr
    assert not (home / "seal/cert.p12").exists()
    state = json.loads((tmp_path / "st/setup.json").read_text())
    assert any("havora-pki" in e for e in state["errors"]) and "error" in state["seal"]


def test_status_container_down(tmp_path):
    env = dict(os.environ, HAVORA_SIGN_UNIT_STATE="failed", HAVORA_SIGN_BRIDGE_URL="http://127.0.0.1:9",
               HAVORA_SIGN_STATE=str(tmp_path))
    out = subprocess.run([sys.executable, str(MODULE / "bin/status")], env=env, capture_output=True,
                         text=True).stdout.splitlines()
    assert out[0].startswith('2 "Elektronische Unterschrift" - Container nicht aktiv')
    assert out[2].startswith('2 "Unterschrift Ablage" - Brücke nicht erreichbar')


def test_texts_have_de_and_en():
    """Flow-Mappings mit Kommas im Text zerfallen sonst in falsche Schlüssel."""
    texts = [p["reason"] for e in META["exposure"] for p in e["paths"]]
    texts += [e[k] for e in META["exposure"] for k in ("label", "reason")]
    texts += [t[k] for t in META["portal"] for k in ("title", "description")]
    for text in texts:
        assert set(text) == {"de", "en"} and all(isinstance(v, str) for v in text.values()), text


def test_requires_cpu_x86_64_v3():
    """Hardware älter als Haswell/Zen nicht unterstützt (Entscheidung 2026-11-12)."""
    req = META["requires_cpu"]
    assert req["x86_64"] == "x86-64-v3" and "aarch64" not in req
    assert set(req["reason"]) == {"de", "en"}


@pytest.mark.parametrize("task, want", [
    ({"status": "SUCCESS", "related_document": "7"}, 7),
    ({"status": "success", "related_document_ids": [8], "result_data": {"document_id": 8}}, 8),
    ({"status": "success", "result_data": {"document_id": 9}}, 9),
    ({"status": "FAILURE", "result": "Not consuming x: It is a duplicate of y (#5)."}, 5),
])
def test_paperless_wait_task_formats(monkeypatch, task, want):
    """Task-API von Paperless 2 (SUCCESS, related_document) und 3 (success, result_data)."""
    pl = sign_bridge.Paperless({"paperless_url": "https://dms.example.org", "paperless_token": "t"})
    monkeypatch.setattr(pl, "call", lambda *a, **k: {"results": [task]})
    assert pl.wait("abc", timeout=5) == want



def test_reconcile_documenso_startet(tmp_path):
    """Documenso nicht erreichbar (startet gerade): bridge reconcile warnt und endet mit 0,
    der nächste Lauf des Timers holt den Abgleich nach; andere Fehler bleiben 1."""
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    conf = {**bridge_conf(tmp_path), "documenso_url": f"http://127.0.0.1:{port}", "documenso_token": "api_x",
            "paperless_url": f"http://127.0.0.1:{port}", "paperless_token": "p"}
    with pytest.raises(sign_bridge.Unreachable):
        sign_bridge.Documenso(conf).get("/envelope")
    (tmp_path / "bridge.json").write_text(json.dumps(conf))
    env = {**os.environ, "HAVORA_SIGN_BRIDGE": str(tmp_path / "bridge.json")}
    # Einrichtung noch nicht abgeschlossen (kein setup.done): Documenso kennt das Token noch nicht,
    # Abgleich übersprungen statt HTTP 401 und Unit failed (Volllauf 2026-12-01)
    done = subprocess.run([sys.executable, str(MODULE / "bin/bridge"), "reconcile"], env=env,
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert "Einrichtung (havora-sign-setup) noch nicht abgeschlossen" in done.stderr
    (tmp_path / "setup.done").write_text("x\n")
    done = subprocess.run([sys.executable, str(MODULE / "bin/bridge"), "reconcile"], env=env,
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert "WARNUNG Abgleich übersprungen, Dienst nicht erreichbar: GET /api/v2/" in done.stderr
    # 502–504 zählen wie nicht erreichbar, andere HTTP-Fehler nicht
    for code, error in ((503, sign_bridge.Unreachable), (401, sign_bridge.BridgeError)):
        exc = urllib.error.HTTPError("http://x/api/v2/envelope", code, "x", {}, io.BytesIO(b""))
        orig = urllib.request.urlopen
        urllib.request.urlopen = lambda *a, **k: (_ for _ in ()).throw(exc)
        try:
            with pytest.raises(error) as info:
                sign_bridge.request("GET", "http://x/api/v2/envelope", {})
        finally:
            urllib.request.urlopen = orig
        assert (type(info.value) is sign_bridge.Unreachable) == (code == 503)


def test_smtp_from_ohne_anzeigename():
    """FROM_ADDRESS nur die Adresse, der Name in FROM_NAME (havora-ws 2026-12-05: 501 5.5.4)."""
    env = env_file(render(MODULE / "templates/documenso.env.j2", config()))
    assert env["NEXT_PRIVATE_SMTP_FROM_ADDRESS"] == "noreply@muster.de"
    assert "<" not in env["NEXT_PRIVATE_SMTP_FROM_ADDRESS"] and " " not in env["NEXT_PRIVATE_SMTP_FROM_ADDRESS"]
    assert env["NEXT_PRIVATE_SMTP_FROM_NAME"] == "Muster GmbH"
    env = env_file(render(MODULE / "templates/documenso.env.j2", config({"organisation_name": "Muster & Partner"})))
    assert env["NEXT_PRIVATE_SMTP_FROM_NAME"] == "Muster & Partner"
    # smtp.senders.sign gibt Name und Adresse vor
    cfg = config()
    cfg["smtp"] = {"senders": {"sign": "Kanzlei Muster <signatur@muster.de>"}}
    relay = dict(RELAY, sender="Kanzlei Muster <signatur@muster.de>", sender_name="Kanzlei Muster",
                 sender_address="signatur@muster.de")
    env = env_file(render(MODULE / "templates/documenso.env.j2", cfg, relay=relay))
    assert env["NEXT_PRIVATE_SMTP_FROM_ADDRESS"] == "signatur@muster.de"
    assert env["NEXT_PRIVATE_SMTP_FROM_NAME"] == "Kanzlei Muster"


def test_mail_required():
    """Pflicht-Mail (Entscheidung 2026-12-05): havora-core sperrt bzw. warnt, kein eigener Hinweis mehr."""
    assert META["smtp"]["required"] is True
    assert not [n for n in META.get("notices", []) if n["path"] == "smtp"]


def test_postinst_restarts_bridge_on_upgrade(tmp_path):
    """Paket-Update startet die laufende Brücke neu (unbeaufsichtigte Updates, havora-ws 2026-12-05):
    nur beim Upgrade (configure mit alter Version), nur falls sie läuft (try-restart), nie mit Fehler."""
    script = (ROOT / "debian/havora-sign.postinst").read_text()
    assert "deb-systemd-invoke try-restart havora-sign-bridge.service" in script
    assert '[ "$1" = configure ] && [ -n "$2" ]' in script and "#DEBHELPER#" in script
    # Bridge-Unit bleibt ohne Start/Stop durch debhelper (aktivieren übernimmt apply)
    rules = (ROOT / "debian/rules").read_text()
    assert "--name=havora-sign-bridge --no-enable --no-start --no-stop-on-upgrade" in rules
    # Ausführbar ohne systemd (Container, chroot) und mit fehlschlagendem deb-systemd-invoke
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "deb-systemd-invoke").write_text(f"#!/bin/sh\necho \"$@\" >> {tmp_path}/calls\nexit 1\n")
    (fake / "deb-systemd-invoke").chmod(0o755)
    body = script.replace("#DEBHELPER#", "")
    for args in (["configure", "0.5.2"], ["configure"], ["abort-upgrade", "0.5.2"]):
        done = subprocess.run(["sh", "-c", body, "postinst", *args], env={"PATH": f"{fake}:/usr/bin:/bin"},
                              capture_output=True, text=True, timeout=30)
        assert done.returncode == 0, done.stderr
    calls = (tmp_path / "calls").read_text().splitlines() if (tmp_path / "calls").exists() else []
    want = ["try-restart havora-sign-bridge.service"] if os.path.isdir("/run/systemd/system") else []
    assert calls == want



# --- Gleichzeitige Läufe und Wiederholung (havora-ws 2026-12-05: Ablage doppelt) -----
class SlowPaperless(FakePaperless):
    """Paperless, das hochgeladene Dokumente erst nach einer Weile fertig meldet (Task läuft)."""

    def __init__(self, delay=0.3):
        super().__init__()
        self.delay, self.mutex = delay, threading.Lock()

    def post(self, *a, **k):
        import time as _time
        _time.sleep(self.delay)   # Upload dauert: Ohne Sperre laden beide Läufe hoch
        with self.mutex:
            return super().post(*a, **k)

    def wait(self, task):
        import time as _time
        _time.sleep(self.delay)
        return super().wait(task)


def test_parallel_worker_and_reconcile_archive_once(tmp_path):
    """Worker der Brücke (serve) und Abgleich (eigener Prozess, hier eigene Queue-Verbindung) laufen
    gleichzeitig über denselben Vorgang: genau ein Vertrag und ein Prüfprotokoll."""
    pl = SlowPaperless()
    conf = bridge_conf(tmp_path)
    q1, q2 = sign_bridge.Queue(conf["state_dir"]), sign_bridge.Queue(conf["state_dir"])
    worker = sign_bridge.Bridge(conf, q1, FakeDocumenso(), pl)
    other = sign_bridge.Bridge(conf, q2, FakeDocumenso(), pl)
    q1.add("envelope_abc", "DOCUMENT_COMPLETED")
    errors = []

    def run(fn):
        try:
            with redirect_stdout(io.StringIO()):
                fn()
        except Exception as e:  # noqa: BLE001
            errors.append(e)
    threads = [threading.Thread(target=run, args=(f,)) for f in (other.reconcile, worker.run_due, worker.run_due)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert not errors and len(pl.uploads) == 2
    assert q1.archived("envelope_abc") == q2.archived("envelope_abc")


def test_lock_is_shared_between_processes(tmp_path):
    """Die Sperre gilt über Prozesse: ein zweiter Prozess wartet, solange der erste sie hält."""
    lock = sign_bridge.FileLock(str(tmp_path / "bridge.lock"))
    code = ("import fcntl, os, sys; fd = os.open(sys.argv[1], os.O_RDWR); "
            "fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)")
    with lock:
        with lock:  # im selben Prozess wiederverwendbar
            held = subprocess.run([sys.executable, "-c", code, str(tmp_path / "bridge.lock")],
                                  capture_output=True, timeout=30)
    assert held.returncode != 0 and b"BlockingIOError" in held.stderr
    free = subprocess.run([sys.executable, "-c", code, str(tmp_path / "bridge.lock")], capture_output=True,
                          timeout=30)
    assert free.returncode == 0


def test_open_task_not_uploaded_again(tmp_path):
    """Abbruch nach dem Hochladen (Task läuft noch): kein zweiter Upload, später das fertige Dokument."""
    q = sign_bridge.Queue(str(tmp_path / "s"))
    pl = FakePaperless()
    b = sign_bridge.Bridge(bridge_conf(tmp_path), q, FakeDocumenso(), pl)
    task = pl.post(b"x", "v.pdf", "Vertrag", 5, 10, [1])
    q.set_step("envelope_abc", "main", task, None)
    wait = pl.wait
    pl.wait = lambda t: (_ for _ in ()).throw(sign_bridge.TaskOpen("offen")) if t == task else wait(t)
    with pytest.raises(sign_bridge.TaskOpen):
        b.archive("envelope_abc")
    assert len(pl.uploads) == 1 and not q.archived("envelope_abc")
    pl.wait = wait
    with redirect_stdout(io.StringIO()):
        main = b.archive("envelope_abc")
    # Vertrag aus dem ersten Upload, nur das Prüfprotokoll neu
    assert main == pl.uploads[0] and len(pl.uploads) == 2


def test_state_lost_reuses_contract_and_audit(tmp_path):
    """Zustand verloren (neue Warteschlange): Vertrag und Prüfprotokoll werden über Vorgang + Dokumenttyp
    gefunden, nicht über die Prüfsumme (Prüfprotokoll hat je Abruf einen anderen Zeitstempel)."""
    pl = FakePaperless()
    with redirect_stdout(io.StringIO()):
        sign_bridge.Bridge(bridge_conf(tmp_path), sign_bridge.Queue(str(tmp_path / "a")), FakeDocumenso(),
                           pl).archive("envelope_abc")
    assert len(pl.uploads) == 2
    conf = dict(bridge_conf(tmp_path), state_dir=str(tmp_path / "b"))
    with redirect_stdout(io.StringIO()):
        main = sign_bridge.Bridge(conf, sign_bridge.Queue(conf["state_dir"]), FakeDocumenso(),
                                  pl).archive("envelope_abc")
    assert len(pl.uploads) == 2 and main == pl.uploads[0]


def test_find_includes_folders(tmp_path, monkeypatch):
    api, doc = team_documenso(tmp_path, monkeypatch, TEAMS)
    api.owned = {}
    assert "env_beta" in [e["id"] for e in doc.find("COMPLETED")]
    assert (5, "/folder") in api.calls



# --- Erstelldatum (havora-ws 2026-12-05: Prüfprotokolle mit 12. Mai statt 5. Dezember) ----
def test_upload_sets_created_from_completion(tmp_path):
    """Vertrag, Anlage und Prüfprotokoll bekommen beim Upload created = Abschluss in Documenso (Ortszeit)."""
    pl = FakePaperless()
    doc = FakeDocumenso()
    doc.env = dict(doc.env, completedAt="2026-12-04T23:30:00Z",   # 5.12. in Berlin
                   envelopeItems=[{"id": "item_1", "title": "Vertrag"}, {"id": "item_2", "title": "Anlage"}])
    q = sign_bridge.Queue(str(tmp_path / "s"))
    with redirect_stdout(io.StringIO()):
        sign_bridge.Bridge(bridge_conf(tmp_path), q, doc, pl).archive("envelope_abc")
    assert len(pl.uploads) == 3
    assert {pl.docs[d]["created"] for d in pl.uploads} == {"2026-12-05"}
    assert q.dated("envelope_abc")


def test_post_sends_created_field(monkeypatch):
    sent = {}
    monkeypatch.setattr(sign_bridge, "request", lambda method, url, headers, data=None, timeout=60, raw=False:
                        sent.update(data=data) or "task-1")
    pl = sign_bridge.Paperless({"paperless_url": "http://x", "paperless_token": "t"})
    pl.post(b"%PDF", "a.pdf", "A", None, 2, [1], "2026-12-05")
    assert b'name="created"\r\n\r\n2026-12-05\r\n' in sent["data"]


def test_reconcile_fixes_created_of_own_documents_only(tmp_path):
    """Früher abgelegt (0.5.4, falsches Datum): Der Abgleich korrigiert genau die eigenen Dokumente,
    einmal; fremde Dokumente und gelöschte bleiben unberührt."""
    pl = FakePaperless()
    q = sign_bridge.Queue(str(tmp_path / "s"))
    b = sign_bridge.Bridge(bridge_conf(tmp_path), q, FakeDocumenso(), pl)
    own = pl.post(b"x", "v.pdf", "Vertrag", 5, 10, [1], "2026-05-12")
    audit = pl.post(b"y", "p.pdf", "Prüfprotokoll", 5, 11, [1], "2026-05-12")
    foreign = pl.post(b"z", "f.pdf", "Fremd", 5, 10, [1], "2026-05-12")
    gone = 999
    own, audit, foreign = (pl.wait(t) for t in (own, audit, foreign))
    q.mark_archived("envelope_abc", own, audit, "abc", [])
    q.set_step("envelope_abc", "extra:1", None, gone)
    with redirect_stdout(io.StringIO()) as out:
        b.reconcile()
    assert pl.docs[own]["created"] == pl.docs[audit]["created"] == "2026-11-11"
    assert pl.docs[foreign]["created"] == "2026-05-12"
    assert "Erstelldatum bei 2 Dokument(en) korrigiert" in out.getvalue()
    # Einmal je Vorgang: danach keine Abfragen mehr
    pl.patched_created = []
    pl.docs[own]["created"] = "2000-01-01"
    with redirect_stdout(io.StringIO()):
        b.reconcile()
    assert pl.patched_created == [] and q.dated("envelope_abc")


# --- Branding, Versiegelung, erneutes Versiegeln (0.6.0) ---------------------------
LEGAL = {"company": "Muster", "legal_form": "GmbH", "street": "Hauptstraße 1", "postal_code": "12345",
         "city": "Musterstadt", "email": "info@muster.de"}


@pytest.mark.parametrize("legal,website,sign,want_company,want_url", [
    # Anschrift aus der Anbieterkennzeichnung, Rechtsform angehängt; Betreiberseite gibt es noch nicht
    (LEGAL, None, None, "Muster GmbH\nHauptstraße 1\n12345 Musterstadt", ""),
    # Rechtsform steht schon im Namen; Land außer DE; Website bei static
    (dict(LEGAL, company="Muster GmbH", country="AT"), {"mode": "static"}, None,
     "Muster GmbH\nHauptstraße 1\n12345 Musterstadt\nAT", "https://muster.de"),
    (LEGAL, {"mode": "redirect", "redirect": {"url": "https://www.muster-gmbh.de"}}, None,
     "Muster GmbH\nHauptstraße 1\n12345 Musterstadt", "https://www.muster-gmbh.de"),
    # ohne customer.legal (alte Antwortdatei): wenigstens der Name, nie San Francisco
    (None, {"mode": "external"}, None, "Muster GmbH", "https://muster.de"),
    # übersteuert
    (LEGAL, {"mode": "static"}, {"company_details": "Muster GmbH · Postfach 1", "website_url": ""},
     "Muster GmbH · Postfach 1", ""),
])
def test_setup_json_branding(legal, website, sign, want_company, want_url):
    cfg = config(sign)
    if legal:
        cfg["customer"]["legal"] = legal
    if website:
        cfg["website"] = website
    jsonschema.validate({"sign": cfg["sign"]}, SCHEMA)
    setup = json.loads(render(MODULE / "templates/setup.json.j2", cfg))
    assert setup["company_details"] == want_company and setup["website_url"] == want_url
    assert setup["branding"] is True and setup["hide_documenso_footer"] is True and setup["reseal"] is True


def load_setup():
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader("sign_setup", str(MODULE / "bin/setup"))
    spec = importlib.util.spec_from_loader("sign_setup", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_reseal_backoff():
    setup = load_setup()
    now = datetime.datetime(2026, 12, 14, 12, 0, tzinfo=datetime.timezone.utc)
    assert [setup.reseal_delay(n).total_seconds() / 60 for n in (1, 2, 3, 6, 7, 12)] == \
        [30, 60, 120, 960, 1440, 1440]
    iso = lambda m: (now - datetime.timedelta(minutes=m)).isoformat()  # noqa: E731
    memory = {"a": {"attempts": 1, "last": iso(10)},      # 30 min Abstand: noch nicht
              "b": {"attempts": 1, "last": iso(31)},      # dran
              "c": {"attempts": 3, "last": iso(119)},     # 2 h: noch nicht
              "d": {"attempts": 12, "last": iso(5000)}}   # aufgegeben
    assert setup.reseal_blocked(memory, now) == ["a", "c", "d"]
    done = setup.reseal_update(memory, {"stuck": [{"id": "b"}, {"id": "d"}, {"id": "e"}], "triggered": ["b", "e"]},
                               now)
    # a und c sind fertig (nicht mehr hängend), b zählt hoch, e ist neu
    assert done == ["a", "c"] and memory["b"]["attempts"] == 2 and memory["e"] == {"attempts": 1,
                                                                                    "last": now.isoformat()}


def test_setup_sealing_state_and_journal(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    (home / "bridge.json").write_text(json.dumps({"documenso_token": "api_x", "webhook_secret": "w",
                                                  "paperless_token": "p" * 40}))
    conf = json.loads(render(MODULE / "templates/setup.json.j2", config()))
    conf["home"] = str(home)
    (tmp_path / "setup.json").write_text(json.dumps(conf))
    seal = json.dumps({"stuck": [{"id": "env_1", "document_id": 1, "title": "V", "since": "2026-12-14T09:00:00Z"}],
                       "failed_jobs": 2, "failed_jobs_resolved": 0, "triggered": ["env_1"], "running": [],
                       "errors": []})
    fake = tmp_path / "fake-exec"
    fake.write_text(f"#!/bin/sh\ncase \"$1 $5\" in *internal.seal-document*) cat > {tmp_path}/seal-spec; "
                    f"echo '{seal}' ;;\n*) cat > /dev/null; echo '{{\"changed\": []}}' ;;\nesac\n")
    fake.chmod(0o755)
    journal = tmp_path / "journal"
    journal.write_text("#!/bin/sh\necho \"$*\" > " + str(tmp_path / "journal-args") +
                       "\nprintf 'TimestampError: TSA request failed: fetch failed\\nTimestampError: x\\n'\n")
    journal.chmod(0o755)
    env = dict(os.environ, HAVORA_SIGN_SETUP=str(tmp_path / "setup.json"), HAVORA_SIGN_STATE=str(tmp_path / "st"),
               HAVORA_SIGN_EXEC=str(fake), HAVORA_SIGN_NO_CHOWN="1", HAVORA_PKI_BIN=str(fake_pki(tmp_path)),
               HAVORA_SAMBA_EXEC=str(fake_samba(tmp_path)), HAVORA_SIGN_JOURNAL=str(journal))
    done = subprocess.run([sys.executable, str(MODULE / "bin/setup")], env=env, capture_output=True, text=True)
    assert done.returncode == 0, done.stdout + done.stderr
    assert json.loads((tmp_path / "seal-spec").read_text()) == {"stuck_after_min": 30, "failed_hours": 24,
                                                                "reseal": True, "blocked": []}
    s = json.loads((tmp_path / "st/setup.json").read_text())["sealing"]
    assert s["stuck"][0]["attempts"] == 1 and s["failed_jobs"] == 2 and s["tsa_errors"] == 2
    assert s["triggered"] == ["env_1"] and s["gave_up"] == [] and s["reseal"] is True
    assert "-g TimestampError" in (tmp_path / "journal-args").read_text()
    assert "Versiegelung erneut angestoßen: env_1 (Versuch 1 von 12)" in done.stdout
    assert "2 TimestampError im Log von Documenso" in done.stdout
    # Zweiter Lauf direkt danach: env_1 ist im Backoff (an Documenso als blocked)
    subprocess.run([sys.executable, str(MODULE / "bin/setup")], env=env, capture_output=True, check=True)
    assert json.loads((tmp_path / "seal-spec").read_text())["blocked"] == ["env_1"]
    assert json.loads((tmp_path / "st/reseal.json").read_text())["env_1"]["attempts"] == 2


def status_with(tmp_path, sealing, extra=None):
    (tmp_path / "setup.json").write_text(json.dumps({"errors": [], "seal": {}, "sealing": sealing, **(extra or {})}))
    env = dict(os.environ, HAVORA_SIGN_UNIT_STATE="failed", HAVORA_SIGN_BRIDGE_URL="http://127.0.0.1:9",
               HAVORA_SIGN_STATE=str(tmp_path))
    out = subprocess.run([sys.executable, str(MODULE / "bin/status")], env=env, capture_output=True,
                         text=True).stdout.splitlines()
    return next(x for x in out if '"Unterschrift Versiegelung"' in x)


def now_iso(minutes=0):
    return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=minutes)).isoformat()


def test_status_sealing_crit_with_cause(tmp_path):
    out = status_with(tmp_path, {"time": now_iso(), "stuck": [
        {"id": "a", "since": "2026-12-13T11:24:00+00:00", "attempts": 2}, {"id": "b", "since": None}],
        "failed_jobs": 3, "tsa_errors": 21, "reseal": True, "gave_up": []})
    assert out.startswith('2 "Unterschrift Versiegelung" - 2 Umschläge vollständig unterschrieben, aber seit über '
                          '30 min nicht versiegelt (älteste Unterschrift 2026-12-13 11:24 UTC)')
    assert "3 gescheiterte Versiegelungsjobs in 24 h" in out
    assert "Zeitstempeldienst (TSA) nicht erreichbar (21 TimestampError im Log)" in out
    assert "wird automatisch erneut versiegelt (bisher 2 Versuch(e))" in out
    # Nur gescheiterte Jobs (Dokument noch offen, unter 30 min): auch CRIT
    out = status_with(tmp_path, {"time": now_iso(), "stuck": [], "failed_jobs": 1, "reseal": False})
    assert out.startswith('2 ') and "1 gescheiterter Versiegelungsjob in 24 h" in out
    assert "sign.timestamp_authority" in out and "Reseal unter Admin" in out
    out = status_with(tmp_path, {"time": now_iso(), "stuck": [{"id": "a"}], "reseal": True, "gave_up": ["a"]})
    assert "automatisch aufgegeben bei 1: Reseal unter Admin in Documenso" in out


def test_status_sealing_ok_warn(tmp_path):
    out = status_with(tmp_path, {"time": now_iso(), "stuck": [], "failed_jobs": 0, "failed_jobs_resolved": 2})
    assert out == ('0 "Unterschrift Versiegelung" - keine hängenden Versiegelungen; 2 gescheiterte Jobs in 24 h, '
                   'inzwischen versiegelt')
    assert status_with(tmp_path, {"time": now_iso(90), "stuck": []}).startswith(
        '1 "Unterschrift Versiegelung" - Prüfung veraltet')
    assert status_with(tmp_path, {"time": now_iso(), "stuck": [], "errors": ["env_1: kaputt"]}).startswith(
        '1 "Unterschrift Versiegelung" - Versiegeln anstoßen gescheitert: env_1: kaputt')
    (tmp_path / "setup.json").write_text(json.dumps({"errors": [], "seal": {}}))
    env = dict(os.environ, HAVORA_SIGN_UNIT_STATE="failed", HAVORA_SIGN_BRIDGE_URL="http://127.0.0.1:9",
               HAVORA_SIGN_STATE=str(tmp_path))
    out = subprocess.run([sys.executable, str(MODULE / "bin/status")], env=env, capture_output=True,
                         text=True).stdout.splitlines()
    assert out[1] == '0 "Unterschrift Versiegelung" - noch nicht geprüft (Einrichtung havora-sign-setup läuft ' \
                     'alle 15 min)'


def test_setup_old_config_after_upgrade(tmp_path, monkeypatch):
    """Paket schon neu, /etc/havora/sign-setup.json noch aus 0.5.x (apply steht aus): Branding mit Standard."""
    real = render

    def old(path, cfg, **kw):
        out = real(path, cfg, **kw)
        if path.name == "setup.json.j2":
            conf = json.loads(out)
            for key in ("branding", "website_url", "reseal", "team_name", "email_subject", "email_message"):
                del conf[key]
            conf.update(hide_documenso_footer=False, company_details="Muster GmbH")
            out = json.dumps(conf)
        return out
    monkeypatch.setitem(globals(), "render", old)
    done, spec, state = run_setup(tmp_path)
    assert done.returncode == 0, done.stdout + done.stderr
    assert spec["branding"] is True and spec["hide_footer"] is False and spec["website_url"] == ""
    assert spec["company_details"] == "Muster GmbH" and "sealing" in state
    # Betreff/Text nicht anfassen, bis apply die neue sign-setup.json schreibt
    assert spec["email_subject"] is None and spec["email_message"] is None


def test_setup_json_team_name_and_email_defaults():
    cfg = config()
    cfg["customer"]["legal"] = LEGAL
    setup = json.loads(render(MODULE / "templates/setup.json.j2", cfg))
    assert setup["team_name"] == "Muster GmbH"
    assert setup["email_subject"] == "Bitte unterschreiben Sie: {document.name}"
    assert setup["email_message"].startswith("Guten Tag {signer.name},\n\nbitte prüfen und unterschreiben Sie")
    assert setup["email_message"].endswith("Mit freundlichen Grüßen\nMuster GmbH")
    cfg = config({"team_name": "Vertrieb", "email_subject": "", "email_message": "Hallo"})
    jsonschema.validate({"sign": cfg["sign"]}, SCHEMA)
    setup = json.loads(render(MODULE / "templates/setup.json.j2", cfg))
    assert (setup["team_name"], setup["email_subject"], setup["email_message"]) == ("Vertrieb", "", "Hallo")


def test_setup_passes_email_defaults_and_remembers(tmp_path):
    done, spec, _ = run_setup(tmp_path)
    assert done.returncode == 0, done.stdout + done.stderr
    assert spec["team_name"] == "Muster GmbH" and spec["email_subject"].startswith("Bitte unterschreiben Sie")
    assert spec["previous_subject"] is None
    done, spec, _ = run_setup(tmp_path)
    assert spec["previous_subject"] == spec["email_subject"] and spec["previous_message"] == spec["email_message"]


def test_status_email_defaults_problem():
    """havora status warnt, wenn der Trigger für den Standardbetreff fehlt oder nicht greift."""
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader("sign_status", str(MODULE / "bin/status"))
    spec = importlib.util.spec_from_loader("sign_status", loader)
    status = importlib.util.module_from_spec(spec)
    loader.exec_module(status)
    check = status.email_defaults_problem
    assert check({}) is None and check({"documenso": {}}) is None
    assert check({"documenso": {"email_defaults": {"trigger": True, "probe": "ok", "error": None}}}) is None
    assert check({"documenso": {"email_defaults": {"trigger": True, "probe": "leer", "error": None}}}) is None
    assert "fehlt" in check({"documenso": {"email_defaults": {"trigger": False, "probe": None, "error": None}}})
    assert "greift nicht" in check({"documenso": {"email_defaults": {"trigger": True,
                                                                     "probe": "greift nicht (Betreff null)"}}})
    assert "nicht eingerichtet: kaputt" in check({"documenso": {"email_defaults": {"trigger": False, "error": "kaputt"}}})
