"""Sie-Form der deutschen Documenso-Texte (i18n/de-sie.po, tools/build-sie-catalogs).

Die erzeugten Kataloge gehören zu genau einem Image-Digest und einem Stand
von de-sie.po; der Test prüft, dass beides zusammenpasst und das Quadlet die
Dateien an allen Stellen einbindet. Ob Documenso sie lädt, zeigt die VM-E2E."""
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PO = ROOT / "i18n/de-sie.po"
OUT = ROOT / "module/documenso-i18n"
QUADLET = ROOT / "module/quadlet/havora-sign-documenso.container"
DU = re.compile(r"\b(du|dich|dir|dein\w*|euch|euer|eure\w*|kannst|musst|hast|bist|möchtest|wirst|solltest|"
                r"versuche|klicke|bestätige|kontaktiere|überprüfe|gib|lege|fahre|erstelle|organisiere|sieh)\b", re.I)


def entries():
    out, cur = [], {}
    for line in PO.read_text(encoding="utf-8").splitlines() + [""]:
        if not line.strip():
            if cur.get("msgid"):
                out.append(cur)
            cur = {}
        elif line.startswith("#. alt: "):
            cur["alt"] = json.loads(line[8:])
        elif not line.startswith("#"):
            m = re.match(r'^(msgctxt|msgid|msgstr) (".*")$', line)
            if m:
                cur[m.group(1)] = json.loads(m.group(2))
    return out


def placeholders(text):
    return sorted(re.findall(r"\{(\w+)[,}]|<(\d+)/?>", text))


def test_po_is_sie_and_keeps_placeholders():
    es = entries()
    assert len(es) >= 90
    for e in es:
        assert e.get("alt") and e.get("msgstr"), e
        assert not DU.search(e["msgstr"]), e["msgstr"]
        assert placeholders(e["msgstr"]) == placeholders(e["alt"]), e["msgid"]


def test_catalog_matches_po_and_image():
    m = json.loads((OUT / "manifest.json").read_text())
    assert m["po_sha256"] == hashlib.sha256(PO.read_bytes()).hexdigest(), "tools/build-sie-catalogs neu laufen lassen"
    assert m["catalog_sha256"] == hashlib.sha256((OUT / "web-de-sie.js").read_bytes()).hexdigest()
    image = re.search(r"^Image=(.+)$", QUADLET.read_text(), re.M).group(1)
    assert m["image"] == image, "Kataloge gehören zu einem anderen Digest: tools/build-sie-catalogs"
    assert m["changed"] == len(entries())


def test_quadlet_mounts_every_catalog():
    m = json.loads((OUT / "manifest.json").read_text())
    text = QUADLET.read_text()
    block = text.split("# havora-sign: Sie-Kataloge (Anfang)\n", 1)[1].split("# havora-sign: Sie-Kataloge (Ende)", 1)[0]
    want = [f"Volume=/usr/share/havora/modules/sign/documenso-i18n/{name}:/{path}:ro"
            for name, paths in m["files"].items() for path in paths]
    assert block.split() == want
    paths = [p for ps in m["files"].values() for p in ps]
    # hono (Mails), Seiten auf dem Server und im Browser
    assert any(p.endswith("translations/de/web.mjs") for p in paths)
    assert any("/server/assets/" in p for p in paths) and any("/client/assets/" in p for p in paths)
