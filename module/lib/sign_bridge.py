"""Brücke Documenso → Paperless (havora-sign).

serve      Webhook-Empfänger auf 127.0.0.1:8237 (havora-sign-bridge.service,
           hv-sign): prüft X-Documenso-Secret, legt das Ereignis in die
           Warteschlange (SQLite) und antwortet sofort 202; ein Thread
           arbeitet die Warteschlange ab.
reconcile  Abgleich (havora-sign-reconcile.timer, stündlich): fertige
           Vorgänge ohne Ablage nachziehen (verpasste Webhooks: Documenso
           versucht es nur 4-mal ohne Pause), Warteschlange abarbeiten,
           hängendes Versiegeln erkennen (alle unterschrieben, Vorgang
           > 2 h nicht fertig, z. B. Zeitstempeldienst aus).

Teams: Ein API-Token von Documenso gilt nur für ein Team. bin/setup legt
in jedem Team aller Organisationen (gemeinsame Organisation und persönliche
Teams der Nutzer, nicht in internen Konten) ein Token und den Webhook der
Brücke an und schreibt die Liste nach bridge-teams.json neben bridge.json.
Das Haupt-Team (havora-vertraege) nutzt das Token aus bridge.json, jedes
weitere ein davon abgeleitetes (team_token). Abgleich und Abruf gehen über
alle Teams der Liste; sie wird bei jedem Zugriff neu gelesen.

Grundsätze:
- Den Inhalt eines Webhooks nie loggen und nicht speichern: Er enthält die
  Signier-Tokens aller Empfänger. Gespeichert werden nur Vorgangs-ID und
  Ereignis. Den Zustand glaubt die Brücke nicht dem Webhook, sondern fragt
  Documenso (API v2).
- Idempotent: Ablage je Vorgang einmal (Tabelle archived, zusätzlich Suche
  in Paperless nach dem Feld Signatur-Vorgang).
- Ablage (Entscheidungen E6–E8): unterschriebenes PDF als Dokumenttyp
  Vertrag beim Korrespondenten des Kunden (externalId
  havora:kunde=<Kunde>:vertrag=<Nummer>), als neue Version eines
  vorhandenen Entwurfs mit gleicher Vertragsnummer, sonst als neues
  Dokument; Prüfprotokoll als eigenes Dokument, verknüpft über das Feld
  Prüfprotokoll; Felder Signaturstatus, Unterzeichnet am, Unterzeichner,
  Signatur-Vorgang, Vertragsnummer, Vorlage/Fassung; Notiz mit SHA-256.
- Sichtprüfung (E9): Text der Vorlage, der unter einem Feld liegt (also
  abgedeckt wird), außer dem Platzhalter selbst → Warnung als Notiz, Tag
  sichtpruefung-warnung und in havora status.
"""
import datetime
import fcntl
import hashlib
import hmac
import json
import os
import re
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from zoneinfo import ZoneInfo

MAX_BODY = 1 << 20
BACKOFF_MIN, BACKOFF_MAX, GIVE_UP = 60, 6 * 3600, 24 * 3600
STUCK_AFTER = 2 * 3600
STATUS_OF = {"DOCUMENT_SENT": "versendet", "DOCUMENT_SIGNED": "teilweise", "DOCUMENT_REJECTED": "abgelehnt",
             "DOCUMENT_CANCELLED": "storniert", "RECIPIENT_EXPIRED": "abgelaufen"}
ARCHIVE_EVENTS = ("DOCUMENT_COMPLETED", "RECONCILE")
EVENTS = set(STATUS_OF) | set(ARCHIVE_EVENTS)
ROLE = {"SIGNER": "unterschreibt", "APPROVER": "genehmigt", "VIEWER": "liest", "CC": "Kopie",
        "ASSISTANT": "assistiert"}
STRING_MAX = 128
# Platzhalter der Vorlage ({{signature, r1}} …, auch über Zeilen umbrochen).
# Documenso deckt sie im PDF nur weiß ab; der Text bleibt im Textlayer. Im
# extrahierten Text des signierten PDF liegen die Feldwerte (Name, Datum)
# oft zwischen den Teilen eines Platzhalters: daher Wort für Wort.
PLACEHOLDER_ITEM = re.compile(r"^(r\d+|[A-Za-z][\w-]*=\S*?),?$")
PLACEHOLDER_SPAN = 80  # Wörter, nach denen ein offener Platzhalter als beendet gilt


class BridgeError(Exception):
    code = None  # HTTP-Status, falls Documenso bzw. Paperless geantwortet hat


class TaskOpen(BridgeError):
    """Paperless verarbeitet ein hochgeladenes Dokument noch: später erneut, nicht noch einmal hochladen."""


class Unreachable(BridgeError):
    """Dienst antwortet nicht (Verbindung abgelehnt, Zeitüberschreitung, 502–504),
    z. B. weil Documenso bzw. Paperless gerade (neu) startet."""


def log(msg):
    print(msg, flush=True)


def load_config(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


# --- Warteschlange ------------------------------------------------------------
class Queue:
    def __init__(self, state_dir):
        os.makedirs(state_dir, mode=0o700, exist_ok=True)
        path = os.path.join(state_dir, "queue.db")
        old = os.umask(0o077)
        try:
            self.db = sqlite3.connect(path, timeout=30, check_same_thread=False)
        finally:
            os.umask(old)
        os.chmod(path, 0o600)
        self.lock = threading.Lock()
        with self.lock, self.db:
            self.db.execute("""CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY, envelope TEXT NOT NULL, event TEXT NOT NULL,
                received REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_try REAL NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending', last_error TEXT, UNIQUE(envelope, event))""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS archived (
                envelope TEXT PRIMARY KEY, document INTEGER, audit INTEGER, sha256 TEXT, time REAL,
                warnings TEXT)""")
            self.db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
            # Uploads je Vorgang und Art (main, audit, extra:<n>): Task vor dem
            # Warten vermerkt, Dokument danach. Ein zweiter Versuch nimmt das
            # vorhandene Dokument bzw. wartet auf den laufenden Task, statt
            # noch einmal hochzuladen (havora-ws 2026-12-05: Vertrag und
            # Prüfprotokoll doppelt)
            self.db.execute("""CREATE TABLE IF NOT EXISTS steps (
                envelope TEXT NOT NULL, kind TEXT NOT NULL, task TEXT, document INTEGER, time REAL,
                PRIMARY KEY(envelope, kind))""")
            # Erstelldatum der eigenen Dokumente geprüft (ab 0.5.5): früher abgelegte
            # Prüfprotokolle hatten ein falsch gelesenes Datum (MDY statt DMY)
            self.db.execute("CREATE TABLE IF NOT EXISTS dated (envelope TEXT PRIMARY KEY, time REAL)")
        self.dir = state_dir

    def add(self, envelope, event, now=None):
        now = now or time.time()
        with self.lock, self.db:
            # Gleiches Ereignis noch einmal (Wiederholung von Documenso):
            # erledigte bleiben erledigt, offene sofort erneut versuchen
            self.db.execute("""INSERT INTO events (envelope, event, received, next_try) VALUES (?, ?, ?, ?)
                ON CONFLICT(envelope, event) DO UPDATE SET next_try = MIN(next_try, excluded.next_try),
                status = CASE status WHEN 'failed' THEN 'pending' ELSE status END""",
                            (envelope, event, now, now))

    def due(self, now=None):
        now = now or time.time()
        with self.lock:
            return self.db.execute("""SELECT id, envelope, event, received, attempts FROM events
                WHERE status = 'pending' AND next_try <= ? ORDER BY id""", (now,)).fetchall()

    def done(self, row_id):
        with self.lock, self.db:
            self.db.execute("UPDATE events SET status = 'done', last_error = NULL WHERE id = ?", (row_id,))

    def retry(self, row_id, received, attempts, error, now=None):
        now = now or time.time()
        delay = min(BACKOFF_MIN * (2 ** attempts), BACKOFF_MAX)
        status = "failed" if now - received > GIVE_UP else "pending"
        with self.lock, self.db:
            self.db.execute("UPDATE events SET attempts = ?, next_try = ?, status = ?, last_error = ? WHERE id = ?",
                            (attempts + 1, now + delay, status, str(error)[:300], row_id))

    def archived(self, envelope):
        with self.lock:
            return self.db.execute("SELECT document, audit, sha256, warnings FROM archived WHERE envelope = ?",
                                   (envelope,)).fetchone()

    def mark_archived(self, envelope, document, audit, sha256, warnings):
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO archived VALUES (?, ?, ?, ?, ?, ?)",
                            (envelope, document, audit, sha256, time.time(), json.dumps(warnings)))

    def step(self, envelope, kind):
        with self.lock:
            return self.db.execute("SELECT task, document FROM steps WHERE envelope = ? AND kind = ?",
                                   (envelope, kind)).fetchone()

    def set_step(self, envelope, kind, task, document):
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO steps VALUES (?, ?, ?, ?, ?)",
                            (envelope, kind, task, document, time.time()))

    def documents(self, envelope):
        """Eigene Paperless-Dokumente eines abgelegten Vorgangs: Vertrag, Prüfprotokoll, Anlagen."""
        row = self.archived(envelope)
        with self.lock:
            extra = [r[0] for r in self.db.execute(
                "SELECT document FROM steps WHERE envelope = ? AND kind LIKE 'extra:%' AND document IS NOT NULL",
                (envelope,))]
        return [d for d in ([row[0], row[1]] if row else []) + extra if d]

    def dated(self, envelope):
        with self.lock:
            return self.db.execute("SELECT 1 FROM dated WHERE envelope = ?", (envelope,)).fetchone() is not None

    def mark_dated(self, envelope):
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO dated VALUES (?, ?)", (envelope, time.time()))

    def set_meta(self, key, value):
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, json.dumps(value)))

    def summary(self):
        with self.lock:
            counts = dict(self.db.execute("SELECT status, COUNT(*) FROM events GROUP BY status").fetchall())
            failed = [r[0] for r in self.db.execute(
                "SELECT last_error FROM events WHERE status = 'failed' ORDER BY id DESC LIMIT 3")]
            # Warnungen der Sichtprüfung der letzten 30 Tage (danach gilt der
            # Vertrag als angesehen)
            warn = self.db.execute("SELECT COUNT(*) FROM archived WHERE warnings NOT IN ('[]', 'null') "
                                   "AND time > ?", (time.time() - 30 * 86400,)).fetchone()[0]
            meta = {k: json.loads(v) for k, v in self.db.execute("SELECT key, value FROM meta")}
        return {"pending": counts.get("pending", 0), "failed": counts.get("failed", 0),
                "done": counts.get("done", 0), "failed_errors": failed, "visual_warnings": warn, **meta}


class FileLock:
    """Gemeinsame Sperre (flock) für alles, was ablegt: Worker der Brücke
    (serve) und Abgleich (reconcile, eigener Prozess) arbeiten dieselbe
    Warteschlange ab. Ohne Sperre legten beide denselben Vorgang ab
    (havora-ws 2026-12-05: Paperless #1/#3 und #2/#4). Im Prozess
    wiederverwendbar (Abgleich ruft run_due)."""

    def __init__(self, path):
        self.path, self.depth, self.fd = path, 0, None
        self.mutex = threading.RLock()

    def __enter__(self):
        self.mutex.acquire()
        if self.depth == 0:
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
            except BaseException:
                os.close(fd)
                self.mutex.release()
                raise
            self.fd = fd
        self.depth += 1
        return self

    def __exit__(self, *exc):
        self.depth -= 1
        if self.depth == 0:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
            self.fd = None
        self.mutex.release()


# --- HTTP ---------------------------------------------------------------------
def request(method, url, headers, data=None, timeout=60, raw=False):
    req = urllib.request.Request(url, data=data, method=method, headers={"User-Agent": "havora-sign", **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read()
    except urllib.error.HTTPError as e:
        detail = e.read()[:300].decode(errors="replace")
        error = (Unreachable if e.code in (502, 503, 504) else BridgeError)(
            f"{method} {urllib.parse.urlsplit(url).path}: HTTP {e.code} {detail}")
        error.code = e.code
        raise error from e
    except (urllib.error.URLError, OSError) as e:
        raise Unreachable(f"{method} {urllib.parse.urlsplit(url).path}: {e}") from e
    if raw:
        return body
    return json.loads(body) if body else None


def multipart(fields, files):
    boundary = uuid.uuid4().hex
    parts = []
    for name, value in fields:
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())
    for name, filename, content in files:
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'
                     "Content-Type: application/pdf\r\n\r\n".encode() + content + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def team_token(base, team_id):
    """API-Token eines weiteren Teams, abgeleitet vom Token aus bridge.json.

    Muss gleich rechnen wie lib/documenso_setup.mjs (teamToken), das in
    Documenso nur den SHA-512 davon ablegt (Token sind dort eindeutig)."""
    return "api_" + hmac.new(base.encode(), f"havora-sign-team:{team_id}".encode(), hashlib.sha256).hexdigest()


class Documenso:
    # Vorgang gehört nicht zum Team des Tokens bzw. Token (noch) unbekannt:
    # nächstes Team versuchen
    OTHER_TEAM = (400, 401, 403, 404)

    def __init__(self, conf):
        self.url = conf["documenso_url"].rstrip("/") + "/api/v2"
        self.token = conf["documenso_token"]
        self.teams_file = conf.get("teams_file")
        self.team_of, self.item_team = {}, {}

    def teams(self):
        """[(team, token)]: Haupt-Team (None, Token aus bridge.json) zuerst, dann die
        weiteren Teams aus bridge-teams.json (bin/setup)."""
        out, self.main_id = [(None, self.token)], None
        try:
            with open(self.teams_file, encoding="utf-8") as f:
                listed = json.load(f)
        except (TypeError, FileNotFoundError):
            listed = []
        except (OSError, ValueError) as e:
            log(f"WARNUNG Teamliste {self.teams_file} nicht lesbar, nur Haupt-Team: {e}")
            listed = []
        for t in listed:
            if not isinstance(t, dict) or not isinstance(t.get("id"), int):
                continue
            if t.get("main"):
                self.main_id = t["id"]
            else:
                out.append((t["id"], team_token(self.token, t["id"])))
        return out

    def _team_key(self, env, asked):
        """Team des Vorgangs laut Documenso als Schlüssel von teams(). Das Token
        eines Teams sieht auch Vorgänge, die sein Nutzer in einem anderen Team
        angelegt hat (Eigentümer); PDF und Prüfprotokoll gibt es aber nur mit
        dem Token des Teams, zu dem der Vorgang gehört."""
        real = env.get("teamId")
        if real is not None and real == self.main_id:
            return None
        keys = [t for t, _ in self.teams()]
        return real if real in keys else asked

    def get(self, path, raw=False, team=None, **query):
        token = dict(self.teams()).get(team, self.token) if team is not None else self.token
        q = ("?" + urllib.parse.urlencode(query)) if query else ""
        return request("GET", self.url + path + q, {"Authorization": token}, raw=raw, timeout=120)

    def envelope(self, envelope_id):
        known = self.team_of.get(envelope_id, False)
        order = [t for t, _ in self.teams()]
        if known is not False and known in order:
            order.remove(known)
            order.insert(0, known)
        last = None
        for team in order:
            try:
                env = self.get(f"/envelope/{urllib.parse.quote(envelope_id)}", team=team)
            except BridgeError as e:
                if isinstance(e, Unreachable) or e.code not in self.OTHER_TEAM:
                    raise
                last = e
                continue
            team = self._team_key(env, team)
            self.team_of[envelope_id] = team
            for item in env.get("envelopeItems") or []:
                self.item_team[str(item.get("id"))] = team
            return env
        raise last or BridgeError(f"Vorgang {envelope_id} in keinem Team gefunden")

    def item_pdf(self, item_id, version):
        return self.get(f"/envelope/item/{urllib.parse.quote(str(item_id))}/download", raw=True,
                        team=self.item_team.get(str(item_id)), version=version)

    def audit_pdf(self, envelope_id):
        return self.get(f"/envelope/{urllib.parse.quote(envelope_id)}/audit-log/download", raw=True,
                        team=self.team_of.get(envelope_id))

    def folders(self, team, max_pages=20):
        """IDs aller Dokument-Ordner eines Teams (auch Unterordner). Die Suche nach
        Vorgängen sieht ohne folderId nur die Wurzel (havora-ws 2026-12-05: beta-2
        lag in einem Ordner von Team „Beta“ und fehlte im Abgleich)."""
        out = []
        for page in range(1, max_pages + 1):
            try:
                data = self.get("/folder", team=team, type="DOCUMENT", page=page, perPage=50)
            except BridgeError as e:
                if isinstance(e, Unreachable) or e.code not in (400, 404, 405):
                    raise
                return out    # Documenso ohne Ordner-API
            items = data.get("data") or []
            out += [f["id"] for f in items if f.get("id")]
            if page >= (data.get("totalPages") or 1) or not items:
                break
        return out

    def find(self, status, max_pages=20):
        """Vorgänge mit diesem Status aus allen Teams. Fehler eines weiteren Teams
        (z. B. Token in der Oberfläche gelöscht) bremsen die anderen nicht: Sie
        stehen in self.failed, nicht erreichbar bricht ab."""
        out, seen, self.failed = [], set(), []
        for team, _ in self.teams():
            try:
                for folder in [None] + self.folders(team):
                    where = {"folderId": folder} if folder else {}
                    for page in range(1, max_pages + 1):
                        data = self.get("/envelope", team=team, type="DOCUMENT", status=status, page=page,
                                        perPage=50, **where)
                        items = data.get("data") or []
                        for env in items:
                            # Derselbe Vorgang kann über mehrere Tokens sichtbar sein (Eigentümer)
                            if env.get("id") and env["id"] not in seen:
                                seen.add(env["id"])
                                self.team_of[env["id"]] = self._team_key(env, team)
                                out.append(env)
                        if page >= (data.get("totalPages") or 1) or not items:
                            break
            except BridgeError as e:
                if team is None or isinstance(e, Unreachable):
                    raise
                self.failed.append(f"Team {team}: {e}")
        return out


class Paperless:
    def __init__(self, conf):
        self.url = conf["paperless_url"].rstrip("/") + "/api"
        self.headers = {"Authorization": f"Token {conf['paperless_token']}", "Accept": "application/json"}
        self._fields = None

    def call(self, method, path, body=None, **query):
        q = ("?" + urllib.parse.urlencode(query)) if query else ""
        data, headers = None, dict(self.headers)
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        return request(method, self.url + path + q, headers, data=data)

    def one(self, path, **query):
        res = self.call("GET", path, page_size=2, **query).get("results") or []
        return res[0] if len(res) == 1 else None

    def fields(self):
        if self._fields is None:
            res = self.call("GET", "/custom_fields/", page_size=100).get("results") or []
            self._fields = {f["name"]: f for f in res}
        return self._fields

    def field_id(self, name):
        field = self.fields().get(name)
        if not field:
            raise BridgeError(f"Paperless: Feld {name!r} fehlt (Einrichtung havora-sign-setup gelaufen?)")
        return field["id"]

    def field_value(self, name, value):
        field = self.fields()[name]
        if field["data_type"] == "select":
            for opt in (field.get("extra_data") or {}).get("select_options") or []:
                label = opt["label"] if isinstance(opt, dict) else opt
                if label == value:
                    return opt["id"] if isinstance(opt, dict) else label
            raise BridgeError(f"Paperless: Option {value!r} im Feld {name!r} fehlt")
        if field["data_type"] == "string" and isinstance(value, str) and len(value) > STRING_MAX:
            return value[:STRING_MAX - 1] + "…"
        return value

    def by_field(self, name, value):
        query = json.dumps([name, "exact", value])
        return self.call("GET", "/documents/", custom_field_query=query, page_size=5).get("results") or []

    def id_of(self, kind, name):
        hit = self.one(f"/{kind}/", name__iexact=name)
        return hit["id"] if hit else None

    def upload(self, content, filename, title, correspondent, document_type, tags, created=None):
        return self.wait(self.post(content, filename, title, correspondent, document_type, tags, created))

    def set_created(self, doc_id, date):
        """Erstelldatum (JJJJ-MM-TT) setzen, wenn es abweicht; True bei Änderung."""
        current = (self.call("GET", f"/documents/{doc_id}/", fields="id,created").get("created") or "")[:10]
        if current == date:
            return False
        self.call("PATCH", f"/documents/{doc_id}/", {"created": date})
        return True

    def exists(self, doc_id):
        try:
            self.call("GET", f"/documents/{doc_id}/", fields="id")
        except BridgeError as e:
            if e.code == 404:
                return False
            raise
        return True

    def post(self, content, filename, title, correspondent, document_type, tags, created=None):
        """Hochladen ohne zu warten; Ergebnis: Task-ID. created (JJJJ-MM-TT): Erstelldatum, sonst
        liest Paperless es aus dem Text (Prüfprotokoll: „05.12.2026“ wurde ohne
        PAPERLESS_DATE_ORDER zum 12. Mai)."""
        fields = [("title", title)] + [("tags", str(t)) for t in tags]
        if created:
            fields.append(("created", created))
        if correspondent:
            fields.append(("correspondent", str(correspondent)))
        if document_type:
            fields.append(("document_type", str(document_type)))
        body, ctype = multipart(fields, [("document", filename, content)])
        return request("POST", self.url + "/documents/post_document/", {**self.headers, "Content-Type": ctype},
                       data=body, timeout=300)

    def wait(self, task, timeout=600):
        end = time.time() + timeout
        while time.time() < end:
            res = self.call("GET", "/tasks/", task_id=task) or []
            res = res.get("results", []) if isinstance(res, dict) else res
            if res:
                t = res[0]
                # Paperless 2: status SUCCESS, related_document, result (Text);
                # Paperless 3: status success, related_document_ids,
                # result_data {"document_id": …}
                status = (t.get("status") or "").upper()
                data = t.get("result_data") if isinstance(t.get("result_data"), dict) else {}
                doc = (t.get("related_document") or (t.get("related_document_ids") or [None])[0]
                       or data.get("document_id"))
                if status == "SUCCESS" and doc:
                    return int(doc)
                if status == "FAILURE":
                    text = t.get("result") or data.get("error") or json.dumps(data, ensure_ascii=False)
                    # Gleiche Datei schon abgelegt (Prüfsumme): vorhandenes nehmen
                    m = re.search(r"duplicate of .*?#(\d+)", text or "", re.I)
                    if m:
                        return int(m.group(1))
                    if data.get("duplicate_of"):
                        return int(data["duplicate_of"])
                    raise BridgeError(f"Paperless: Verarbeitung gescheitert: {(text or '')[:200]}")
            time.sleep(3)
        raise TaskOpen("Paperless: Verarbeitung dauert zu lange (Task offen)")

    def set_fields(self, doc_id, values, add_tags=()):
        doc = self.call("GET", f"/documents/{doc_id}/")
        current = {cf["field"]: cf["value"] for cf in doc.get("custom_fields") or []}
        for name, value in values.items():
            current[self.field_id(name)] = self.field_value(name, value)
        tags = sorted(set(doc.get("tags") or []) | set(add_tags))
        self.call("PATCH", f"/documents/{doc_id}/",
                  {"custom_fields": [{"field": k, "value": v} for k, v in current.items()], "tags": tags})

    def note(self, doc_id, text):
        self.call("POST", f"/documents/{doc_id}/notes/", {"note": text})

    def with_placeholders(self):
        """Dokumente mit Feld Signatur-Vorgang, deren Volltext noch {{ enthält."""
        query = json.dumps(["Signatur-Vorgang", "exists", True])
        return self.call("GET", "/documents/", custom_field_query=query, content__icontains="{{",
                         page_size=100, fields="id").get("results") or []

    def strip_placeholders(self, doc_id):
        """Platzhalter aus dem Volltext (content) entfernen; das PDF bleibt unverändert (Siegel)."""
        content = self.call("GET", f"/documents/{doc_id}/").get("content") or ""
        clean, n = strip_placeholders(content)
        if n:
            self.call("PATCH", f"/documents/{doc_id}/", {"content": clean})
        return n

    def new_version(self, doc_id, content, filename):
        """Neue Dateiversion eines Dokuments (Paperless 3, Entscheidung E7); None, wenn nicht möglich."""
        body, ctype = multipart([], [("document", filename, content)])
        try:
            task = request("POST", self.url + f"/documents/{doc_id}/update_version/",
                           {**self.headers, "Content-Type": ctype}, data=body, timeout=300)
        except BridgeError as e:
            if re.search(r"HTTP (404|405)", str(e)):
                return None
            raise
        if isinstance(task, str):
            self.wait(task)
        return doc_id


# --- Ablage -------------------------------------------------------------------
def parse_external(external):
    out = {}
    for part in (external or "").split(":")[1:] if (external or "").startswith("havora:") else []:
        key, _, value = part.partition("=")
        if value:
            out[key] = value
    return out


def local_date(iso, tz):
    if not iso:
        return None
    dt = datetime.datetime.fromisoformat(iso.replace("Z", "+00:00"))
    return dt.astimezone(ZoneInfo(tz)).date().isoformat()


def signer_text(recipients, tz):
    parts = []
    for r in recipients:
        if r.get("role") == "CC":
            continue
        when = ""
        if r.get("signedAt"):
            dt = datetime.datetime.fromisoformat(r["signedAt"].replace("Z", "+00:00")).astimezone(ZoneInfo(tz))
            when = ", " + dt.strftime("%d.%m.%Y %H:%M")
        parts.append(f"{r.get('name') or '?'} <{r.get('email')}> ({ROLE.get(r.get('role'), r.get('role'))}{when})")
    return "; ".join(parts)


def safe_name(text):
    return re.sub(r"[^\w.-]+", "_", text, flags=re.UNICODE).strip("_")[:80] or "vertrag"


# --- Sichtprüfung (E9) --------------------------------------------------------
_PAGE = re.compile(r'<page width="([\d.]+)" height="([\d.]+)">(.*?)</page>', re.S)
_WORD = re.compile(r'<word xMin="([\d.]+)" yMin="([\d.]+)" xMax="([\d.]+)" yMax="([\d.]+)">(.*?)</word>', re.S)


def pdf_words(pdf):
    """Wörter je Seite mit Rahmen in Prozent der Seite (pdftotext -bbox)."""
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "in.pdf")
        with open(src, "wb") as f:
            f.write(pdf)
        done = subprocess.run(["pdftotext", "-bbox", src, "-"], capture_output=True, text=True, timeout=120)
    if done.returncode != 0:
        raise BridgeError(f"pdftotext: {done.stderr.strip()[-200:]}")
    pages = []
    for w, h, body in _PAGE.findall(done.stdout):
        w, h = float(w), float(h)
        words = []
        for x0, y0, x1, y1, text in _WORD.findall(body):
            text = (text.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
                    .replace("&quot;", '"').replace("&apos;", "'"))
            words.append({"x0": float(x0) / w * 100, "y0": float(y0) / h * 100, "x1": float(x1) / w * 100,
                          "y1": float(y1) / h * 100, "text": text})
        pages.append(words)
    return pages


def strip_placeholders(text):
    """Text ohne {{ … }}: (Text, Anzahl entfernter Platzhalter).

    Entfernt werden Wörter mit {{ bzw. }} und dazwischen nur die Bestandteile
    der Platzhalter-Syntax (r1, key=value); andere Wörter dazwischen sind
    Feldwerte aus dem signierten PDF und bleiben stehen.
    """
    out, pos, depth, since, count = [], 0, 0, 0, 0
    for m in re.finditer(r"\S+", text):
        gap, tok = text[pos:m.start()], m.group()
        pos = m.end()
        keep = tok
        if "{{" in tok or "}}" in tok:
            count += tok.count("{{")
            pre = tok.split("{{", 1)[0] if "{{" in tok else ""
            post = tok.rsplit("}}", 1)[1] if "}}" in tok else ""
            if "{{" in tok and "}}" in tok and tok.rfind("{{") > tok.rfind("}}"):
                post = ""
            depth = max(depth + tok.count("{{") - tok.count("}}"), 0)
            keep = pre + post
            since = 0
        elif depth and PLACEHOLDER_ITEM.match(tok):
            keep = ""
        if depth:
            since += 1
            if since > PLACEHOLDER_SPAN:
                depth = 0
        if keep:
            out.append(gap + keep)
        else:
            # Abstand vor dem entfernten Wort nur, wenn er einen Zeilenumbruch enthält
            out.append(gap[gap.rfind("\n"):] if "\n" in gap else "")
    out.append(text[pos:])
    clean = "".join(out)
    if count:
        clean = re.sub(r"[ \t]+(?=\n)|(?<=\n)[ \t]+", "", clean)
    return clean, count


def mark_placeholders(words):
    """Wörter innerhalb von {{ … }} (auch über Zeilen) markieren."""
    inside = False
    for word in words:
        start = "{{" in word["text"]
        word["placeholder"] = inside or start
        if start:
            inside = True
        if "}}" in word["text"]:
            inside = False
    return words


def covered_text(pages, fields, min_overlap=0.5):
    """Text der Vorlage unter den Feldern (außer Platzhaltern): Liste (Seite, Text)."""
    found = []
    for page_no, words in enumerate(pages, start=1):
        mark_placeholders(words)
        rects = [f for f in fields if int(f.get("page") or 0) == page_no]
        hit = []
        for word in words:
            if word["placeholder"] or not word["text"].strip():
                continue
            area = max((word["x1"] - word["x0"]) * (word["y1"] - word["y0"]), 1e-9)
            for f in rects:
                fx0, fy0 = float(f["positionX"]), float(f["positionY"])
                fx1, fy1 = fx0 + float(f["width"]), fy0 + float(f["height"])
                ix = max(0.0, min(word["x1"], fx1) - max(word["x0"], fx0))
                iy = max(0.0, min(word["y1"], fy1) - max(word["y0"], fy0))
                if ix * iy / area >= min_overlap:
                    hit.append(word["text"])
                    break
        if hit:
            found.append((page_no, " ".join(hit)[:200]))
    return found


def visual_check(doc, envelope):
    """Warnungen der Sichtprüfung für alle PDFs des Vorgangs."""
    warnings = []
    fields = envelope.get("fields") or []
    for item in envelope.get("envelopeItems") or []:
        own = [f for f in fields if f.get("envelopeItemId") in (None, item["id"])]
        if not own:
            continue
        original = doc.item_pdf(item["id"], "original")
        for page, text in covered_text(pdf_words(original), own):
            warnings.append(f"{item.get('title') or 'PDF'}, Seite {page}: verdeckt „{text}“")
    return warnings


# --- Verarbeitung -------------------------------------------------------------
class Bridge:
    def __init__(self, conf, queue, documenso=None, paperless=None):
        self.conf, self.queue = conf, queue
        self.doc = documenso or Documenso(conf)
        self.pl = paperless or Paperless(conf)
        self.lock = FileLock(os.path.join(getattr(queue, "dir", conf["state_dir"]), "bridge.lock"))

    def process(self, envelope_id, event):
        if event in ARCHIVE_EVENTS:
            return self.archive(envelope_id)
        status = STATUS_OF.get(event)
        if not status:
            return None
        docs = self.pl.by_field("Signatur-Vorgang", envelope_id)
        for d in docs:
            self.pl.set_fields(d["id"], {"Signaturstatus": status})
        return len(docs)

    def uploaded(self, envelope_id, kind, post):
        """Dokument einer Art (main, audit, extra:<n>) eines Vorgangs genau einmal hochladen.

        Schon hochgeladen und vorhanden: dieses. Task vermerkt, aber nicht fertig
        (Abbruch, Paperless verarbeitet noch): auf ihn warten statt neu hochladen;
        noch offen → TaskOpen (später erneut). Nur ein gescheiterter Task wird
        wiederholt."""
        row = self.queue.step(envelope_id, kind)
        if row and row[1] and self.pl.exists(row[1]):
            return row[1]
        if row and row[0]:
            try:
                doc = self.pl.wait(row[0])
                self.queue.set_step(envelope_id, kind, row[0], doc)
                return doc
            except TaskOpen:
                raise
            except BridgeError as e:
                if isinstance(e, Unreachable):
                    raise
                log(f"Vorgang {envelope_id} ({kind}): früherer Upload gescheitert, neu: {e}")
        task = post()
        self.queue.set_step(envelope_id, kind, task, None)
        doc = self.pl.wait(task)
        self.queue.set_step(envelope_id, kind, task, doc)
        return doc

    def archive(self, envelope_id):
        with self.lock:
            return self._archive(envelope_id)

    def _archive(self, envelope_id):
        if self.queue.archived(envelope_id):
            return "schon abgelegt"
        env = self.doc.envelope(envelope_id)
        if env.get("status") != "COMPLETED":
            raise BridgeError(f"Vorgang {envelope_id} ist nicht fertig ({env.get('status')})")
        tz = self.conf.get("timezone") or "Europe/Berlin"
        ext = parse_external(env.get("externalId"))
        items = env.get("envelopeItems") or []
        if not items:
            raise BridgeError(f"Vorgang {envelope_id} ohne PDF")
        title = env.get("title") or envelope_id
        signed = [self.doc.item_pdf(i["id"], "signed") for i in items]
        audit = self.doc.audit_pdf(envelope_id)
        digests = [hashlib.sha256(p).hexdigest() for p in signed]
        warnings = []
        if self.conf.get("visual_check", True):
            try:
                warnings = visual_check(self.doc, env)
            except BridgeError as e:
                warnings = [f"Sichtprüfung nicht möglich: {e}"]

        correspondent = None
        if ext.get("kunde"):
            correspondent = self.pl.id_of("correspondents", ext["kunde"])
            if correspondent is None:
                hit = self.pl.one("/correspondents/", name__istartswith=ext["kunde"] + " ")
                correspondent = hit["id"] if hit else None
        tags = [self.pl.id_of("tags", "signiert-elektronisch")]
        if correspondent is None:
            tags.append(self.pl.id_of("tags", "zuordnen"))
        if warnings:
            tags.append(self.pl.id_of("tags", "sichtpruefung-warnung"))
        tags = [t for t in tags if t]
        doc_type = self.pl.id_of("document_types", self.conf["document_type"])
        audit_type = self.pl.id_of("document_types", self.conf["audit_document_type"])
        # Erstelldatum aller Dokumente: Abschluss in Documenso (Ortszeit)
        signed_on = local_date(env.get("completedAt"), tz)

        # Schon abgelegt (z. B. Zustand verloren): über das Feld finden, Vertrag
        # und Prüfprotokoll getrennt nach Dokumenttyp (Schlüssel Vorgang + Art,
        # nicht die Prüfsumme: das Prüfprotokoll hat je Abruf einen anderen
        # Zeitstempel)
        existing = self.pl.by_field("Signatur-Vorgang", envelope_id)
        audits = [d["id"] for d in existing if audit_type and d.get("document_type") == audit_type]
        mains = [d["id"] for d in existing if d["id"] not in audits]
        main_id = mains[0] if mains else None
        if main_id is not None and not self.queue.step(envelope_id, "main"):
            self.queue.set_step(envelope_id, "main", None, main_id)
        if audits and not self.queue.step(envelope_id, "audit"):
            self.queue.set_step(envelope_id, "audit", None, audits[0])
        fname = safe_name(title) + ".pdf"
        extra_ids = []
        if main_id is None:
            draft, row = None, self.queue.step(envelope_id, "main")
            if ext.get("vertrag") and not row:
                drafts = [d for d in self.pl.by_field("Vertragsnummer", ext["vertrag"])]
                draft = drafts[0]["id"] if len(drafts) == 1 else None
            if draft and len(signed) == 1:
                main_id = self.pl.new_version(draft, signed[0], fname)
                if main_id is not None:
                    self.queue.set_step(envelope_id, "main", None, main_id)
            if main_id is None:
                main_id = self.uploaded(envelope_id, "main", lambda: self.pl.post(
                    signed[0], fname, title, correspondent, doc_type, tags, signed_on))
            extra_ids = [self.uploaded(envelope_id, f"extra:{n}", lambda e=extra, i=item: self.pl.post(
                e, safe_name(i.get("title") or "anlage") + ".pdf", f"{title} – {i.get('title') or 'Anlage'}",
                correspondent, doc_type, tags, signed_on)) for n, (extra, item) in enumerate(zip(signed[1:], items[1:]), 1)]
        # Volltext ohne Platzhalter (Suche in Paperless), vor Feldern und Notiz:
        # bei Wiederholung nach einem Fehler idempotent
        for doc_id in [main_id] + extra_ids:
            self.pl.strip_placeholders(doc_id)
        audit_id = self.uploaded(envelope_id, "audit", lambda: self.pl.post(
            audit, safe_name(title) + "-pruefprotokoll.pdf", f"Prüfprotokoll – {title}", correspondent,
            audit_type, [t for t in tags if t], signed_on))
        # Auch Vertrag als neue Version eines Entwurfs bzw. früher hochgeladene
        if signed_on:
            for doc_id in [main_id] + extra_ids + [audit_id]:
                self.pl.set_created(doc_id, signed_on)
        values = {"Signaturstatus": "unterzeichnet", "Signatur-Vorgang": envelope_id,
                  "Unterzeichner": signer_text(env.get("recipients") or [], tz),
                  "Prüfprotokoll": [audit_id]}
        if signed_on:
            values["Unterzeichnet am"] = signed_on
        if ext.get("vertrag"):
            values["Vertragsnummer"] = ext["vertrag"]
        if env.get("templateId") or ext.get("vorlage"):
            values["Vorlage/Fassung"] = ext.get("vorlage") or f"Vorlage {env.get('templateId')}"
        self.pl.set_fields(main_id, values, add_tags=tags)
        self.pl.set_fields(audit_id, {"Signatur-Vorgang": envelope_id}, add_tags=tags)
        note = (f"Elektronisch unterzeichnet (Havora Sign, Vorgang {envelope_id}). PDF mit Siegel "
                f"(PAdES); maßgeblich ist das Original. SHA-256: {', '.join(digests)}. "
                f"Prüfprotokoll: Dokument #{audit_id}.")
        self.pl.note(main_id, note)
        if warnings:
            self.pl.note(main_id, "Sichtprüfung: Unter Feldern lag Text der Vorlage, der im unterschriebenen "
                         "PDF verdeckt sein kann. Bitte das Original prüfen: " + "; ".join(warnings))
        self.queue.mark_archived(envelope_id, main_id, audit_id, ",".join(digests), warnings)
        self.queue.mark_dated(envelope_id)
        log(f"abgelegt: Vorgang {envelope_id} → Paperless #{main_id}, Prüfprotokoll #{audit_id}"
            + (f", {len(warnings)} Warnung(en) der Sichtprüfung" if warnings else ""))
        return main_id

    def redate(self, completed):
        """Erstelldatum der eigenen Dokumente (aus dem Zustand der Brücke, nie fremde) auf den
        Abschluss in Documenso setzen, einmal je Vorgang. Vor 0.5.5 las Paperless es aus dem Text
        (Prüfprotokoll MDY statt DMY: 12. Mai statt 5. Dezember)."""
        tz = self.conf.get("timezone") or "Europe/Berlin"
        changed = 0
        for env in completed:
            eid, date = env.get("id"), local_date(env.get("completedAt"), tz)
            if not eid or not date or not self.queue.archived(eid) or self.queue.dated(eid):
                continue
            ok = True
            for doc_id in self.queue.documents(eid):
                try:
                    changed += self.pl.set_created(doc_id, date)
                except BridgeError as e:
                    if isinstance(e, Unreachable):
                        raise
                    if e.code != 404:   # 404: Dokument gelöscht, nichts zu korrigieren
                        log(f"FEHLER Erstelldatum Vorgang {eid}, Dokument #{doc_id}: {e}")
                        ok = False
            if ok:
                self.queue.mark_dated(eid)
        return changed

    def run_due(self):
        with self.lock:
            self._run_due()

    def _run_due(self):
        for row_id, envelope, event, received, attempts in self.queue.due():
            try:
                self.process(envelope, event)
                self.queue.done(row_id)
            except Exception as e:  # noqa: BLE001 – jeder Fehler: später erneut
                log(f"FEHLER Vorgang {envelope} ({event}): {e}")
                self.queue.retry(row_id, received, attempts, e)

    def reconcile(self):
        # Ganzer Lauf unter der Sperre: Der Worker der Brücke legt derweil nicht ab
        with self.lock:
            return self._reconcile()

    def _reconcile(self):
        found = 0
        completed = self.doc.find("COMPLETED")
        for env in completed:
            eid = env.get("id")
            if eid and not self.queue.archived(eid):
                self.queue.add(eid, "RECONCILE")
                found += 1
        redated = self.redate(completed)
        self.run_due()
        # Volltext abgelegter Verträge ohne Platzhalter (auch aus havora-sign
        # < 0.1.2 oder wenn Paperless den Text später neu gesetzt hat)
        for d in self.pl.with_placeholders():
            self.pl.strip_placeholders(d["id"])
        stuck = []
        now = datetime.datetime.now(datetime.timezone.utc)
        for env in self.doc.find("PENDING"):
            signers = [r for r in env.get("recipients") or [] if r.get("role") in ("SIGNER", "APPROVER")]
            updated = env.get("updatedAt")
            if signers and all(r.get("signingStatus") == "SIGNED" for r in signers) and updated:
                age = now - datetime.datetime.fromisoformat(updated.replace("Z", "+00:00"))
                if age.total_seconds() > STUCK_AFTER:
                    stuck.append(env.get("id"))
        self.queue.set_meta("reconcile", {"time": now.isoformat(timespec="seconds"), "enqueued": found,
                                          "stuck": stuck})
        failed = list(getattr(self.doc, "failed", []) or [])
        log(f"Abgleich: {found} nachgezogen, {len(stuck)} hängen beim Versiegeln"
            + (f", Erstelldatum bei {redated} Dokument(en) korrigiert" if redated else "")
            + (f", {len(failed)} Team(s) nicht lesbar" if failed else ""))
        if failed:
            # Übrige Teams sind abgeglichen; die Unit zeigt den Fehler trotzdem an
            raise BridgeError("; ".join(failed)[:500])
        return found, stuck


# --- Webhook-Empfänger --------------------------------------------------------
def make_handler(conf, queue, wake):
    secret = conf["webhook_secret"].encode()

    class Handler(BaseHTTPRequestHandler):
        server_version = "havora-sign-bridge"

        def log_message(self, fmt, *args):  # nur Pfad und Code, nie Inhalte
            pass

        def reply(self, code, body=None):
            data = json.dumps(body or {}).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/healthz":
                return self.reply(200, queue.summary())
            return self.reply(404)

        def do_POST(self):
            if self.path != "/hook/documenso":
                return self.reply(404)
            got = (self.headers.get("X-Documenso-Secret") or "").encode()
            if not hmac.compare_digest(got, secret):
                log("Webhook abgewiesen: Secret falsch")
                return self.reply(401)
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if not 0 < length <= MAX_BODY:
                return self.reply(413)
            try:
                body = json.loads(self.rfile.read(length))
                event = body["event"]
                envelope = body["payload"]["envelopeId"]
            except (ValueError, KeyError, TypeError):
                return self.reply(400)
            if not isinstance(envelope, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", envelope):
                return self.reply(400)
            if event in EVENTS:
                queue.add(envelope, event)
                log(f"Webhook {event} für Vorgang {envelope}")
                wake.set()
            return self.reply(202)

    return Handler


def serve(conf):
    queue = Queue(conf["state_dir"])
    bridge = Bridge(conf, queue)
    wake = threading.Event()

    def worker():
        while True:
            wake.wait(timeout=30)
            wake.clear()
            bridge.run_due()

    threading.Thread(target=worker, daemon=True).start()
    host, port = conf["listen"].rsplit(":", 1)
    server = ThreadingHTTPServer((host, int(port)), make_handler(conf, queue, wake))
    log(f"Brücke lauscht auf {conf['listen']}")
    server.serve_forever()
