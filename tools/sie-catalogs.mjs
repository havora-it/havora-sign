// Deutsche Kataloge von Documenso in Sie-Form (havora-sign, Entscheidung
// Thorsten 2026-12-17: Documenso spricht Empfänger immer mit „Sie“ an).
//
// Läuft im offiziellen Documenso-Image (dort liegen die Kataloge und
// @lingui/message-utils), aufgerufen von tools/build-sie-catalogs:
//   node /sie/sie-catalogs.mjs /sie/de-sie.po /out
//
// Documenso lädt die übersetzten Texte zur Laufzeit aus eigenen
// Katalog-Modulen (export messages = {id: kompilierte Nachricht}), je Sprache
// eine Datei: build/server/hono/packages/lib/translations/de/web.mjs (Mails,
// Jobs), build/server/assets/web-<hash>.js (Seiten auf dem Server) und
// build/client/assets/web-<hash>.js (Browser). Das Programm sucht die
// deutschen (gleicher Inhalt wie die hono-Datei), ersetzt die Einträge aus
// de-sie.po (msgid → ID wie lingui, msgstr kompiliert wie lingui) und
// schreibt ein ES-Modul für alle nach /out/web-de-sie.js plus manifest.json
// mit den Pfaden im Image (der Container bindet die Datei dort nur lesend
// ein). Bricht ab, wenn eine msgid upstream fehlt oder der deutsche Text
// sich geändert hat (Kommentar „#. alt:“): dann de-sie.po nachziehen.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { compileMessage } from '/app/node_modules/@lingui/message-utils/dist/compileMessage.mjs';
import { generateMessageId } from '/app/node_modules/@lingui/message-utils/dist/generateMessageId.mjs';

const [poPath, outDir] = process.argv.slice(2);
const BUILD = '/app/apps/remix/build';
const HONO = `${BUILD}/server/hono/packages/lib/translations/de/web.mjs`;

function unquote(s) {
  return JSON.parse(s);
}

// .po lesen: msgctxt, msgid, msgstr, Kommentar „#. alt: …“ (bisheriger Text)
function parsePo(text) {
  const entries = [];
  let cur = {}; let field = null;
  const flush = () => { if (cur.msgid) entries.push(cur); cur = {}; field = null; };
  for (const line of text.split('\n')) {
    if (!line.trim()) { flush(); continue; }
    if (line.startsWith('#. alt: ')) { cur.alt = unquote(line.slice(8)); continue; }
    if (line.startsWith('#')) continue;
    const m = line.match(/^(msgctxt|msgid|msgstr)\s+(".*")$/);
    if (m) { field = m[1]; cur[field] = unquote(m[2]); } else if (line.startsWith('"')) cur[field] += unquote(line);
  }
  flush();
  return entries.filter((e) => e.msgid && e.msgstr);
}

const load = async (file) => (await import(pathToFileURL(file).href)).messages;
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

const de = await load(HONO);
const found = { hono: [HONO.slice(1)], server: [], client: [] };
for (const kind of ['server', 'client']) {
  const dir = `${BUILD}/${kind}/assets`;
  for (const name of readdirSync(dir).filter((n) => /^web-[\w-]+\.js$/.test(n)).sort()) {
    let messages;
    try { messages = await load(`${dir}/${name}`); } catch { continue; }
    if (messages && same(messages, de)) found[kind].push(`${dir}/${name}`.slice(1));
  }
  if (!found[kind].length) throw new Error(`kein deutscher Katalog unter ${dir}`);
}

const po = readFileSync(poPath, 'utf-8');
const patched = { ...de };
const problems = [];
for (const e of parsePo(po)) {
  const id = generateMessageId(e.msgid, e.msgctxt);
  if (!(id in de)) { problems.push(`fehlt upstream: ${JSON.stringify(e.msgid)}`); continue; }
  if (e.alt != null && !same(compileMessage(e.alt), de[id])) {
    problems.push(`deutscher Text upstream geändert: ${JSON.stringify(e.msgid)}`);
    continue;
  }
  patched[id] = compileMessage(e.msgstr);
}
if (problems.length) {
  console.error(problems.join('\n'));
  process.exit(1);
}

// Einheitliches ES-Modul für alle drei Arten (export messages)
const code = `/* havora-sign: Documenso de in Sie-Form (i18n/de-sie.po) */const messages=JSON.parse(${JSON.stringify(JSON.stringify(patched))});export{messages};\n`;
const files = { 'web-de-sie.js': Object.values(found).flat() };
writeFileSync(`${outDir}/web-de-sie.js`, code);
const sha = (t) => createHash('sha256').update(t).digest('hex');
writeFileSync(`${outDir}/manifest.json`, JSON.stringify({
  po_sha256: sha(po), catalog_sha256: sha(code), changed: parsePo(po).length, files,
}, null, 2) + '\n');
console.log(`${parsePo(po).length} Texte ersetzt; ${Object.values(files).flat().length} Kataloge`);
