// Versiegelung überwachen und hängende Umschläge erneut versiegeln lassen
// (havora-sign, bin/setup, Schritt „sealing“).
//
// Läuft wie lib/documenso_setup.mjs im Container havora-sign-documenso über
//   node --input-type=module -e "<dieser Text>"
// (podman exec, Eingabe als JSON auf stdin). Nur lesend, außer dem Anstoßen
// des Jobs internal.seal-document. Letzte Zeile der Ausgabe: JSON.
//
// Hintergrund (havora-ws 13./14.12.2026): Scheitert der Zeitstempeldienst,
// gibt Documenso den Job internal.seal-document nach seinen Wiederholungen
// auf; der Umschlag bleibt PENDING, obwohl alle unterschrieben haben.
// internal.seal-document-sweep greift nur, wenn die letzte Unterschrift
// zwischen 15 min und 6 h zurückliegt. Danach hilft nur „Reseal“ unter Admin.
//
// Eingabe:
//   {"stuck_after_min": 30, "failed_hours": 24,
//    "reseal": true|false, "blocked": [Umschlag-IDs, die gerade nicht
//    dran sind (Backoff in bin/setup)]}
//
// Ausgabe:
//   {"stuck": [{"id", "document_id", "title", "since"}],
//    "failed_jobs": n (FAILED in failed_hours, Dokument noch nicht fertig),
//    "failed_jobs_resolved": n (FAILED in failed_hours, inzwischen fertig),
//    "triggered": [Umschlag-IDs], "running": [Umschlag-IDs mit laufendem
//    Job], "errors": [Text]}
//
// Erneut versiegeln geht denselben Weg wie der Knopf „Reseal“ im
// Admin-Bereich (trpc admin.document.reseal): jobs.triggerJob mit
// internal.seal-document und isResealing false (Umschlag ist noch nicht
// fertig). Kein Statuswechsel per SQL.

import { readFileSync } from 'node:fs';

// HAVORA_DOCUMENSO_BASE nur für Tests (Ersatzmodule statt des Images)
const BASE = process.env.HAVORA_DOCUMENSO_BASE || '/app/apps/remix/build/server/hono/packages';
const { prisma } = await import(`${BASE}/prisma/index.js`);
const spec = JSON.parse(readFileSync(0, 'utf-8'));
const now = process.env.HAVORA_NOW ? new Date(process.env.HAVORA_NOW) : new Date();
const stuckAfter = (spec.stuck_after_min ?? 30) * 60_000;
const failedSince = new Date(now.getTime() - (spec.failed_hours ?? 24) * 3_600_000);
const blocked = new Set(spec.blocked || []);
const result = { stuck: [], failed_jobs: 0, failed_jobs_resolved: 0, triggered: [], running: [], errors: [] };
const SEAL = 'internal.seal-document';
const time = v => (v ? new Date(v).getTime() : 0);
const documentId = secondaryId => {
  const m = /^document_(\d+)$/.exec(secondaryId || '');
  return m ? Number(m[1]) : null;
};

// 1. Umschläge, die versiegelt sein müssten: PENDING, alle Unterzeichner
// (ohne CC) SIGNED oder einer REJECTED (Ablehnung versiegelt ebenfalls),
// letzte Unterschrift älter als stuck_after_min
const pending = await prisma.envelope.findMany({
  where: { status: 'PENDING', type: 'DOCUMENT', deletedAt: null },
  select: { id: true, secondaryId: true, title: true,
    recipients: { select: { role: true, signingStatus: true, signedAt: true } } },
});
const ready = [];
for (const env of pending) {
  const rcpts = (env.recipients || []).filter(r => r.role !== 'CC');
  if (rcpts.length === 0) continue;
  const rejected = rcpts.some(r => r.signingStatus === 'REJECTED');
  if (!rejected && !rcpts.every(r => r.signingStatus === 'SIGNED')) continue;
  const last = Math.max(...rcpts.map(r => time(r.signedAt)));
  if (now.getTime() - last < stuckAfter) continue;
  ready.push(env);
  result.stuck.push({ id: env.id, document_id: documentId(env.secondaryId), title: env.title,
    since: last ? new Date(last).toISOString() : null });
}

// 2. Jobs internal.seal-document: gescheiterte (FAILED) im Zeitraum und
// laufende (PENDING/PROCESSING, in den letzten 30 min angefasst)
const jobs = await prisma.backgroundJob.findMany({ where: { jobId: SEAL },
  select: { status: true, payload: true, updatedAt: true } });
const docStatus = new Map();
const statusOf = async id => {
  if (!docStatus.has(id)) {
    const env = await prisma.envelope.findFirst({ where: { secondaryId: `document_${id}` },
      select: { status: true, deletedAt: true } });
    docStatus.set(id, env && !env.deletedAt ? env.status : null);
  }
  return docStatus.get(id);
};
const busy = new Set();
for (const job of jobs) {
  const id = job.payload && job.payload.documentId;
  if (job.status === 'FAILED' && time(job.updatedAt) >= failedSince.getTime()) {
    const status = await statusOf(id);
    if (status === 'PENDING') result.failed_jobs += 1;
    else result.failed_jobs_resolved += 1;
  } else if ((job.status === 'PENDING' || job.status === 'PROCESSING') &&
             now.getTime() - time(job.updatedAt) < 30 * 60_000) {
    busy.add(id);
  }
}

// 3. Erneut versiegeln (wie „Reseal“), außer Backoff oder laufender Job
if (spec.reseal) {
  let client = null;
  for (const env of ready) {
    const id = documentId(env.secondaryId);
    if (id === null || blocked.has(env.id)) continue;
    if (busy.has(id)) {
      result.running.push(env.id);
      continue;
    }
    try {
      client ??= (await import(`${BASE}/lib/jobs/client.js`)).jobs;
      await client.triggerJob({ name: SEAL, payload: { documentId: id, isResealing: false } });
      result.triggered.push(env.id);
    } catch (e) {
      result.errors.push(`${env.id}: ${String(e && e.message ? e.message : e).slice(0, 200)}`);
    }
  }
  // Der lokale Job-Client schickt den Auftrag per HTTP an Documenso selbst
  // und wartet darauf nur 150 ms: kurz warten, bevor der Prozess endet
  const wait = Number(process.env.HAVORA_SEAL_WAIT_MS ?? 3000);
  if (result.triggered.length && wait > 0) await new Promise(r => setTimeout(r, wait));
}

await prisma.$disconnect();
console.log(JSON.stringify(result));
process.exit(0);
