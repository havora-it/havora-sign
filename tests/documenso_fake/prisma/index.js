// Ersatz für das Prisma-Modul von Documenso in den Unit-Tests von
// lib/documenso_setup.mjs: Tabellen im Speicher aus der JSON-Datei
// HAVORA_FAKE_DB, $disconnect schreibt sie zurück. Kann nur, was das
// Skript braucht (where mit Gleichheit und NOT, Relationen fest verdrahtet).
import { readFileSync, writeFileSync } from 'node:fs';

const FILE = process.env.HAVORA_FAKE_DB;
export const db = JSON.parse(readFileSync(FILE, 'utf-8'));

const match = (row, where = {}) => Object.entries(where).every(([k, v]) =>
  k === 'NOT' ? !match(row, v) : row[k] === v);

// Relationen wie include/select im Skript
const relations = {
  organisation: row => ({ ...row, groups: db.organisationGroup.filter(g => g.organisationId === row.id) }),
  envelope: row => ({ ...row, recipients: (db.recipient || []).filter(r => r.envelopeId === row.id) }),
  organisationMember: row => ({ ...row,
    organisationGroupMembers: db.organisationGroupMember.filter(gm => gm.organisationMemberId === row.id) }),
};

function model(name) {
  const rows = () => (db[name] ??= []);
  const out = row => (row && relations[name] ? relations[name](row) : row) ?? null;
  return {
    findUnique: async ({ where }) => out(rows().find(r => match(r, where))),
    findFirst: async ({ where }) => out(rows().find(r => match(r, where))),
    findMany: async ({ where } = {}) => rows().filter(r => match(r, where)).map(out),
    create: async ({ data }) => {
      const row = { id: `${name}_${rows().length + 1}`, ...data };
      rows().push(row);
      return row;
    },
    update: async ({ where, data }) => {
      const row = rows().find(r => match(r, where));
      if (!row) throw new Error(`${name}: nicht gefunden`);
      Object.assign(row, data);
      return row;
    },
    delete: async ({ where }) => {
      const i = rows().findIndex(r => match(r, where));
      if (i < 0) throw new Error(`${name}: nicht gefunden`);
      return rows().splice(i, 1)[0];
    },
    deleteMany: async ({ where }) => {
      const keep = rows().filter(r => !match(r, where));
      const count = rows().length - keep.length;
      db[name] = keep;
      return { count };
    },
  };
}

export const prisma = new Proxy({
  $transaction: async ops => Promise.all(ops),
  $disconnect: async () => writeFileSync(FILE, JSON.stringify(db, null, 2)),
}, { get: (t, k) => (k in t ? t[k] : (t[k] = model(k))) });
