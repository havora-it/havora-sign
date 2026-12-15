// Ersatz für den Job-Client von Documenso (lib/documenso_seal.mjs): merkt
// sich die angestoßenen Jobs in der Tabelle triggered der Ersatz-Datenbank.
import { db } from '../../prisma/index.js';

export const jobs = {
  triggerJob: async options => {
    if (process.env.HAVORA_FAKE_TRIGGER_FAIL) throw new Error('Test: Auftrag abgelehnt');
    (db.triggered ??= []).push(options);
  },
};
