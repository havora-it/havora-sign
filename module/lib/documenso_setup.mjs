// Gemeinsame Organisation, Team, API-Token, Webhook und Einstellungen in
// Documenso einrichten (havora-sign, bin/setup).
//
// Läuft im Container havora-sign-documenso über
//   node --input-type=module -e "<dieser Text>"
// (podman exec, Eingabe als JSON auf stdin) und nutzt die Server-Funktionen
// des unveränderten Images (build/server/hono/...), also dieselben Wege wie
// die Oberfläche. Idempotent. Letzte Zeile der Ausgabe: JSON mit dem
// Ergebnis, ohne Secrets.
//
// Eingabe:
//   {"service_email", "organisation_name", "team_name", "team_url",
//    "org_url", "admins": [mail] oder null (Rollen nicht anfassen),
//    "api_token" (Token der Brücke aus bridge.json, in Documenso nur als
//    SHA-512; weitere Teams mit abgeleitetem Token, siehe Abschnitt 6),
//    "webhook_url", "webhook_secret", "timezone", "branding" (Standard
//    true), "hide_footer", "company_details", "website_url",
//    "email_subject", "email_message" (null: nicht anfassen, "": Standard von
//    Documenso), "previous_subject", "previous_message" (zuletzt gesetzt)}
//
// Ablauf:
// - Dienstkonto service_email (ohne Passwort, Anmeldung per Passwort ist
//   ohnehin aus) besitzt die gemeinsame Organisation org_url mit dem Team
//   team_url. Konten aus der SSO-Anmeldung nimmt der Abgleich als MEMBER in
//   die Organisation auf (Team-Mitglied über die internen Gruppen), damit
//   ihre Verträge den Webhook der Brücke auslösen.
// - admins (Instanz-Admins) sind zugleich ADMIN der Organisation: Mitglied
//   der internen ADMIN-Gruppe statt der MEMBER-Gruppe, damit sie Teams mit
//   eigenen API-Tokens und Webhooks anlegen können. Wer nicht mehr in der
//   Liste steht, verliert beides (zurück nach MEMBER; MANAGER von Hand
//   bleibt). Der Inhaber der Organisation bleibt immer ADMIN.
// - Claim der Organisation: keine Grenzen für Teams und Mitglieder,
//   Erinnerungen an, eigenes Branding erlaubt, hidePoweredBy nach
//   hide_footer.
// - Branding (branding): Firmenangaben und Website der Antwortdatei in den
//   Einstellungen der gemeinsamen Organisation statt der Fußzeile
//   „Documenso, Inc., San Francisco“; ihre Teams erben (ein Team mit
//   Branding „aus“ erbt wieder). Weitere Organisationen aktiver Nutzer
//   (persönliche) bekommen dasselbe, solange ihr Branding aus ist; Logo
//   und Farben bleiben unangetastet.
// - Name des Teams team_url = team_name (Firma): Documenso setzt ihn in
//   Betreff und Text der Signiermail ein.
// - Standardbetreff und -text in Sie-Form: Documenso kennt keinen Standard
//   je Organisation oder Team, nur DocumentMeta je Umschlag; Dokumente aus
//   einer Vorlage übernehmen deren Betreff und Text. Deshalb:
//   a) Trigger havora_email_defaults auf "DocumentMeta" (BEFORE INSERT):
//      Jeder neue Umschlag und jede neue Vorlage ohne Betreff bzw. Text
//      bekommt den Standard aus der Tabelle havora_email_defaults (UI, API,
//      aus Vorlage). Ein leerer Standard lässt das Feld leer (Text von
//      Documenso). Kein Eingriff in den Code von Documenso.
//   b) Bestehende Vorlagen und Entwürfe (DRAFT) der abgedeckten Teams
//      bekommen email_subject bzw. email_message, wenn ihr Feld leer ist oder
//      noch den zuletzt gesetzten Standard trägt. Eigene Betreffe bleiben.
// - Einstellungen: Deutsch, Zeitzone, TT.MM.JJJJ, Prüfprotokoll ins PDF
//   (Entscheidung E8) und Unterzeichnungszertifikat.
// - API-Token der Brücke (nur der Hash, wie createApiToken) und Webhook mit
//   Secret (Klartext, Documenso sendet es im Header) in jedem Team aller
//   Organisationen aktiver Nutzer; Ergebnis teams: Liste für die Brücke
//   (bridge-teams.json).
import { createHash, createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';

// HAVORA_DOCUMENSO_BASE nur für Tests (Ersatzmodule statt des Images)
const BASE = process.env.HAVORA_DOCUMENSO_BASE || '/app/apps/remix/build/server/hono/packages';
const { prisma } = await import(`${BASE}/prisma/index.js`);
const { createOrganisation } = await import(`${BASE}/lib/server-only/organisation/create-organisation.js`);
const { createTeam } = await import(`${BASE}/lib/server-only/team/create-team.js`);
const { addUserToOrganisation } = await import(`${BASE}/lib/server-only/organisation/accept-organisation-invitation.js`);
const { getSubscriptionClaim } = await import(`${BASE}/lib/server-only/subscription/get-subscription-claim.js`);
const { generateDatabaseId } = await import(`${BASE}/lib/universal/id.js`);

const spec = JSON.parse(readFileSync(0, 'utf-8'));
const result = { members_added: [], admins_set: [], org_admins_set: [], org_admins_removed: [], changed: [] };

// Interne Konten von Documenso (gelöschte Konten, Dienstkonto, Altlasten)
const INTERNAL = ['deleted-account@', 'serviceaccount@', 'legacy-'];
const EVENTS = ['DOCUMENT_SENT', 'DOCUMENT_SIGNED', 'DOCUMENT_COMPLETED', 'DOCUMENT_REJECTED',
  'DOCUMENT_CANCELLED', 'RECIPIENT_EXPIRED'];

// 1. Dienstkonto
let service = await prisma.user.findUnique({ where: { email: spec.service_email } });
if (!service) {
  service = await prisma.user.create({
    data: { email: spec.service_email, name: 'Havora Sign', emailVerified: new Date(), source: 'havora' },
  });
  result.changed.push('service_user');
}
if (service.disabled) {
  await prisma.user.update({ where: { id: service.id }, data: { disabled: false } });
}

// 2. Organisation und Team
let org = await prisma.organisation.findUnique({ where: { url: spec.org_url }, include: { groups: true } });
if (!org) {
  const claim = await getSubscriptionClaim('free');
  await createOrganisation({ name: spec.organisation_name, url: spec.org_url, type: 'ORGANISATION',
    userId: service.id, claim });
  org = await prisma.organisation.findUnique({ where: { url: spec.org_url }, include: { groups: true } });
  result.changed.push('organisation');
} else if (org.name !== spec.organisation_name) {
  await prisma.organisation.update({ where: { id: org.id }, data: { name: spec.organisation_name } });
  result.changed.push('organisation_name');
}
let team = await prisma.team.findUnique({ where: { url: spec.team_url } });
if (!team) {
  await createTeam({ userId: service.id, teamName: spec.team_name, teamUrl: spec.team_url,
    organisationId: org.id, inheritMembers: true });
  team = await prisma.team.findUnique({ where: { url: spec.team_url } });
  result.changed.push('team');
}
if (team.name !== spec.team_name && spec.team_name) {
  await prisma.team.update({ where: { id: team.id }, data: { name: spec.team_name } });
  team = { ...team, name: spec.team_name };
  result.changed.push('team_name');
}
if (team.organisationId !== org.id) {
  throw new Error(`Team ${spec.team_url} gehört nicht zur Organisation ${spec.org_url}`);
}

// 3. Claim (Grenzen, Flags)
const claim = await prisma.organisationClaim.findUnique({ where: { id: org.organisationClaimId } });
const branding = spec.branding !== false;
const flagsFor = current => ({ ...(current || {}),
  ...(branding ? { allowCustomBranding: true, hidePoweredBy: !!spec.hide_footer } : {}) });
const flags = { ...flagsFor(claim.flags), signingReminders: true };
if (claim.teamCount !== 0 || claim.memberCount !== 0 || JSON.stringify(flags) !== JSON.stringify(claim.flags)) {
  await prisma.organisationClaim.update({ where: { id: claim.id },
    data: { teamCount: 0, memberCount: 0, flags } });
  result.changed.push('claim');
}

// 4. Einstellungen der Organisation
const settings = {
  documentLanguage: 'de',
  documentTimezone: spec.timezone,
  documentDateFormat: 'dd.MM.yyyy',
  includeAuditLog: true,
  includeSigningCertificate: true,
  includeSenderDetails: true,
};
const brand = { brandingEnabled: true, brandingCompanyDetails: spec.company_details || spec.organisation_name,
  brandingUrl: spec.website_url || '' };
if (branding) Object.assign(settings, brand);
const current = await prisma.organisationGlobalSettings.findUnique({ where: { id: org.organisationGlobalSettingsId } });
if (Object.entries(settings).some(([k, v]) => current[k] !== v)) {
  await prisma.organisationGlobalSettings.update({ where: { id: current.id }, data: settings });
  result.changed.push('settings');
}

// 5. Mitglieder: jedes Konto aus der SSO-Anmeldung (die Gruppe in
// sign.access regelt den Zugang bei Authelia)
const users = await prisma.user.findMany({ where: { disabled: false, NOT: { id: service.id } },
  select: { id: true, email: true, roles: true } });
const admins = Array.isArray(spec.admins) ? spec.admins.map(a => a.toLowerCase()) : null;
// Rollen in der Organisation laufen in Documenso nur über die internen
// Gruppen (INTERNAL_ORGANISATION, je Rolle eine): Ein Mitglied steht in
// genau einer davon, die Oberfläche wechselt die Rolle durch Austausch der
// Gruppenmitgliedschaft (update-organisation-member-role).
const internal = Object.fromEntries(org.groups.filter(g => g.type === 'INTERNAL_ORGANISATION')
  .map(g => [g.organisationRole, g]));
const internalIds = new Set(Object.values(internal).map(g => g.id));
const memberRows = await prisma.organisationMember.findMany({ where: { organisationId: org.id },
  select: { id: true, userId: true, organisationGroupMembers: { select: { id: true, groupId: true } } } });
const members = new Map(memberRows.map(m => [m.userId, m]));

// Rolle in der Organisation über die internen Gruppen setzen: ADMIN für
// die Admins, sonst höchstens die ADMIN-Gruppe verlassen (MANAGER und
// MEMBER bleiben, wie sie sind; ohne interne Gruppe danach MEMBER).
async function syncOrganisationRole(member, admin) {
  const inInternal = member.organisationGroupMembers.filter(gm => internalIds.has(gm.groupId));
  const adminGroup = internal.ADMIN, memberGroup = internal.MEMBER;
  if (!adminGroup || !memberGroup) throw new Error(`Interne Gruppen der Organisation ${spec.org_url} fehlen`);
  const isAdmin = inInternal.some(gm => gm.groupId === adminGroup.id);
  if (admin) {
    const drop = inInternal.filter(gm => gm.groupId !== adminGroup.id);
    if (isAdmin && drop.length === 0) return false;
    await prisma.$transaction([
      ...drop.map(gm => prisma.organisationGroupMember.delete({ where: { id: gm.id } })),
      ...(isAdmin ? [] : [prisma.organisationGroupMember.create({ data: { id: generateDatabaseId('group_member'),
        organisationMemberId: member.id, groupId: adminGroup.id } })]),
    ]);
    return true;
  }
  if (!isAdmin) return false;
  const rest = inInternal.filter(gm => gm.groupId !== adminGroup.id);
  await prisma.$transaction([
    prisma.organisationGroupMember.deleteMany({ where: { organisationMemberId: member.id, groupId: adminGroup.id } }),
    ...(rest.length ? [] : [prisma.organisationGroupMember.create({ data: { id: generateDatabaseId('group_member'),
      organisationMemberId: member.id, groupId: memberGroup.id } })]),
  ]);
  return true;
}

for (const user of users) {
  // Interne Konten von Documenso (gelöschte Konten, Dienstkonto, Altlasten)
  if (INTERNAL.some(p => user.email.startsWith(p))) continue;
  const admin = admins !== null && admins.includes(user.email.toLowerCase());
  if (!members.has(user.id)) {
    await addUserToOrganisation({ userId: user.id, organisationId: org.id, organisationGroups: org.groups,
      organisationMemberRole: admin ? 'ADMIN' : 'MEMBER', bypassEmail: true });
    result.members_added.push(user.id);
    if (admin) result.org_admins_set.push(user.id);
  }
  // Instanz-Admins und ADMIN der gemeinsamen Organisation: genau die Liste
  // aus bin/setup (AD-Gruppen admin_groups und feste Liste admins); null,
  // wenn das AD nicht lesbar war (dann nichts anfassen)
  if (admins === null) continue;
  const hasAdmin = user.roles.includes('ADMIN');
  if (admin !== hasAdmin) {
    const roles = admin ? [...user.roles, 'ADMIN'] : user.roles.filter(r => r !== 'ADMIN');
    await prisma.user.update({ where: { id: user.id }, data: { roles } });
    result.admins_set.push(user.id);
  }
  // Inhaber der Organisation (Dienstkonto bzw. nach Übertragung) bleibt
  // immer ADMIN: Documenso verlangt das, der Abgleich fasst ihn nie an
  const member = members.get(user.id);
  if (!member || user.id === org.ownerUserId) continue;
  if (await syncOrganisationRole(member, admin)) {
    (admin ? result.org_admins_set : result.org_admins_removed).push(user.id);
  }
}

// 6. API-Token und Webhook der Brücke in jedem Team. Ein Token gilt in
// Documenso nur für sein Team, Webhooks hängen am Team: Abgedeckt sind alle
// Teams der gemeinsamen Organisation (auch später in der Oberfläche
// angelegte) und die Teams der übrigen Organisationen aktiver Nutzer
// (persönliches Team), nicht die internen Konten. Token und Webhook gehören
// dem Inhaber der Organisation (Mitglied jedes Teams, sonst lehnt die API
// ab). Eigene Webhooks der Nutzer (andere URL) bleiben unangetastet.
const tokenName = 'havora-sign-bridge';
const sha512 = text => createHash('sha512').update(text).digest('hex');
// Wie team_token in lib/sign_bridge.py: Token sind in Documenso eindeutig
const teamToken = id => 'api_' + createHmac('sha256', spec.api_token).update(`havora-sign-team:${id}`).digest('hex');
const everyone = new Map((await prisma.user.findMany({ select: { id: true, email: true, disabled: true } }))
  .map(u => [u.id, u]));
const covered = [];
for (const o of await prisma.organisation.findMany({ select: { id: true, url: true, type: true, ownerUserId: true } })) {
  const own = everyone.get(o.ownerUserId);
  if (!own || own.disabled || INTERNAL.some(p => own.email.startsWith(p))) continue;
  for (const t of await prisma.team.findMany({ where: { organisationId: o.id } })) {
    covered.push({ team: t, org: o, ownerId: own.id, main: t.id === team.id });
  }
}
covered.sort((a, b) => (b.main - a.main) || (a.team.id > b.team.id ? 1 : -1));
result.teams = [];
const done = new Set();
for (const { team: t, org: o, ownerId, main } of covered) {
  const tag = main ? '' : `:${t.url}`;
  const hash = sha512(main ? spec.api_token : teamToken(t.id));
  const token = await prisma.apiToken.findFirst({ where: { teamId: t.id, name: tokenName } });
  if (!token) {
    await prisma.apiToken.create({ data: { name: tokenName, token: hash, algorithm: 'SHA512',
      expires: null, userId: ownerId, teamId: t.id } });
    result.changed.push(`api_token${tag}`);
  } else if (token.token !== hash || token.userId !== ownerId || token.expires) {
    await prisma.apiToken.update({ where: { id: token.id }, data: { token: hash, expires: null, userId: ownerId } });
    result.changed.push(`api_token${tag}`);
  }
  await prisma.apiToken.deleteMany({ where: { teamId: t.id, name: tokenName, NOT: { token: hash } } });

  const hooks = await prisma.webhook.findMany({ where: { teamId: t.id, webhookUrl: spec.webhook_url } });
  if (hooks.length === 0) {
    await prisma.webhook.create({ data: { webhookUrl: spec.webhook_url, eventTriggers: EVENTS,
      secret: spec.webhook_secret, enabled: true, userId: ownerId, teamId: t.id } });
    result.changed.push(`webhook${tag}`);
  } else {
    const [hook, ...extra] = hooks;
    if (hook.secret !== spec.webhook_secret || !hook.enabled ||
        [...hook.eventTriggers].sort().join() !== [...EVENTS].sort().join()) {
      await prisma.webhook.update({ where: { id: hook.id },
        data: { secret: spec.webhook_secret, enabled: true, eventTriggers: EVENTS } });
      result.changed.push(`webhook${tag}`);
    }
    for (const e of extra) await prisma.webhook.delete({ where: { id: e.id } });
  }
  result.teams.push({ id: t.id, url: t.url, name: t.name, organisation: o.url,
    personal: o.type === 'PERSONAL', main });
}

// 7. Branding der Teams und weiterer Organisationen (siehe Kopf)
if (branding) {
  for (const { team: t, org: o, main } of covered) {
    if (t.teamGlobalSettingsId && t.organisationId === org.id) {
      const ts = await prisma.teamGlobalSettings.findUnique({ where: { id: t.teamGlobalSettingsId } });
      if (ts && ts.brandingEnabled === false) {
        await prisma.teamGlobalSettings.update({ where: { id: ts.id }, data: { brandingEnabled: null } });
        result.changed.push(`branding_inherit:${t.url}`);
      }
    }
    if (main || o.id === org.id || done.has(o.id)) continue;
    done.add(o.id);
    const full = await prisma.organisation.findUnique({ where: { id: o.id } });
    const os = full?.organisationGlobalSettingsId &&
      await prisma.organisationGlobalSettings.findUnique({ where: { id: full.organisationGlobalSettingsId } });
    if (os && !os.brandingEnabled) {
      await prisma.organisationGlobalSettings.update({ where: { id: os.id }, data: brand });
      result.changed.push(`branding:${o.url}`);
    }
    const oc = full?.organisationClaimId &&
      await prisma.organisationClaim.findUnique({ where: { id: full.organisationClaimId } });
    if (oc && JSON.stringify(flagsFor(oc.flags)) !== JSON.stringify(oc.flags)) {
      await prisma.organisationClaim.update({ where: { id: oc.id }, data: { flags: flagsFor(oc.flags) } });
      result.changed.push(`claim:${o.url}`);
    }
  }
}

// Funktion des Triggers havora_email_defaults (BEFORE INSERT auf
// "DocumentMeta"). Darf das Anlegen eines Dokuments nie verhindern: Fehlt
// nach einem Update von Documenso eine Spalte (subject, message) oder die
// Tabelle havora_email_defaults, tut sie nichts; jeder andere Fehler wird
// als WARNING ins Log von PostgreSQL geschrieben und die Zeile unverändert
// eingefügt. Ob der Trigger greift, prüft emailDefaultsTrigger() mit einer
// Probe (Status in havora status).
const EMAIL_DEFAULTS_FUNCTION = `CREATE OR REPLACE FUNCTION havora_email_defaults_fill() RETURNS trigger
LANGUAGE plpgsql AS $f$
DECLARE
  d text;
  r jsonb;
  subj text;
  msg text;
BEGIN
  BEGIN
    r := to_jsonb(NEW);
    IF NOT (r ? 'subject' AND r ? 'message') THEN RETURN NEW; END IF;
    IF to_regclass('havora_email_defaults') IS NULL THEN RETURN NEW; END IF;
    subj := r->>'subject';
    msg := r->>'message';
    IF coalesce(subj, '') = '' THEN
      SELECT value INTO d FROM havora_email_defaults WHERE key = 'subject';
      IF coalesce(d, '') <> '' THEN subj := d; END IF;
    END IF;
    IF coalesce(msg, '') = '' THEN
      SELECT value INTO d FROM havora_email_defaults WHERE key = 'message';
      IF coalesce(d, '') <> '' THEN msg := d; END IF;
    END IF;
    NEW.subject := subj;
    NEW.message := msg;
  EXCEPTION WHEN OTHERS THEN
    RAISE WARNING 'havora_email_defaults: % (Dokument ohne Standardbetreff angelegt)', SQLERRM;
  END;
  RETURN NEW;
END
$f$`;

// Probe-Kennung für die Prüfung des Triggers (Zeile wird nie festgeschrieben)
class ProbeDone extends Error {
  constructor(row) { super('probe'); this.row = row; }
}

async function emailDefaultsTrigger(wanted) {
  const out = { trigger: false, probe: null, error: null };
  try {
    await prisma.$executeRawUnsafe('CREATE TABLE IF NOT EXISTS havora_email_defaults (key text PRIMARY KEY, value text NOT NULL)');
    const stored = Object.fromEntries((await prisma.$queryRawUnsafe('SELECT key, value FROM havora_email_defaults'))
      .map(r => [r.key, r.value]));
    for (const key of ['subject', 'message']) {
      if (wanted[key] == null || stored[key] === wanted[key]) continue;
      await prisma.$executeRawUnsafe('INSERT INTO havora_email_defaults (key, value) VALUES ($1, $2) '
        + 'ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value', key, wanted[key]);
      stored[key] = wanted[key];
      result.changed.push(`email_default:${key}`);
    }
    await prisma.$executeRawUnsafe(EMAIL_DEFAULTS_FUNCTION);
    const trigger = await prisma.$queryRawUnsafe(
      `SELECT tgenabled FROM pg_trigger WHERE tgname = 'havora_email_defaults' AND tgrelid = '"DocumentMeta"'::regclass`);
    if (!trigger.length) {
      await prisma.$executeRawUnsafe('CREATE TRIGGER havora_email_defaults BEFORE INSERT ON "DocumentMeta" '
        + 'FOR EACH ROW EXECUTE FUNCTION havora_email_defaults_fill()');
      result.changed.push('email_default:trigger');
    } else if (trigger[0].tgenabled === 'D') {
      await prisma.$executeRawUnsafe('ALTER TABLE "DocumentMeta" ENABLE TRIGGER havora_email_defaults');
      result.changed.push('email_default:trigger_enabled');
    }
    out.trigger = true;
    // Probe: eine Zeile ohne Betreff und Text einfügen, Ergebnis lesen,
    // Transaktion zurückrollen. Erwartet: die Standards aus der Tabelle
    const expect = { subject: stored.subject || null, message: stored.message || null };
    if (expect.subject || expect.message) {
      try {
        await prisma.$transaction(async (tx) => {
          const rows = await tx.$queryRawUnsafe(
            `INSERT INTO "DocumentMeta" (id) VALUES ('havora-probe-' || md5(random()::text)) RETURNING subject, message`);
          throw new ProbeDone(rows[0] || {});
        });
      } catch (err) {
        if (!(err instanceof ProbeDone)) throw err;
        const got = { subject: err.row.subject || null, message: err.row.message || null };
        out.probe = got.subject === expect.subject && got.message === expect.message ? 'ok'
          : `greift nicht (Betreff ${JSON.stringify(got.subject)})`;
      }
    } else {
      out.probe = 'leer';
    }
  } catch (err) {
    out.error = String(err?.message || err).split('\n').filter(Boolean).slice(-1)[0]?.slice(0, 300) || 'Fehler';
  }
  return out;
}

// 8. Standardbetreff und -text (siehe Kopf)
const wanted = { subject: spec.email_subject, message: spec.email_message };
const previous = { subject: spec.previous_subject, message: spec.previous_message };
if (wanted.subject != null || wanted.message != null) {
  // a) Tabelle und Trigger für neue Umschläge. Fehler hier halten die
  //    übrige Einrichtung nicht auf (result.email_defaults.error)
  result.email_defaults = await emailDefaultsTrigger(wanted);
  // b) bestehende Vorlagen und Entwürfe
  for (const { team: t } of covered) {
    const envs = await prisma.envelope.findMany({ where: { teamId: t.id, deletedAt: null },
      select: { id: true, type: true, status: true, documentMetaId: true } });
    for (const env of envs) {
      if (!env.documentMetaId || !(env.type === 'TEMPLATE' || env.status === 'DRAFT')) continue;
      const meta = await prisma.documentMeta.findUnique({ where: { id: env.documentMetaId } });
      if (!meta) continue;
      const data = {};
      for (const key of ['subject', 'message']) {
        if (wanted[key] == null) continue;
        const now = meta[key] || '';
        const target = wanted[key] || null;
        if ((now === '' || (previous[key] && now === previous[key])) && (now || null) !== target) data[key] = target;
      }
      if (Object.keys(data).length) {
        await prisma.documentMeta.update({ where: { id: meta.id }, data });
        result.changed.push(`email_defaults:${env.id}`);
      }
    }
  }
}

result.organisation = org.id;
result.team = team.id;
result.team_url = team.url;
result.members = users.length;
await prisma.$disconnect();
console.log(JSON.stringify(result));
process.exit(0);
