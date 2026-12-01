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
//    "api_token_hash" (SHA-512 hex),
//    "webhook_url", "webhook_secret", "timezone", "hide_footer",
//    "company_details"}
//
// Ablauf:
// - Dienstkonto service_email (ohne Passwort, Anmeldung per Passwort ist
//   ohnehin aus) besitzt die gemeinsame Organisation org_url mit dem Team
//   team_url. Konten aus der SSO-Anmeldung nimmt der Abgleich als MEMBER in
//   die Organisation auf (Team-Mitglied über die internen Gruppen), damit
//   ihre Verträge den Webhook der Brücke auslösen.
// - Claim der Organisation: keine Grenzen für Teams und Mitglieder,
//   Erinnerungen an; Branding-Flags nur mit hide_footer.
// - Einstellungen: Deutsch, Zeitzone, TT.MM.JJJJ, Prüfprotokoll ins PDF
//   (Entscheidung E8) und Unterzeichnungszertifikat.
// - API-Token der Brücke (nur der Hash, wie createApiToken) und Webhook mit
//   Secret (Klartext, Documenso sendet es im Header).
import { readFileSync } from 'node:fs';

const BASE = '/app/apps/remix/build/server/hono/packages';
const { prisma } = await import(`${BASE}/prisma/index.js`);
const { createOrganisation } = await import(`${BASE}/lib/server-only/organisation/create-organisation.js`);
const { createTeam } = await import(`${BASE}/lib/server-only/team/create-team.js`);
const { addUserToOrganisation } = await import(`${BASE}/lib/server-only/organisation/accept-organisation-invitation.js`);
const { getSubscriptionClaim } = await import(`${BASE}/lib/server-only/subscription/get-subscription-claim.js`);

const spec = JSON.parse(readFileSync(0, 'utf-8'));
const result = { members_added: [], admins_set: [], changed: [] };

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
if (team.organisationId !== org.id) {
  throw new Error(`Team ${spec.team_url} gehört nicht zur Organisation ${spec.org_url}`);
}

// 3. Claim (Grenzen, Flags)
const claim = await prisma.organisationClaim.findUnique({ where: { id: org.organisationClaimId } });
const flags = { ...(claim.flags || {}), signingReminders: true,
  allowCustomBranding: !!spec.hide_footer, hidePoweredBy: !!spec.hide_footer };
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
  brandingEnabled: !!spec.hide_footer,
  brandingCompanyDetails: spec.hide_footer ? spec.company_details : '',
};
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
const members = new Set((await prisma.organisationMember.findMany({ where: { organisationId: org.id },
  select: { userId: true } })).map(m => m.userId));
for (const user of users) {
  // Interne Konten von Documenso (gelöschte Konten, Dienstkonto, Altlasten)
  if (['deleted-account@', 'serviceaccount@', 'legacy-'].some(p => user.email.startsWith(p))) continue;
  if (!members.has(user.id)) {
    await addUserToOrganisation({ userId: user.id, organisationId: org.id, organisationGroups: org.groups,
      organisationMemberRole: 'MEMBER', bypassEmail: true });
    result.members_added.push(user.id);
  }
  // Instanz-Admins: genau die Liste aus bin/setup (AD-Gruppen und feste
  // Liste); null, wenn das AD nicht lesbar war
  if (admins === null) continue;
  const admin = admins.includes(user.email.toLowerCase());
  const hasAdmin = user.roles.includes('ADMIN');
  if (admin !== hasAdmin) {
    const roles = admin ? [...user.roles, 'ADMIN'] : user.roles.filter(r => r !== 'ADMIN');
    await prisma.user.update({ where: { id: user.id }, data: { roles } });
    result.admins_set.push(user.id);
  }
}

// 6. API-Token der Brücke (Name fest, Hash abgleichen)
const tokenName = 'havora-sign-bridge';
const token = await prisma.apiToken.findFirst({ where: { teamId: team.id, name: tokenName } });
if (!token) {
  await prisma.apiToken.create({ data: { name: tokenName, token: spec.api_token_hash, algorithm: 'SHA512',
    expires: null, userId: service.id, teamId: team.id } });
  result.changed.push('api_token');
} else if (token.token !== spec.api_token_hash) {
  await prisma.apiToken.update({ where: { id: token.id }, data: { token: spec.api_token_hash, expires: null } });
  result.changed.push('api_token');
}
await prisma.apiToken.deleteMany({ where: { teamId: team.id, name: tokenName, NOT: { token: spec.api_token_hash } } });

// 7. Webhook an die Brücke
const hooks = await prisma.webhook.findMany({ where: { teamId: team.id, webhookUrl: spec.webhook_url } });
if (hooks.length === 0) {
  await prisma.webhook.create({ data: { webhookUrl: spec.webhook_url, eventTriggers: EVENTS,
    secret: spec.webhook_secret, enabled: true, userId: service.id, teamId: team.id } });
  result.changed.push('webhook');
} else {
  const [hook, ...extra] = hooks;
  if (hook.secret !== spec.webhook_secret || !hook.enabled ||
      [...hook.eventTriggers].sort().join() !== [...EVENTS].sort().join()) {
    await prisma.webhook.update({ where: { id: hook.id },
      data: { secret: spec.webhook_secret, enabled: true, eventTriggers: EVENTS } });
    result.changed.push('webhook');
  }
  for (const e of extra) await prisma.webhook.delete({ where: { id: e.id } });
}

result.organisation = org.id;
result.team = team.id;
result.team_url = team.url;
result.members = users.length;
await prisma.$disconnect();
console.log(JSON.stringify(result));
process.exit(0);
