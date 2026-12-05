// Ersatz: wie addUserToOrganisation von Documenso 2.21 (interne Gruppe zur Rolle)
import { prisma } from '../../../prisma/index.js';

export async function addUserToOrganisation({ userId, organisationId, organisationGroups, organisationMemberRole }) {
  const group = organisationGroups.find(g => g.type === 'INTERNAL_ORGANISATION' &&
    g.organisationRole === organisationMemberRole);
  if (!group) throw new Error('Organisation group not found');
  const member = await prisma.organisationMember.create({ data: { userId, organisationId } });
  await prisma.organisationGroupMember.create({ data: { organisationMemberId: member.id, groupId: group.id } });
}
