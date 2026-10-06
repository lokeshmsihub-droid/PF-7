// Positive: Server action without session check
'use server';

export async function deleteTenant(tenantId) {
  // Directly performs high privileged operation without verifying auth
  await db.tenant.delete({ where: { id: tenantId } });
}
