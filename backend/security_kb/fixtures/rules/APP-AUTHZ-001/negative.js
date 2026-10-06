// Negative: Server action guarded by auth session check
'use server';

import { auth } from '@/lib/auth';

export async function deleteTenant(tenantId) {
  const session = await auth();
  if (!session || session.user.role !== 'SUPERADMIN') {
    throw new Error('Forbidden');
  }
  await db.tenant.delete({ where: { id: tenantId } });
}
