// Semantic Test Fixture: Next.js App Router -> Service -> Sink
// Demonstrates modern Next.js route handler receiving JSON payload and propagating to service sink

import { NextRequest, NextResponse } from 'next/server';
import { prisma } from '@/lib/db';

async function queryTenantData(tenantName: string) {
  // SINK: SNK-SQL-RAW via Prisma
  return prisma.$queryRawUnsafe(`SELECT * FROM tenants WHERE name = '${tenantName}'`);
}

export async function POST(request: NextRequest) {
  // SOURCE: Next.js App Router Request JSON
  const data = await request.json();
  const name = data.name;

  const result = await queryTenantData(name);
  return NextResponse.json(result);
}
