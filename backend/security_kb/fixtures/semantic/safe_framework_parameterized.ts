// Semantic Test Fixture: Safe Framework Case (MUST NOT Trigger Finding)
// Demonstrates tagged template literal prisma.$queryRaw which acts as an implicit parameterized sanitizer

import { NextRequest, NextResponse } from 'next/server';
import { prisma } from '@/lib/db';

export async function POST(request: NextRequest) {
  const data = await request.json();
  const name = data.name;

  // SAN-SQL-PARAM: Tagged template automatically binds 'name' as parameter $1
  const result = await prisma.$queryRaw`SELECT * FROM tenants WHERE name = ${name}`;
  return NextResponse.json(result);
}
