import { NextResponse } from "next/server";
import { getServerSession } from "next-auth";
export async function GET() {
  const session = await getServerSession();
  if (!session || session.user.role !== "ADMIN") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }
  return NextResponse.json({ ok: true });
}
