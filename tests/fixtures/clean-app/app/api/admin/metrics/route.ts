import { NextResponse } from "next/server";
import { getAdminUserId } from "@/lib/admin-auth";

export async function GET() {
  if (!(await getAdminUserId())) {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }
  return NextResponse.json({ ok: true });
}
