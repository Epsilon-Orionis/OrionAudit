import { NextResponse } from "next/server";
export async function POST(req: Request) {
  const allowed = await checkRateLimit(req);
  if (!allowed) return NextResponse.json({ error: "Too many requests" }, { status: 429 });
  return NextResponse.json({ ok: true });
}
