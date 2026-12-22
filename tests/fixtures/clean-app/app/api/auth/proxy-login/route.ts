import { NextResponse } from "next/server";

export async function POST(request: Request) {
  const payload = await request.text();
  const upstream = await fetch("https://backend.internal/api/auth/login", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: payload,
  });
  return NextResponse.json(await upstream.json(), { status: upstream.status });
}
