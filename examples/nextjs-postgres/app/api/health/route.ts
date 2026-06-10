import { NextResponse } from "next/server";

// Anonymous liveness probe — intentionally unauthenticated.
export async function GET() {
  return NextResponse.json({ status: "ok" });
}
