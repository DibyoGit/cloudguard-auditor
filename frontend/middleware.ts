import { timingSafeEqual } from "node:crypto";
import { NextResponse, type NextRequest } from "next/server";

// Private staging gate. Both checks are off unless their environment variables are set
// (local development and Docker Compose are unaffected).
//
// ORIGIN_SECRET: every request must carry `x-origin-secret: <value>`. Only the edge proxy
//   (a Cloudflare Transform Rule in front of Cloudflare Access) adds it, so requests sent
//   straight to the platform's own hostname (e.g. *.onrender.com) are refused.
// ALLOWED_HOSTS: comma-separated host names the site may be served under.
//
// /healthz is exempt so the hosting platform's health check works; it returns no data.

const secret = process.env.ORIGIN_SECRET ?? "";
const allowedHosts = (process.env.ALLOWED_HOSTS ?? "")
  .split(",")
  .map((h) => h.trim().toLowerCase())
  .filter(Boolean);

function sameSecret(value: string | null): boolean {
  if (!value) return false;
  const a = Buffer.from(value);
  const b = Buffer.from(secret);
  return a.length === b.length && timingSafeEqual(a, b);
}

export function middleware(req: NextRequest) {
  if (req.nextUrl.pathname === "/healthz") return new NextResponse("ok", { status: 200 });
  const host = (req.headers.get("host") ?? "").split(":")[0].toLowerCase();
  if (allowedHosts.length && !allowedHosts.includes(host)) return new NextResponse("Not found", { status: 404 });
  if (secret && !sameSecret(req.headers.get("x-origin-secret"))) return new NextResponse("Not found", { status: 404 });
  return NextResponse.next();
}

export const config = {
  runtime: "nodejs",
  matcher: "/:path*",
};
