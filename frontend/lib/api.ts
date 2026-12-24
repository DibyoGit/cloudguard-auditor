// Thin client for the FastAPI backend. Requests go to same-origin /api/* (proxied by Next.js),
// authenticated by the HttpOnly session cookie. State-changing requests send the CSRF header
// the backend requires for cookie-authenticated calls.

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

const BASE = "/api/v1";
const ORG_KEY = "cloudguard.org";

// Active organization for users with several memberships. The backend only honours ids the
// user is a member of; anything else falls back to the user's first membership.
export function activeOrg(): string | null {
  return typeof window === "undefined" ? null : window.localStorage.getItem(ORG_KEY);
}

export function setActiveOrg(id: string | null): void {
  if (id) window.localStorage.setItem(ORG_KEY, id);
  else window.localStorage.removeItem(ORG_KEY);
}

async function parseError(res: Response): Promise<ApiError> {
  let message = `Request failed (${res.status})`;
  try {
    const body = await res.json();
    if (typeof body.detail === "string") message = body.detail;
    else if (Array.isArray(body.detail)) message = body.detail.map((d: { msg: string }) => d.msg).join("; ");
  } catch {
    /* non-JSON error */
  }
  return new ApiError(res.status, message);
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (method !== "GET") headers.set("X-CloudGuard-CSRF", "1");
  const org = activeOrg();
  if (org) headers.set("X-Organization-Id", org);
  if (init.body && !(init.body instanceof FormData)) headers.set("Content-Type", "application/json");
  const res = await fetch(`${BASE}${path}`, { ...init, headers, credentials: "same-origin", cache: "no-store" });
  if (res.status === 401 && typeof window !== "undefined" && !path.startsWith("/auth/")) {
    window.location.href = `/login?next=${encodeURIComponent(window.location.pathname)}`;
  }
  if (!res.ok) throw await parseError(res);
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

export const post = <T>(path: string, body?: unknown) =>
  api<T>(path, { method: "POST", body: body instanceof FormData ? body : JSON.stringify(body ?? {}) });

export const patch = <T>(path: string, body: unknown) => api<T>(path, { method: "PATCH", body: JSON.stringify(body) });

export const put = <T>(path: string, body: unknown) => api<T>(path, { method: "PUT", body: JSON.stringify(body) });

export const del = (path: string, body?: unknown) =>
  api<void>(path, { method: "DELETE", ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });

// Downloads any authenticated file endpoint (PDF reports, evidence, compliance export).
export async function downloadFile(path: string, fallbackName: string): Promise<void> {
  const headers = new Headers();
  const org = activeOrg();
  if (org) headers.set("X-Organization-Id", org);
  const res = await fetch(`${BASE}${path}`, { credentials: "same-origin", headers });
  if (!res.ok) throw await parseError(res);
  const blob = await res.blob();
  const disposition = res.headers.get("Content-Disposition") ?? "";
  const name = /filename="([^"]+)"/.exec(disposition)?.[1] ?? fallbackName;
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

export const downloadReport = (scanId: string) => downloadFile(`/scans/${scanId}/report`, `cloudguard-report-${scanId}.pdf`);
