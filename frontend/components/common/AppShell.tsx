"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect } from "react";
import { Logo } from "@/components/common/Logo";
import { Spinner } from "@/components/common/Feedback";
import { post, setActiveOrg } from "@/lib/api";
import { useMe } from "@/lib/useMe";
import type { Module } from "@/types";

// Navigation is driven by the tenant's package: a module that is not entitled is not shown
// (the API enforces the same rule and answers 402).
const NAV: { href: string; label: string; module?: Module }[] = [
  { href: "/dashboard", label: "Overview" },
  { href: "/cloud", label: "Cloud security", module: "cspm" },
  { href: "/devsecops", label: "DevSecOps", module: "devsecops" },
  { href: "/compliance", label: "SOC 2", module: "compliance" },
  { href: "/finops", label: "FinOps", module: "finops" },
  { href: "/cloudops", label: "CloudOps", module: "cloudops" },
  { href: "/remediation", label: "Remediation" },
  { href: "/reports", label: "Reports" },
  { href: "/settings", label: "Settings" },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const { me, loading } = useMe();
  const pathname = usePathname();
  const router = useRouter();

  useEffect(() => {
    if (!loading && !me) router.replace(`/login?next=${encodeURIComponent(pathname)}`);
  }, [loading, me, pathname, router]);

  // Organizations that require MFA: users without it may only reach the MFA enrolment page.
  const mustEnrol = !!me && me.mfa_required && !me.mfa_enabled;
  useEffect(() => {
    if (mustEnrol && pathname !== "/settings/security") router.replace("/settings/security");
  }, [mustEnrol, pathname, router]);

  if (loading || !me) {
    return (
      <div className="mx-auto max-w-7xl px-6">
        <Spinner />
      </div>
    );
  }

  async function logout() {
    await post("/auth/logout").catch(() => undefined);
    setActiveOrg(null);
    window.location.href = "/login";
  }

  function switchOrg(id: string) {
    setActiveOrg(id);
    window.location.href = "/dashboard";
  }

  const items = NAV.filter((n) => !n.module || me.modules.includes(n.module));
  return (
    <div className="min-h-screen">
      <header className="border-b border-black/10 bg-white">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-x-6 gap-y-2 px-6 py-3">
          <Logo href="/dashboard" />
          <nav className="flex flex-wrap gap-1 text-sm" aria-label="Main">
            {items.map((item) => {
              const active = pathname === item.href || pathname.startsWith(item.href + "/");
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={`rounded-md px-2.5 py-1.5 ${active ? "bg-neutral-100 font-medium text-ink" : "text-ink-2 hover:text-ink"}`}
                >
                  {item.label}
                </Link>
              );
            })}
            {me.is_platform_admin && (
              <Link
                href="/admin"
                className={`rounded-md px-2.5 py-1.5 ${pathname.startsWith("/admin") ? "bg-neutral-100 font-medium" : "text-[#a15c00] hover:text-ink"}`}
              >
                Admin
              </Link>
            )}
          </nav>
          <div className="ml-auto flex items-center gap-4 text-sm">
            <span className="hidden text-ink-2 xl:inline" title="Your package">
              {me.package.name ?? me.usage.plan_name}
            </span>
            {me.memberships.length > 1 ? (
              <select
                aria-label="Organization"
                className="rounded-md border border-black/15 bg-white px-2 py-1 text-sm"
                value={me.organization.id}
                onChange={(e) => switchOrg(e.target.value)}
              >
                {me.memberships.map((m) => (
                  <option key={m.organization_id} value={m.organization_id}>
                    {m.organization_name}
                  </option>
                ))}
              </select>
            ) : (
              <span className="hidden font-medium lg:inline">{me.organization.name}</span>
            )}
            <button onClick={logout} className="text-ink-2 hover:text-ink">
              Sign out
            </button>
          </div>
        </div>
      </header>
      {me.organization.is_demo && (
        <div className="border-b border-[#f3d48a] bg-[#fff8e6] text-sm text-[#7a4a00]">
          <div className="mx-auto max-w-7xl px-6 py-2">
            Demo organization: cloud accounts, clusters, costs and evidence shown here are generated demo data, labelled
            &ldquo;Demo data&rdquo;. No real customer environment is connected.
          </div>
        </div>
      )}
      {mustEnrol && (
        <div className="border-b border-[#f5c2c2] bg-[#fdecec] text-sm text-[#b42318]">
          <div className="mx-auto max-w-7xl px-6 py-2">Your organization requires multi-factor authentication. Set it up to continue.</div>
        </div>
      )}
      <main className="mx-auto max-w-7xl px-6 py-8">{children}</main>
    </div>
  );
}
