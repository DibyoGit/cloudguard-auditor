"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect } from "react";
import { Logo } from "@/components/common/Logo";
import { Spinner } from "@/components/common/Feedback";
import { post } from "@/lib/api";
import { useMe } from "@/lib/useMe";

const NAV = [
  { href: "/dashboard", label: "Dashboard" },
  { href: "/projects", label: "Projects" },
  { href: "/scans/new", label: "New scan" },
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

  if (loading || !me) {
    return (
      <div className="mx-auto max-w-6xl px-6">
        <Spinner />
      </div>
    );
  }

  async function logout() {
    await post("/auth/logout").catch(() => undefined);
    window.location.href = "/login";
  }

  const usage = me.usage;
  return (
    <div className="min-h-screen">
      <header className="border-b border-black/10 bg-white">
        <div className="mx-auto flex max-w-6xl items-center gap-8 px-6 py-3">
          <Logo href="/dashboard" />
          <nav className="flex gap-1 text-sm" aria-label="Main">
            {NAV.map((item) => {
              const active = pathname === item.href || (item.href !== "/scans/new" && pathname.startsWith(item.href + "/"));
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={`rounded-md px-3 py-1.5 ${active ? "bg-neutral-100 font-medium text-ink" : "text-ink-2 hover:text-ink"}`}
                >
                  {item.label}
                </Link>
              );
            })}
          </nav>
          <div className="ml-auto flex items-center gap-4 text-sm">
            <span className="hidden text-ink-2 md:inline tabular" title="Scans used this month">
              {usage.plan_name} · {usage.scans_used}/{usage.scans_limit ?? "∞"} scans
            </span>
            <span className="hidden font-medium lg:inline">{me.organization.name}</span>
            <button onClick={logout} className="text-ink-2 hover:text-ink">
              Sign out
            </button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-6 py-8">{children}</main>
    </div>
  );
}
