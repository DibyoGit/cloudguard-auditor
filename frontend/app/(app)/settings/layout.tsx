"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useMe } from "@/lib/useMe";

const ITEMS: { href: string; label: string; adminOnly?: boolean }[] = [
  { href: "/settings", label: "Integrations & branding" },
  { href: "/settings/security", label: "Your security" },
  { href: "/settings/organization", label: "Organization & team" },
  { href: "/settings/schedules", label: "Schedules" },
  { href: "/settings/audit", label: "Audit log", adminOnly: true },
];

// Sub-navigation shared by every settings page.
export default function SettingsLayout({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { me } = useMe();
  // Users who must enrol in MFA can only reach the security page; don't offer links that bounce back.
  const mustEnrol = !!me && me.mfa_required && !me.mfa_enabled;
  const isAdmin = me?.role === "OWNER" || me?.role === "ADMIN";
  const items = ITEMS.filter((i) => !i.adminOnly || isAdmin);

  return (
    <>
      {!mustEnrol && (
        <nav aria-label="Settings" className="mb-6 flex flex-wrap gap-1 border-b border-hair">
          {items.map((item) => {
            const active = pathname === item.href;
            return (
              <Link
                key={item.href}
                href={item.href}
                aria-current={active ? "page" : undefined}
                className={`-mb-px border-b-2 px-3 py-2 text-sm ${active ? "border-brand font-medium text-ink" : "border-transparent text-ink-2 hover:text-ink"}`}
              >
                {item.label}
              </Link>
            );
          })}
        </nav>
      )}
      {children}
    </>
  );
}
