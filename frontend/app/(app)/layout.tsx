"use client";

import { AppShell } from "@/components/common/AppShell";
import { MeProvider } from "@/lib/useMe";

export default function AppLayout({ children }: { children: React.ReactNode }) {
  return (
    <MeProvider>
      <AppShell>{children}</AppShell>
    </MeProvider>
  );
}
