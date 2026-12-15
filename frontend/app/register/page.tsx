"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { AuthCard } from "@/components/common/AuthCard";
import { ErrorBox } from "@/components/common/Feedback";
import { post } from "@/lib/api";

export default function RegisterPage() {
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    setError(null);
    try {
      await post("/auth/register", {
        full_name: form.get("full_name") || null,
        email: form.get("email"),
        password: form.get("password"),
        organization_name: form.get("organization_name"),
      });
      router.replace("/scans/new");
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  }

  return (
    <AuthCard title="Create your account">
      <form onSubmit={onSubmit} className="space-y-4">
        <ErrorBox message={error} />
        <div>
          <label className="label" htmlFor="full_name">Name</label>
          <input id="full_name" name="full_name" autoComplete="name" className="input" />
        </div>
        <div>
          <label className="label" htmlFor="organization_name">Company / team</label>
          <input id="organization_name" name="organization_name" required minLength={2} className="input" />
        </div>
        <div>
          <label className="label" htmlFor="email">Work email</label>
          <input id="email" name="email" type="email" autoComplete="email" required className="input" />
        </div>
        <div>
          <label className="label" htmlFor="password">Password</label>
          <input id="password" name="password" type="password" autoComplete="new-password" required minLength={10} className="input" />
          <p className="mt-1 text-xs text-ink-2">At least 10 characters with upper- and lower-case letters and a digit.</p>
        </div>
        <button type="submit" disabled={busy} className="btn-primary w-full">
          {busy ? "Creating account…" : "Create account"}
        </button>
      </form>
      <p className="mt-4 text-center text-sm text-ink-2">
        Already registered? <Link href="/login" className="text-brand hover:underline">Sign in</Link>
      </p>
    </AuthCard>
  );
}
