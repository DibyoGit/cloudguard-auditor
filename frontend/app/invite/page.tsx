"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { AuthCard } from "@/components/common/AuthCard";
import { ErrorBox, Spinner } from "@/components/common/Feedback";
import { api, post, setActiveOrg } from "@/lib/api";
import { humanize } from "@/lib/format";
import type { Me } from "@/types";
import type { InvitationInfo } from "@/types/account";

// Mirrors validate_password_strength in backend/app/core/security.py
function passwordProblem(pw: string): string | null {
  if (pw.length < 10 || pw.toLowerCase() === pw || pw.toUpperCase() === pw || !/\d/.test(pw)) {
    return "Use at least 10 characters with upper- and lower-case letters and a digit.";
  }
  return null;
}

function InviteForm() {
  const params = useSearchParams();
  const token = params.get("token");
  const [info, setInfo] = useState<InvitationInfo | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!token) return;
    api<InvitationInfo>(`/auth/invitations/${encodeURIComponent(token)}`).then(setInfo, (e: Error) => setLoadError(e.message));
  }, [token]);

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!info) return;
    const form = new FormData(e.currentTarget);
    const password = String(form.get("password") ?? "");
    if (!info.existing_account) {
      const problem = passwordProblem(password);
      if (problem) return setError(problem);
    }
    setBusy(true);
    setError(null);
    try {
      await post("/auth/invitations/accept", {
        token,
        full_name: info.existing_account ? null : String(form.get("full_name") ?? "").trim() || null,
        password,
      });
      // Switch to the organization just joined (users may belong to several).
      try {
        const me = await api<Me>("/auth/me");
        const joined = me.memberships.find((m) => m.organization_name === info.organization_name);
        setActiveOrg(joined?.organization_id ?? null);
      } catch {
        setActiveOrg(null);
      }
      window.location.href = "/dashboard";
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  }

  if (!token || loadError) {
    return (
      <AuthCard title="Invitation not valid">
        <p className="text-sm text-ink-2">
          {loadError ?? "This page needs the link from your invitation e-mail."} Ask the person who invited you to send a new
          invitation.
        </p>
        <Link href="/login" className="btn-secondary mt-4 w-full">Go to sign in</Link>
      </AuthCard>
    );
  }

  if (!info) {
    return (
      <AuthCard title="Invitation">
        <Spinner label="Checking invitation…" />
      </AuthCard>
    );
  }

  return (
    <AuthCard title={`Join ${info.organization_name}`}>
      <dl className="mb-5 space-y-1 rounded-lg bg-neutral-50 p-3 text-sm">
        <div className="flex justify-between gap-3">
          <dt className="text-ink-2">Organization</dt>
          <dd className="font-medium">{info.organization_name}</dd>
        </div>
        <div className="flex justify-between gap-3">
          <dt className="text-ink-2">Email</dt>
          <dd className="break-all font-medium">{info.email}</dd>
        </div>
        <div className="flex justify-between gap-3">
          <dt className="text-ink-2">Role</dt>
          <dd className="font-medium">{humanize(info.role)}</dd>
        </div>
      </dl>
      <form onSubmit={onSubmit} className="space-y-4">
        <ErrorBox message={error} />
        {/* Lets password managers associate the new credential with the invited e-mail. */}
        <input type="email" name="username" autoComplete="username" value={info.email} readOnly hidden />
        {info.existing_account ? (
          <>
            <p className="text-sm text-ink-2">You already have a CloudGuard account. Enter its password to accept.</p>
            <div>
              <label className="label" htmlFor="password">Password</label>
              <input id="password" name="password" type="password" autoComplete="current-password" required className="input" />
            </div>
            <p className="text-xs">
              <Link href="/forgot-password" className="text-brand hover:underline">Forgot password?</Link>
            </p>
          </>
        ) : (
          <>
            <div>
              <label className="label" htmlFor="full_name">Name</label>
              <input id="full_name" name="full_name" autoComplete="name" maxLength={200} className="input" />
            </div>
            <div>
              <label className="label" htmlFor="password">Choose a password</label>
              <input
                id="password"
                name="password"
                type="password"
                autoComplete="new-password"
                required
                minLength={10}
                maxLength={128}
                className="input"
                aria-describedby="pw-help"
              />
              <p id="pw-help" className="mt-1 text-xs text-ink-2">At least 10 characters with upper- and lower-case letters and a digit.</p>
            </div>
          </>
        )}
        <button type="submit" disabled={busy} className="btn-primary w-full">
          {busy ? "Joining…" : "Accept invitation"}
        </button>
      </form>
    </AuthCard>
  );
}

export default function InvitePage() {
  return (
    <Suspense>
      <InviteForm />
    </Suspense>
  );
}
