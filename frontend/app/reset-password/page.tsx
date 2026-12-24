"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { AuthCard } from "@/components/common/AuthCard";
import { ErrorBox } from "@/components/common/Feedback";
import { post } from "@/lib/api";

// Mirrors validate_password_strength in backend/app/core/security.py
function passwordProblem(pw: string): string | null {
  if (pw.length < 10 || pw.toLowerCase() === pw || pw.toUpperCase() === pw || !/\d/.test(pw)) {
    return "Use at least 10 characters with upper- and lower-case letters and a digit.";
  }
  return null;
}

function ResetForm() {
  const params = useSearchParams();
  const token = params.get("token");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const pw = String(form.get("new_password") ?? "");
    const problem = passwordProblem(pw);
    if (problem) return setError(problem);
    if (pw !== form.get("confirm")) return setError("The passwords do not match.");
    setBusy(true);
    setError(null);
    try {
      await post("/auth/password-reset/confirm", { token, new_password: pw });
      setDone(true);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (!token) {
    return (
      <AuthCard title="Reset link missing">
        <p className="text-sm text-ink-2">This page needs the link from the reset e-mail. Request a new one if it has expired.</p>
        <Link href="/forgot-password" className="btn-primary mt-4 w-full">Request a reset link</Link>
      </AuthCard>
    );
  }

  if (done) {
    return (
      <AuthCard title="Password changed">
        <p role="status" className="text-sm">
          Your password has been changed and every existing session was signed out. Sign in with the new password.
        </p>
        <Link href="/login" className="btn-primary mt-4 w-full">Sign in</Link>
      </AuthCard>
    );
  }

  return (
    <AuthCard title="Choose a new password">
      <form onSubmit={onSubmit} className="space-y-4">
        <ErrorBox message={error} />
        <div>
          <label className="label" htmlFor="new_password">New password</label>
          <input
            id="new_password"
            name="new_password"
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
        <div>
          <label className="label" htmlFor="confirm">Repeat new password</label>
          <input id="confirm" name="confirm" type="password" autoComplete="new-password" required minLength={10} maxLength={128} className="input" />
        </div>
        <button type="submit" disabled={busy} className="btn-primary w-full">
          {busy ? "Saving…" : "Set new password"}
        </button>
      </form>
      {error && /invalid or has expired/i.test(error) && (
        <p className="mt-4 text-center text-sm">
          <Link href="/forgot-password" className="text-brand hover:underline">Request a new reset link</Link>
        </p>
      )}
    </AuthCard>
  );
}

export default function ResetPasswordPage() {
  return (
    <Suspense>
      <ResetForm />
    </Suspense>
  );
}
