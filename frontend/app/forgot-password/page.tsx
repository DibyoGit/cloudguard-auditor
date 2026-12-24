"use client";

import Link from "next/link";
import { useState } from "react";
import { AuthCard } from "@/components/common/AuthCard";
import { ErrorBox } from "@/components/common/Feedback";
import { ApiError, post } from "@/lib/api";

export default function ForgotPasswordPage() {
  const [sent, setSent] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const email = new FormData(e.currentTarget).get("email");
    setBusy(true);
    setError(null);
    try {
      await post("/auth/password-reset/request", { email });
      setSent(true);
    } catch (err) {
      // Rate limiting and malformed input are the only errors; never reveal whether the account exists.
      if (err instanceof ApiError && err.status === 429) setError("Too many requests. Wait a minute and try again.");
      else if (err instanceof ApiError && err.status === 422) setError("Enter a valid e-mail address.");
      else setSent(true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthCard title="Reset your password">
      {sent ? (
        <div className="space-y-4 text-sm">
          <p role="status">
            If an account exists for this e-mail, we have sent a link to reset the password. The link expires soon, so use it
            promptly. Check your spam folder if nothing arrives within a few minutes.
          </p>
          <Link href="/login" className="btn-secondary w-full">Back to sign in</Link>
        </div>
      ) : (
        <form onSubmit={onSubmit} className="space-y-4">
          <ErrorBox message={error} />
          <p className="text-sm text-ink-2">Enter the e-mail address you sign in with and we will send you a reset link.</p>
          <div>
            <label className="label" htmlFor="email">Email</label>
            <input id="email" name="email" type="email" autoComplete="email" required className="input" />
          </div>
          <button type="submit" disabled={busy} className="btn-primary w-full">
            {busy ? "Sending…" : "Send reset link"}
          </button>
        </form>
      )}
      {!sent && (
        <p className="mt-4 text-center text-sm text-ink-2">
          Remembered it? <Link href="/login" className="text-brand hover:underline">Sign in</Link>
        </p>
      )}
    </AuthCard>
  );
}
