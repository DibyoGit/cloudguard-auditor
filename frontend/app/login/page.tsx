"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { AuthCard } from "@/components/common/AuthCard";
import { ErrorBox } from "@/components/common/Feedback";
import { ApiError, post } from "@/lib/api";
import type { LoginResponse } from "@/types/account";

function safeNext(next: string | null): string {
  // only allow same-site relative paths (prevents open redirects)
  return next && next.startsWith("/") && !next.startsWith("//") ? next : "/dashboard";
}

function LoginForm() {
  const router = useRouter();
  const params = useSearchParams();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // Second step: short-lived token proving the password was correct. Kept in memory only.
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [useRecovery, setUseRecovery] = useState(false);

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    setError(null);
    try {
      const res = await post<LoginResponse>("/auth/login", { email: form.get("email"), password: form.get("password") });
      if (res.mfa_required && res.mfa_token) {
        setMfaToken(res.mfa_token);
        setBusy(false);
        return;
      }
      router.replace(safeNext(params.get("next")));
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  }

  async function onVerify(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const code = String(new FormData(e.currentTarget).get("code") ?? "").replace(/\s+/g, "");
    setBusy(true);
    setError(null);
    try {
      await post("/auth/mfa/verify", { mfa_token: mfaToken, code });
      router.replace(safeNext(params.get("next")));
    } catch (err) {
      const msg = (err as Error).message;
      if (err instanceof ApiError && err.status === 401 && /expired/i.test(msg)) {
        setMfaToken(null);
      }
      setError(msg);
      setBusy(false);
    }
  }

  function backToPassword() {
    setMfaToken(null);
    setUseRecovery(false);
    setError(null);
  }

  if (mfaToken) {
    return (
      <AuthCard title="Two-factor authentication">
        <form onSubmit={onVerify} className="space-y-4">
          <ErrorBox message={error} />
          <p className="text-sm text-ink-2">
            {useRecovery
              ? "Enter one of the recovery codes you saved when you turned on two-factor authentication. Each code works once."
              : "Enter the 6-digit code from your authenticator app."}
          </p>
          <div>
            <label className="label" htmlFor="code">{useRecovery ? "Recovery code" : "Authentication code"}</label>
            {useRecovery ? (
              <input
                key="recovery"
                id="code"
                name="code"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                required
                minLength={6}
                maxLength={20}
                className="input font-mono"
                autoFocus
              />
            ) : (
              <input
                key="totp"
                id="code"
                name="code"
                inputMode="numeric"
                autoComplete="one-time-code"
                pattern="[0-9 ]{6,7}"
                required
                minLength={6}
                maxLength={7}
                className="input font-mono tracking-widest"
                autoFocus
              />
            )}
          </div>
          <button type="submit" disabled={busy} className="btn-primary w-full">
            {busy ? "Verifying…" : "Verify"}
          </button>
        </form>
        <div className="mt-4 flex flex-col items-center gap-2 text-sm">
          <button type="button" className="text-brand hover:underline" onClick={() => { setUseRecovery((v) => !v); setError(null); }}>
            {useRecovery ? "Use your authenticator app instead" : "Use a recovery code instead"}
          </button>
          <button type="button" className="text-ink-2 hover:underline" onClick={backToPassword}>
            Back to sign in
          </button>
        </div>
      </AuthCard>
    );
  }

  return (
    <AuthCard title="Sign in">
      <form onSubmit={onSubmit} className="space-y-4">
        <ErrorBox message={error} />
        <div>
          <label className="label" htmlFor="email">Email</label>
          <input id="email" name="email" type="email" autoComplete="email" required className="input" />
        </div>
        <div>
          <div className="flex items-baseline justify-between">
            <label className="label" htmlFor="password">Password</label>
            <Link href="/forgot-password" className="text-xs text-brand hover:underline">Forgot password?</Link>
          </div>
          <input id="password" name="password" type="password" autoComplete="current-password" required className="input" />
        </div>
        <button type="submit" disabled={busy} className="btn-primary w-full">
          {busy ? "Signing in…" : "Sign in"}
        </button>
      </form>
      <p className="mt-4 text-center text-sm text-ink-2">
        No account? <Link href="/register" className="text-brand hover:underline">Create one free</Link>
      </p>
    </AuthCard>
  );
}

export default function LoginPage() {
  return (
    <Suspense>
      <LoginForm />
    </Suspense>
  );
}
