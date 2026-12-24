"use client";

import { useState } from "react";
import { ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { Pill } from "@/components/common/Stat";
import { post } from "@/lib/api";
import { useMe } from "@/lib/useMe";
import type { MfaEnabled, MfaSetup } from "@/types/account";

// Mirrors validate_password_strength in backend/app/core/security.py
function passwordProblem(pw: string): string | null {
  if (pw.length < 10 || pw.toLowerCase() === pw || pw.toUpperCase() === pw || !/\d/.test(pw)) {
    return "Use at least 10 characters with upper- and lower-case letters and a digit.";
  }
  return null;
}

const cleanCode = (v: FormDataEntryValue | null) => String(v ?? "").replace(/\s+/g, "");

export default function SecurityPage() {
  const { me } = useMe();
  if (!me) return <Spinner />;
  const mustEnrol = me.mfa_required && !me.mfa_enabled;
  return (
    <>
      <PageHeader title="Your security" subtitle={`Sign-in protection for ${me.email}.`} />
      {mustEnrol && (
        <div role="alert" className="mb-6 rounded-lg border border-[#f3d48a] bg-[#fff8e6] p-4 text-sm text-[#7a4a00]">
          <p className="font-medium">Two-factor authentication is required</p>
          <p className="mt-1">
            {me.is_platform_admin && !me.organization.require_mfa
              ? "Platform administrators must use two-factor authentication."
              : `${me.organization.name} requires two-factor authentication.`}{" "}
            Set it up below to continue using CloudGuard.
          </p>
        </div>
      )}
      <div className="space-y-8">
        <MfaSection />
        {!mustEnrol && (
          <>
            <PasswordSection />
            <SessionsSection />
          </>
        )}
      </div>
    </>
  );
}

function MfaSection() {
  const { me, refresh } = useMe();
  const [setup, setSetup] = useState<MfaSetup | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [disabling, setDisabling] = useState(false);
  const [copied, setCopied] = useState(false);

  if (!me) return null;

  async function start() {
    setError(null);
    setBusy(true);
    try {
      setSetup(await post<MfaSetup>("/auth/mfa/setup"));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function onEnable(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const code = cleanCode(new FormData(e.currentTarget).get("code"));
    setError(null);
    setBusy(true);
    try {
      const res = await post<MfaEnabled>("/auth/mfa/enable", { code });
      setCodes(res.recovery_codes);
      setSetup(null);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function finishCodes() {
    setCodes(null);
    setCopied(false);
    await refresh(); // the AppShell lets the user leave this page once me.mfa_enabled is true
  }

  async function onDisable(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const code = cleanCode(new FormData(e.currentTarget).get("code"));
    setError(null);
    setBusy(true);
    try {
      await post("/auth/mfa/disable", { code });
      setDisabling(false);
      await refresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function copyCodes() {
    if (!codes) return;
    try {
      await navigator.clipboard.writeText(codes.join("\n"));
      setCopied(true);
    } catch {
      setError("Copy failed. Select the codes and copy them manually.");
    }
  }

  return (
    <section className="card p-5" aria-labelledby="mfa-heading">
      <div className="flex flex-wrap items-center gap-3">
        <h2 id="mfa-heading" className="font-semibold">Two-factor authentication</h2>
        {codes ? null : me.mfa_enabled ? <Pill tone="good">On</Pill> : <Pill tone="warning">Off</Pill>}
      </div>
      <p className="mt-1 text-sm text-ink-2">
        After your password, sign-in asks for a 6-digit code from an authenticator app (1Password, Google Authenticator,
        Microsoft Authenticator, Authy…).
      </p>
      <div className="mt-4 space-y-4">
        <ErrorBox message={error} />

        {codes ? (
          <div className="rounded-lg border border-[#b7dfb9] bg-[#edf7ee] p-4 text-sm">
            <p className="font-medium">Two-factor authentication is on. Save these recovery codes now.</p>
            <p className="mt-1 text-ink-2">
              Each code signs you in once if you lose your device. They will not be shown again. Store them in a password manager.
            </p>
            <ul className="mt-3 grid grid-cols-2 gap-2 font-mono text-sm sm:grid-cols-4" aria-label="Recovery codes">
              {codes.map((c) => (
                <li key={c} className="rounded bg-white px-2 py-1 text-center">{c}</li>
              ))}
            </ul>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <button type="button" className="btn-secondary" onClick={copyCodes}>Copy codes</button>
              <button type="button" className="btn-primary" onClick={finishCodes}>I have saved them</button>
              {copied && <span role="status" className="text-sm text-[#006c10]">Copied.</span>}
            </div>
          </div>
        ) : me.mfa_enabled ? (
          me.mfa_required ? (
            <p className="text-sm text-ink-2">Required for your account, so it cannot be turned off.</p>
          ) : disabling ? (
            <form onSubmit={onDisable} className="flex flex-wrap items-end gap-3">
              <div className="w-56">
                <label className="label" htmlFor="disable-code">Authentication or recovery code</label>
                <input id="disable-code" name="code" autoComplete="one-time-code" required minLength={6} maxLength={20} className="input font-mono" />
              </div>
              <button type="submit" disabled={busy} className="btn-primary bg-[#b42318] hover:bg-[#8f1c13]">
                {busy ? "Turning off…" : "Turn off"}
              </button>
              <button type="button" className="btn-secondary" onClick={() => setDisabling(false)}>Cancel</button>
            </form>
          ) : (
            <button type="button" className="btn-secondary" onClick={() => setDisabling(true)}>Turn off two-factor authentication</button>
          )
        ) : setup ? (
          <div className="space-y-4">
            <ol className="list-decimal space-y-3 pl-5 text-sm">
              <li>
                In your authenticator app choose <em>Add account → Enter a setup key</em> and enter this key (time-based):
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <code className="rounded bg-neutral-100 px-2 py-1 font-mono text-sm tracking-wider break-all">{setup.secret}</code>
                  <button type="button" className="btn-secondary" onClick={() => navigator.clipboard?.writeText(setup.secret)}>Copy</button>
                </div>
                <details className="mt-2">
                  <summary className="cursor-pointer text-ink-2">Setup URI (for apps or password managers that accept otpauth links)</summary>
                  <code className="mt-1 block rounded bg-neutral-100 px-2 py-1 font-mono text-xs break-all">{setup.otpauth_uri}</code>
                </details>
              </li>
              <li>Enter the 6-digit code the app shows to confirm.</li>
            </ol>
            <form onSubmit={onEnable} className="flex flex-wrap items-end gap-3">
              <div className="w-44">
                <label className="label" htmlFor="enable-code">Code</label>
                <input
                  id="enable-code"
                  name="code"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  pattern="[0-9 ]{6,7}"
                  required
                  minLength={6}
                  maxLength={7}
                  className="input font-mono tracking-widest"
                />
              </div>
              <button type="submit" disabled={busy} className="btn-primary">{busy ? "Checking…" : "Turn on"}</button>
              <button type="button" className="btn-secondary" onClick={() => setSetup(null)}>Cancel</button>
            </form>
          </div>
        ) : (
          <button type="button" className="btn-primary" onClick={start} disabled={busy}>
            {busy ? "Preparing…" : "Set up two-factor authentication"}
          </button>
        )}
      </div>
    </section>
  );
}

function PasswordSection() {
  const { me } = useMe();
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const formEl = e.currentTarget;
    const form = new FormData(formEl);
    const pw = String(form.get("new_password") ?? "");
    setSaved(false);
    const problem = passwordProblem(pw);
    if (problem) return setError(problem);
    if (pw !== form.get("confirm")) return setError("The new passwords do not match.");
    setError(null);
    setBusy(true);
    try {
      await post("/auth/password", { current_password: form.get("current_password"), new_password: pw });
      formEl.reset();
      setSaved(true);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card p-5" aria-labelledby="pw-heading">
      <h2 id="pw-heading" className="font-semibold">Change password</h2>
      <p className="mt-1 text-sm text-ink-2">Changing your password signs out your other sessions. This browser stays signed in.</p>
      <form onSubmit={onSubmit} className="mt-4 grid max-w-md gap-4">
        <ErrorBox message={error} />
        <input type="email" name="username" autoComplete="username" value={me?.email ?? ""} readOnly hidden />
        <div>
          <label className="label" htmlFor="current_password">Current password</label>
          <input id="current_password" name="current_password" type="password" autoComplete="current-password" required className="input" />
        </div>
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
            aria-describedby="new-pw-help"
          />
          <p id="new-pw-help" className="mt-1 text-xs text-ink-2">At least 10 characters with upper- and lower-case letters and a digit.</p>
        </div>
        <div>
          <label className="label" htmlFor="confirm">Repeat new password</label>
          <input id="confirm" name="confirm" type="password" autoComplete="new-password" required minLength={10} maxLength={128} className="input" />
        </div>
        <div className="flex items-center gap-3">
          <button type="submit" disabled={busy} className="btn-primary">{busy ? "Saving…" : "Change password"}</button>
          {saved && <span role="status" className="text-sm text-[#006c10]">Password changed.</span>}
        </div>
      </form>
    </section>
  );
}

function SessionsSection() {
  const [error, setError] = useState<string | null>(null);

  async function logoutAll() {
    if (!confirm("Sign out of CloudGuard on every device, including this one?")) return;
    try {
      await post("/auth/logout-all");
      window.location.href = "/login";
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <section className="card p-5" aria-labelledby="sessions-heading">
      <h2 id="sessions-heading" className="font-semibold">Sessions</h2>
      <p className="mt-1 text-sm text-ink-2">
        Lost a laptop or signed in on a shared computer? Sign out everywhere. API keys used by CI are not affected; revoke them under
        Integrations.
      </p>
      <div className="mt-4 space-y-3">
        <ErrorBox message={error} />
        <button type="button" className="btn-secondary" onClick={logoutAll}>Sign out of all sessions</button>
      </div>
    </section>
  );
}
