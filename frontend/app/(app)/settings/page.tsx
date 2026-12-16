"use client";

import { useCallback, useEffect, useState } from "react";
import { CodeBlock } from "@/components/common/CodeBlock";
import { ErrorBox, PageHeader, Spinner } from "@/components/common/Feedback";
import { api, del, post } from "@/lib/api";
import { formatDate } from "@/lib/format";
import { useMe } from "@/lib/useMe";
import type { ApiKey, ApiKeyCreated, Branding } from "@/types";

const GITLAB_SNIPPET = `include:
  - remote: https://raw.githubusercontent.com/DibyoGit/cloudguard-auditor/main/integrations/gitlab/cloudguard.gitlab-ci.yml

# Settings > CI/CD > Variables (masked):
#   CLOUDGUARD_API_KEY = <your API key>
#   CLOUDGUARD_URL     = <this server's URL>
#   CLOUDGUARD_PROFILE = full | cloud | app | cicd   (optional)`;

const GITHUB_SNIPPET = `- uses: DibyoGit/cloudguard-auditor/integrations/github@main
  with:
    profile: full          # full | cloud | app | cicd
    fail-on: high
    upload: "true"
    server: \${{ vars.CLOUDGUARD_URL }}
    api-key: \${{ secrets.CLOUDGUARD_API_KEY }}
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: cloudguard.sarif`;

const LOCAL_SNIPPET = `docker run --rm -v "$PWD:/src" ghcr.io/dibyogit/cloudguard-cli scan . --pdf report.pdf

# upload the findings (file contents stay on your machine)
docker run --rm -v "$PWD:/src" -e CLOUDGUARD_URL -e CLOUDGUARD_API_KEY \\
  ghcr.io/dibyogit/cloudguard-cli scan . --upload --project my-app`;

export default function SettingsPage() {
  const { me } = useMe();
  const canWrite = me?.role !== "VIEWER";
  return (
    <>
      <PageHeader title="Settings" subtitle="Connect CI pipelines and brand the reports you hand to clients." />
      <div className="space-y-8">
        <ApiKeys canWrite={canWrite} />
        <Integrations />
        <BrandingSection canWrite={canWrite} />
      </div>
    </>
  );
}

function ApiKeys({ canWrite }: { canWrite: boolean }) {
  const [keys, setKeys] = useState<ApiKey[] | null>(null);
  const [created, setCreated] = useState<ApiKeyCreated | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => api<ApiKey[]>("/api-keys").then(setKeys, (e: Error) => setError(e.message)), []);
  useEffect(() => {
    void load();
  }, [load]);

  async function onCreate(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const formEl = e.currentTarget;
    setError(null);
    try {
      setCreated(await post<ApiKeyCreated>("/api-keys", { name: new FormData(formEl).get("name") }));
      formEl.reset();
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function onRevoke(k: ApiKey) {
    if (!confirm(`Revoke "${k.name}"? Pipelines using this key will stop uploading results.`)) return;
    try {
      await del(`/api-keys/${k.id}`);
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <section className="card p-5">
      <h2 className="font-semibold">API keys</h2>
      <p className="mt-1 text-sm text-ink-2">
        Used by the CloudGuard CLI in CI to upload findings. Keys can only upload results; they cannot read data.
      </p>
      <div className="mt-4 space-y-3">
        <ErrorBox message={error} />
        {created && (
          <div className="rounded-lg border border-[#b7dfb9] bg-[#edf7ee] p-3 text-sm">
            <p className="font-medium">Copy this key now. It will not be shown again.</p>
            <div className="mt-2 flex items-center gap-2">
              <code className="flex-1 break-all rounded bg-white px-2 py-1 font-mono text-xs">{created.key}</code>
              <button className="btn-secondary" onClick={() => navigator.clipboard?.writeText(created.key)}>
                Copy
              </button>
              <button className="btn-secondary" onClick={() => setCreated(null)}>
                Done
              </button>
            </div>
          </div>
        )}
        {canWrite && (
          <form onSubmit={onCreate} className="flex flex-wrap items-end gap-3">
            <div className="min-w-64 flex-1">
              <label className="label" htmlFor="key-name">Key name</label>
              <input id="key-name" name="name" required maxLength={100} className="input" placeholder="gitlab-ci payments-api" />
            </div>
            <button className="btn-primary" type="submit">Create key</button>
          </form>
        )}
        {!keys ? (
          <Spinner />
        ) : keys.length === 0 ? (
          <p className="text-sm text-ink-2">No API keys yet.</p>
        ) : (
          <table className="w-full text-sm">
            <thead className="border-b border-hair text-left text-ink-2">
              <tr>
                <th className="py-2 font-medium">Name</th>
                <th className="py-2 font-medium">Key</th>
                <th className="py-2 font-medium">Created</th>
                <th className="py-2 font-medium">Last used</th>
                <th className="py-2" />
              </tr>
            </thead>
            <tbody>
              {keys.map((k) => (
                <tr key={k.id} className="border-b border-hair last:border-0">
                  <td className="py-2">{k.name}</td>
                  <td className="py-2 font-mono text-xs">{k.prefix}…</td>
                  <td className="py-2 text-ink-2">{formatDate(k.created_at)}</td>
                  <td className="py-2 text-ink-2">{k.last_used_at ? formatDate(k.last_used_at) : "Never"}</td>
                  <td className="py-2 text-right">
                    {k.revoked_at ? (
                      <span className="text-ink-2">Revoked</span>
                    ) : (
                      canWrite && (
                        <button className="text-[#b42318] hover:underline" onClick={() => onRevoke(k)}>
                          Revoke
                        </button>
                      )
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}

function Integrations() {
  const [tab, setTab] = useState<"gitlab" | "github" | "local">("gitlab");
  const snippets = { gitlab: GITLAB_SNIPPET, github: GITHUB_SNIPPET, local: LOCAL_SNIPPET };
  return (
    <section className="card p-5">
      <h2 className="font-semibold">Scan in your pipeline</h2>
      <p className="mt-1 text-sm text-ink-2">
        The CLI scans files where they are. Only findings and file names are uploaded, never file contents.
      </p>
      <div className="mt-4 mb-3 flex gap-1 border-b border-hair" role="tablist">
        {(
          [
            ["gitlab", "GitLab CI"],
            ["github", "GitHub Actions"],
            ["local", "Local / Docker"],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            role="tab"
            aria-selected={tab === key}
            onClick={() => setTab(key)}
            className={`-mb-px border-b-2 px-4 py-2 text-sm ${tab === key ? "border-brand font-medium text-ink" : "border-transparent text-ink-2 hover:text-ink"}`}
          >
            {label}
          </button>
        ))}
      </div>
      <CodeBlock code={snippets[tab]} />
    </section>
  );
}

function BrandingSection({ canWrite }: { canWrite: boolean }) {
  const [branding, setBranding] = useState<Branding | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [logoVersion, setLogoVersion] = useState(0);

  useEffect(() => {
    api<Branding>("/branding").then(setBranding, (e: Error) => setError(e.message));
  }, []);

  async function onSave(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setError(null);
    setSaved(false);
    try {
      const updated = await api<Branding>("/branding", {
        method: "PUT",
        body: JSON.stringify({ brand_name: form.get("brand_name") || null, brand_color: form.get("brand_color") || null }),
      });
      const logo = form.get("logo");
      setBranding(
        logo instanceof File && logo.size > 0 ? await uploadLogo(logo) : updated,
      );
      setSaved(true);
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function uploadLogo(file: File): Promise<Branding> {
    const body = new FormData();
    body.append("file", file);
    const result = await api<Branding>("/branding/logo", { method: "PUT", body });
    setLogoVersion((v) => v + 1);
    return result;
  }

  async function onRemoveLogo() {
    try {
      setBranding(await api<Branding>("/branding/logo", { method: "DELETE" }));
    } catch (err) {
      setError((err as Error).message);
    }
  }

  if (!branding) return <Spinner />;
  return (
    <section className="card p-5">
      <h2 className="font-semibold">White-label reports</h2>
      <p className="mt-1 text-sm text-ink-2">
        Put your company name, colour and logo on PDF reports. Set the client name on each project.
      </p>
      {!branding.available ? (
        <p className="mt-4 rounded-lg bg-neutral-50 p-3 text-sm text-ink-2">
          White-label reports are included in the Professional and Consultancy plans.
        </p>
      ) : (
        <form onSubmit={onSave} className="mt-4 grid gap-4 md:grid-cols-2">
          <ErrorBox message={error} />
          <div className="md:col-span-2" />
          <div>
            <label className="label" htmlFor="brand_name">Company name</label>
            <input id="brand_name" name="brand_name" maxLength={200} defaultValue={branding.brand_name ?? ""} className="input" disabled={!canWrite} />
          </div>
          <div>
            <label className="label" htmlFor="brand_color">Accent colour</label>
            <input
              id="brand_color"
              name="brand_color"
              pattern="#[0-9A-Fa-f]{6}"
              placeholder="#0A7C66"
              defaultValue={branding.brand_color ?? ""}
              className="input font-mono"
              disabled={!canWrite}
            />
          </div>
          <div className="md:col-span-2">
            <label className="label" htmlFor="logo">Logo (PNG or JPEG, up to 500 KB)</label>
            <div className="flex flex-wrap items-center gap-4">
              {branding.has_logo && (
                // eslint-disable-next-line @next/next/no-img-element -- served by our own API, needs the session cookie
                <img src={`/api/v1/branding/logo?v=${logoVersion}`} alt="Current logo" className="h-12 rounded border border-hair bg-white p-1" />
              )}
              <input id="logo" name="logo" type="file" accept="image/png,image/jpeg" disabled={!canWrite} className="text-sm" />
              {branding.has_logo && canWrite && (
                <button type="button" className="text-sm text-[#b42318] hover:underline" onClick={onRemoveLogo}>
                  Remove logo
                </button>
              )}
            </div>
          </div>
          {canWrite && (
            <div className="flex items-center gap-3 md:col-span-2">
              <button className="btn-primary" type="submit">Save branding</button>
              {saved && <span className="text-sm text-[#006c10]">Saved. New reports use this branding.</span>}
            </div>
          )}
        </form>
      )}
    </section>
  );
}
