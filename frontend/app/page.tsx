import Link from "next/link";
import { Logo } from "@/components/common/Logo";

const MODULES = [
  { title: "Docker", body: "Root users, unpinned base images, secrets in ENV/ARG, curl | sh, exposed SSH — mapped to the CIS Docker Benchmark." },
  { title: "Kubernetes", body: "Privileged pods, security contexts, capabilities, RBAC wildcards, hostPath, probes and limits — mapped to CIS Kubernetes section 5." },
  { title: "Terraform", body: "Public S3 buckets, open security groups, unencrypted databases, IMDSv1, *:* IAM policies, hard-coded credentials." },
  { title: "GitLab CI/CD", body: "Secrets in pipelines, privileged Docker-in-Docker, unprotected deploy jobs, remote includes, missing security stages." },
];

const PLANS = [
  { name: "Free", price: "$0", features: ["5 scans / month", "PDF reports", "All four modules"] },
  { name: "Developer", price: "$9", features: ["50 scans / month", "Scan history & comparison", "PDF reports"] },
  { name: "Professional", price: "$29", features: ["300 scans / month", "Up to 5 team members", "Corrected configurations"] },
  { name: "Consultancy", price: "$79", features: ["Unlimited scans", "Up to 25 members", "Reports for many clients"] },
];

export default function Home() {
  return (
    <div>
      <header className="mx-auto flex max-w-6xl items-center justify-between px-6 py-5">
        <Logo />
        <nav className="flex items-center gap-3 text-sm">
          <Link href="/login" className="text-ink-2 hover:text-ink">Sign in</Link>
          <Link href="/register" className="btn-primary">Start free</Link>
        </nav>
      </header>

      <section className="mx-auto max-w-4xl px-6 pb-16 pt-12 text-center">
        <h1 className="text-4xl font-bold tracking-tight md:text-5xl">
          Upload your infrastructure code. Get a prioritised security assessment in minutes.
        </h1>
        <p className="mx-auto mt-5 max-w-2xl text-lg text-ink-2">
          CloudGuard combines Trivy, Checkov, Semgrep and its own rules into one score, explains every finding and shows the
          corrected configuration — no agents, no cloud access, no complex platform.
        </p>
        <div className="mt-8 flex justify-center gap-3">
          <Link href="/register" className="btn-primary px-6 py-3 text-base">Run a free assessment</Link>
          <Link href="/login" className="btn-secondary px-6 py-3 text-base">Sign in</Link>
        </div>
      </section>

      <section className="mx-auto grid max-w-6xl gap-4 px-6 pb-16 md:grid-cols-2 lg:grid-cols-4">
        {MODULES.map((m) => (
          <div key={m.title} className="card p-5">
            <h2 className="font-semibold">{m.title}</h2>
            <p className="mt-2 text-sm text-ink-2">{m.body}</p>
          </div>
        ))}
      </section>

      <section className="mx-auto max-w-6xl px-6 pb-20">
        <h2 className="mb-6 text-center text-2xl font-semibold">Pricing</h2>
        <div className="grid gap-4 md:grid-cols-4">
          {PLANS.map((p) => (
            <div key={p.name} className="card p-5">
              <h3 className="font-semibold">{p.name}</h3>
              <p className="mt-2 text-3xl font-bold">
                {p.price}
                <span className="text-sm font-normal text-ink-2">/month</span>
              </p>
              <ul className="mt-4 space-y-1.5 text-sm text-ink-2">
                {p.features.map((f) => (
                  <li key={f}>✓ {f}</li>
                ))}
              </ul>
            </div>
          ))}
        </div>
        <p className="mt-4 text-center text-xs text-ink-2">Beta pricing. Reports are automated assessments, not compliance certifications.</p>
      </section>
    </div>
  );
}
