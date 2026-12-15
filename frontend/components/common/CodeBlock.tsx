"use client";

import { useState } from "react";

export function CodeBlock({ code, label }: { code: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="relative">
      {label && <div className="mb-1 text-xs font-semibold uppercase tracking-wide text-ink-2">{label}</div>}
      <pre className="overflow-x-auto rounded-lg border border-hair bg-[#f7f8fa] p-3 font-mono text-xs leading-relaxed">{code}</pre>
      <button
        type="button"
        onClick={async () => {
          await navigator.clipboard.writeText(code);
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        }}
        className="absolute right-2 top-7 rounded border border-black/10 bg-white px-2 py-0.5 text-xs text-ink-2 hover:text-ink"
      >
        {copied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}
