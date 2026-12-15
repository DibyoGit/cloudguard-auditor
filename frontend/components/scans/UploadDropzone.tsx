"use client";

import { useRef, useState } from "react";
import { formatBytes } from "@/lib/format";

const ACCEPT = ".yml,.yaml,.json,.tf,.zip,.dockerfile,Dockerfile,Containerfile";

export function UploadDropzone({ files, onChange }: { files: File[]; onChange: (files: File[]) => void }) {
  const input = useRef<HTMLInputElement>(null);
  const [drag, setDrag] = useState(false);

  function add(list: FileList | null) {
    if (!list) return;
    const next = [...files];
    for (const f of Array.from(list)) {
      if (!next.some((x) => x.name === f.name && x.size === f.size)) next.push(f);
    }
    onChange(next);
  }

  return (
    <div>
      <div
        role="button"
        tabIndex={0}
        onClick={() => input.current?.click()}
        onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && input.current?.click()}
        onDragOver={(e) => {
          e.preventDefault();
          setDrag(true);
        }}
        onDragLeave={() => setDrag(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDrag(false);
          add(e.dataTransfer.files);
        }}
        className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-12 text-center transition ${
          drag ? "border-brand bg-[#e8f1fc]" : "border-black/15 bg-white hover:border-brand/50"
        }`}
      >
        <p className="font-medium">Drop files here or click to browse</p>
        <p className="mt-1 text-sm text-ink-2">
          Dockerfile · Kubernetes YAML · Terraform .tf · .gitlab-ci.yml · or a .zip of them (5 MB per file, 20 files)
        </p>
        <input ref={input} type="file" multiple accept={ACCEPT} className="hidden" onChange={(e) => add(e.target.files)} />
      </div>
      {files.length > 0 && (
        <ul className="card mt-3 divide-y divide-hair">
          {files.map((f, i) => (
            <li key={f.name + i} className="flex items-center justify-between px-4 py-2 text-sm">
              <span className="font-mono">{f.name}</span>
              <span className="flex items-center gap-4 text-ink-2">
                {formatBytes(f.size)}
                <button
                  type="button"
                  className="text-[#b42318] hover:underline"
                  onClick={() => onChange(files.filter((_, j) => j !== i))}
                  aria-label={`Remove ${f.name}`}
                >
                  Remove
                </button>
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
