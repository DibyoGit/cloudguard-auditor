"""Run an external scanner binary with a timeout, a minimal environment and resource limits."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from app.core.config import get_settings


@dataclass
class ProcessResult:
    returncode: int
    stdout: str
    stderr: str


class ScannerTimeout(Exception):
    pass


def which(binary: str) -> str | None:
    return shutil.which(binary)


def _limits():  # pragma: no cover - POSIX only
    import resource

    mem = get_settings().scanner_memory_limit_mb * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.setsid()


def run_process(args: list[str], *, cwd: Path, timeout: int, extra_env: dict[str, str] | None = None) -> ProcessResult:
    """Run `args` without a shell. Only PATH/HOME/LANG and explicit extras are passed through,
    so database URLs, JWT secrets and cloud credentials never reach a scanner process."""
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("SCANNER_HOME", str(cwd)),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONIOENCODING": "utf-8",
    }
    if sys.platform == "win32":
        for key in ("SYSTEMROOT", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PATHEXT"):
            if key in os.environ:
                env[key] = os.environ[key]
    env.update(extra_env or {})
    try:
        proc = subprocess.run(  # noqa: S603 - arguments are built by us, never from user input
            args,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            preexec_fn=_limits if sys.platform != "win32" else None,  # noqa: PLW1509
        )
    except subprocess.TimeoutExpired as exc:
        raise ScannerTimeout(f"{Path(args[0]).name} exceeded {timeout}s") from exc
    return ProcessResult(proc.returncode, proc.stdout, proc.stderr)


def first_line(text: str) -> str:
    return (text or "").strip().splitlines()[0][:50] if (text or "").strip() else ""
