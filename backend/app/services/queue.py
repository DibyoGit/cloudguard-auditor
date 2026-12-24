"""Job dispatch. The API only enqueues; scanning always happens in the worker."""

from __future__ import annotations

import logging
import threading
import uuid

from app.core.config import get_settings

log = logging.getLogger(__name__)

SCAN_JOB = "app.workers.scan_worker.run_scan_job"


def enqueue_scan(scan_id: uuid.UUID) -> None:
    settings = get_settings()
    if settings.queue_mode == "rq":
        from redis import Redis
        from rq import Queue, Retry

        queue = Queue(settings.scan_queue_name, connection=Redis.from_url(settings.redis_url))
        queue.enqueue(
            SCAN_JOB,
            str(scan_id),
            job_id=f"scan-{scan_id}",
            job_timeout=settings.scanner_timeout_seconds * 4,
            result_ttl=3600,
            failure_ttl=7 * 24 * 3600,
            retry=Retry(max=1, interval=30),
        )
        return

    from app.workers.scan_worker import run_scan_job

    if settings.queue_mode == "eager":
        run_scan_job(str(scan_id))
    else:  # inline: development without Redis (e.g. Windows, where RQ workers cannot fork)
        threading.Thread(target=run_scan_job, args=(str(scan_id),), name=f"scan-{scan_id}", daemon=True).start()


def enqueue_job(func_path: str, *args, job_id: str | None = None, timeout: int | None = None) -> None:
    """Generic job dispatch (assessments, reports, retention). Same modes as enqueue_scan."""
    import importlib

    settings = get_settings()
    if settings.queue_mode == "rq":
        from redis import Redis
        from rq import Queue

        queue = Queue(settings.jobs_queue_name, connection=Redis.from_url(settings.redis_url))
        queue.enqueue(func_path, *args, job_id=job_id, job_timeout=timeout or settings.scanner_timeout_seconds * 4,
                      result_ttl=3600, failure_ttl=7 * 24 * 3600)
        return
    module, _, name = func_path.rpartition(".")
    fn = getattr(importlib.import_module(module), name)
    if settings.queue_mode == "eager":
        fn(*args)
    else:
        threading.Thread(target=fn, args=args, name=job_id or name, daemon=True).start()


def redis_healthy() -> bool | None:
    settings = get_settings()
    if settings.queue_mode != "rq":
        return None
    try:
        from redis import Redis

        return bool(Redis.from_url(settings.redis_url, socket_connect_timeout=1).ping())
    except Exception:  # noqa: BLE001
        return False
