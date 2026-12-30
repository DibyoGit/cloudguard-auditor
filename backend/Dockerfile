# syntax=docker/dockerfile:1
# CloudGuard Auditor API image (also the base for the scan worker image).
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN groupadd --system --gid 10001 app && useradd --system --uid 10001 --gid app --no-create-home app
WORKDIR /srv
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY alembic.ini ./
COPY migrations ./migrations
COPY app ./app
RUN mkdir -p /data/storage && chown -R app:app /data
ENV STORAGE_DIR=/data/storage

FROM base AS api
USER app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health').status==200 else 1)"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]

# Scanner binaries live outside the application's Python environment.
FROM aquasec/trivy:0.58.1 AS trivy

FROM base AS worker
COPY requirements-scanners.txt .
RUN python -m venv /opt/scanners \
 && /opt/scanners/bin/pip install -r requirements-scanners.txt \
 && ln -s /opt/scanners/bin/checkov /usr/local/bin/checkov \
 && ln -s /opt/scanners/bin/semgrep /usr/local/bin/semgrep \
 && ln -s /opt/scanners/bin/pysemgrep /usr/local/bin/pysemgrep || true
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
ENV SCANNER_HOME=/tmp/scanner-home TRIVY_CACHE_DIR=/tmp/trivy-cache
USER app
CMD ["rq", "worker", "scans", "--with-scheduler", "--url", "redis://redis:6379/0"]

# Command-line scanner for CI pipelines: ghcr.io/dibyogit/cloudguard-cli
#   docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/src" ghcr.io/dibyogit/cloudguard-cli scan . --fail-on high
FROM worker AS cli
USER root
RUN printf '#!/bin/sh\nexec python -m app.cli.main "$@"\n' > /usr/local/bin/cloudguard \
 && chmod 0755 /usr/local/bin/cloudguard \
 && mkdir -p /src
ENV PYTHONPATH=/srv
WORKDIR /src
USER app
HEALTHCHECK NONE
ENTRYPOINT ["cloudguard"]
CMD ["scan", ".", "--fail-on", "high"]

# Default build (no --target): one image with the API, the scanners and the job workers, for
# platforms that build each service from the same Dockerfile without a target (e.g. Render).
# Each service chooses its role with its start command. Docker Compose and CI keep using the
# smaller per-role targets above.
FROM worker AS server
EXPOSE 8000
HEALTHCHECK NONE
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
