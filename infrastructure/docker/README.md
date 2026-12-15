Container images are defined next to their code:

- `backend/Dockerfile` — targets `api` (FastAPI) and `worker` (RQ worker with Trivy, Checkov and Semgrep in an isolated virtualenv)
- `frontend/Dockerfile` — Next.js standalone server

The local stack is wired together in the root `docker-compose.yml`.
