"""Ingestion of results produced by the CloudGuard CLI in the customer's CI or laptop.

Only normalised findings and metadata are received; source files never leave the
customer's environment. See app.services.ingest_service for the validation applied.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.api.deps import get_api_key
from app.db import get_db
from app.models import ApiKey
from app.schemas import IngestRequest, IngestResponse
from app.services.ingest_service import record_cli_scan
from app.services.scan_service import check_quota
from app.services.scoring import grade

router = APIRouter(prefix="/ingest", tags=["ingest"])


@router.post("/scans", response_model=IngestResponse, status_code=status.HTTP_201_CREATED)
def ingest_scan(body: IngestRequest, api_key: ApiKey = Depends(get_api_key), db: Session = Depends(get_db)):
    org = api_key.organization
    check_quota(db, org)
    scan = record_cli_scan(db, org, body, created_by_id=api_key.created_by_id)
    return IngestResponse(
        scan_id=scan.id,
        project_id=scan.project_id,
        security_score=scan.security_score,
        grade=grade(scan.security_score),
        total_findings=scan.total_findings,
        dashboard_path=f"/scans/{scan.id}",
    )
