"""Ingestion of results produced by the CloudGuard CLI in the customer's CI or laptop.

Only normalised findings and metadata are received; source files never leave the
customer's environment. See app.services.ingest_service for the validation applied.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_api_key
from app.cloud.snapshot import SnapshotError, validate
from app.core.config import get_settings
from app.db import get_db
from app.models import ApiKey, CustomerAccount
from app.models.enums import AccountStatus, Provider, ScanSource, ScanStatus
from app.schemas import IngestRequest, IngestResponse
from app.services import audit
from app.services.assessment_service import create_scans, process_snapshot
from app.services.ingest_service import record_cli_scan
from app.services.scan_service import check_quota
from app.services.scoring import grade


def _limit_body(request: Request) -> None:
    if "transfer-encoding" in request.headers and "content-length" not in request.headers:
        raise HTTPException(status.HTTP_411_LENGTH_REQUIRED, "Content-Length is required")
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > get_settings().max_snapshot_bytes:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "Request body too large")


router = APIRouter(prefix="/ingest", tags=["ingest"], dependencies=[Depends(_limit_body)])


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


# --- customer-side collector snapshots ----------------------------------------------------------
class SnapshotIngest(BaseModel):
    schema_version: int = Field(ge=1, le=1)
    kind: str = Field(pattern=r"^(aws|gcp|kubernetes|terraform)$")
    account: str = Field(min_length=1, max_length=200, description="name of the account / cluster as registered in CloudGuard")
    tool: str | None = Field(default=None, max_length=100)
    snapshot: dict


class SnapshotIngestResponse(BaseModel):
    account_id: uuid.UUID
    assessments: list[dict]


@router.post("/snapshots", response_model=SnapshotIngestResponse, status_code=status.HTTP_201_CREATED)
def ingest_snapshot(request: Request, body: SnapshotIngest, api_key: ApiKey = Depends(get_api_key), db: Session = Depends(get_db)):
    """Evaluates a read-only snapshot collected in the customer's environment (`cloudguard collect ...`).

    The snapshot is untrusted data: it is size-limited, sanitised and only read by rule functions."""
    org = api_key.organization
    account = db.scalar(select(CustomerAccount).where(CustomerAccount.organization_id == org.id, CustomerAccount.name == body.account))
    if account is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"No account named '{body.account}'. Add it in CloudGuard (Cloud accounts) first.")
    if account.status == AccountStatus.DISABLED:
        raise HTTPException(status.HTTP_409_CONFLICT, "The account is disabled")
    if body.kind == "kubernetes" and account.provider != Provider.KUBERNETES:
        raise HTTPException(status.HTTP_409_CONFLICT, "Kubernetes snapshots must target a Kubernetes cluster account")
    if body.kind == "aws" and account.provider != Provider.AWS:
        raise HTTPException(status.HTTP_409_CONFLICT, "AWS snapshots must target an AWS account")
    if body.kind == "gcp" and account.provider != Provider.GCP:
        raise HTTPException(status.HTTP_409_CONFLICT, "GCP snapshots must target a GCP project")
    try:
        snapshot = validate(body.kind, body.snapshot)
    except SnapshotError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None
    if body.kind == "aws" and account.external_account_id and snapshot.get("account_id") not in (None, account.external_account_id):
        raise HTTPException(status.HTTP_409_CONFLICT, "The snapshot is from a different AWS account than the one registered")
    if body.kind == "gcp" and account.external_account_id and (snapshot.get("project") or {}).get("id") != account.external_account_id:
        raise HTTPException(status.HTTP_409_CONFLICT, "The snapshot is from a different GCP project than the one registered")
    scans = create_scans(db, org, account, body.kind, ScanSource.COLLECTOR, api_key.created_by_id, status_=ScanStatus.RUNNING)
    process_snapshot(db, account, body.kind, snapshot, scans)
    audit.record(db, "ingest.snapshot", org_id=org.id, actor_type="API_KEY", actor_label=f"api-key:{api_key.prefix}", request=request,
                 target_type="account", target_id=account.id, details={"kind": body.kind}, commit=True)
    return SnapshotIngestResponse(account_id=account.id, assessments=[
        {"scan_id": str(s.id), "module": s.module, "score": s.security_score, "findings": s.total_findings,
         "dashboard_path": f"/scans/{s.id}"} for s in scans])
