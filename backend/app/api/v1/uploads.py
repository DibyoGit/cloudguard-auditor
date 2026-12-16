"""Create a scan from uploaded files. The request returns immediately; the worker scans."""

import uuid

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy.orm import Session

from app import repositories as repo
from app.api.deps import AuthContext, require_writer
from app.core.config import get_settings
from app.db import get_db
from app.models.enums import ScanType
from app.schemas import ScanDetail
from app.services.scan_service import create_scan, scan_detail
from app.services.uploads import UploadError, validate_uploads

router = APIRouter(tags=["scans"])


@router.post("/scans", response_model=ScanDetail, status_code=status.HTTP_202_ACCEPTED)
async def upload_and_scan(
    project_id: uuid.UUID = Form(...),
    scan_type: ScanType = Form(ScanType.AUTO),
    profile: str = Form("full", pattern=r"^(full|cloud|app|cicd)$"),
    files: list[UploadFile] = File(...),
    auth: AuthContext = Depends(require_writer),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    project = repo.get_project(db, auth.org_id, project_id)
    if project is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")
    if len(files) > settings.max_files_per_scan:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"At most {settings.max_files_per_scan} files per scan")

    raw: list[tuple[str, bytes]] = []
    for upload in files:
        # read at most limit+1 bytes so an oversized upload is rejected without buffering it all
        data = await upload.read(settings.max_upload_bytes + 1)
        await upload.close()
        raw.append((upload.filename or "unnamed", data))
    try:
        validated = validate_uploads(raw, scan_type)
    except UploadError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from None

    scan = create_scan(db, org=auth.organization, user=auth.user, project=project, scan_type=scan_type, files=validated, profile=profile)
    db.refresh(scan)
    return scan_detail(db, scan)
