"""SOC 2 technical readiness: controls, ownership, evidence register and export."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import uuid
import zipfile
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import repositories as repo
from app.api.deps import AuthContext, require_module
from app.compliance import engine
from app.compliance.soc2 import CONTROL_INDEX, DISCLAIMER, EVIDENCE
from app.core.config import get_settings
from app.db import get_db
from app.models import ControlState, Evidence, User
from app.models.enums import ControlStatus, EvidenceSource, Module
from app.services import audit
from app.services.storage import get_storage

router = APIRouter(tags=["compliance"])
reader = require_module(Module.COMPLIANCE)
writer = require_module(Module.COMPLIANCE, write=True)

# extension -> (content type, magic prefix or None for UTF-8 text)
ALLOWED = {
    ".pdf": ("application/pdf", b"%PDF-"),
    ".png": ("image/png", b"\x89PNG\r\n\x1a\n"),
    ".jpg": ("image/jpeg", b"\xff\xd8\xff"),
    ".jpeg": ("image/jpeg", b"\xff\xd8\xff"),
    ".docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", b"PK\x03\x04"),
    ".xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", b"PK\x03\x04"),
    ".txt": ("text/plain", None),
    ".md": ("text/markdown", None),
    ".csv": ("text/csv", None),
    ".json": ("application/json", None),
}
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._ -]")


def _evidence_state(e) -> dict:
    return {"key": e.key, "title": e.title, "automated": e.automated, "freshness_days": e.freshness_days, "state": e.state,
            "latest_id": str(e.latest_id) if e.latest_id else None, "collected_at": e.collected_at.isoformat() if e.collected_at else None,
            "version": e.version, "age_days": e.age_days, "guidance": e.guidance}


def _control_dict(r: engine.ControlResult) -> dict:
    return {"id": r.id, "category": r.category, "title": r.title, "description": r.description, "status": r.status,
            "computed_status": r.computed_status, "assessed": r.assessed, "open_findings": len(r.findings), "findings": r.findings,
            "evidence": [_evidence_state(e) for e in r.evidence], "owner_id": str(r.owner_id) if r.owner_id else None,
            "owner_name": r.owner_name, "override_reason": r.override_reason, "notes": r.notes, "guidance": r.guidance}


@router.get("/compliance/soc2")
def soc2(auth: AuthContext = Depends(reader), db: Session = Depends(get_db)):
    results = engine.evaluate(db, auth.org_id)
    return {"summary": engine.summary(results), "controls": [{k: v for k, v in _control_dict(r).items() if k != "findings"} for r in results]}


@router.get("/compliance/soc2/controls/{control_id}")
def soc2_control(control_id: str, auth: AuthContext = Depends(reader), db: Session = Depends(get_db)):
    if control_id not in CONTROL_INDEX:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Unknown control")
    result = next(r for r in engine.evaluate(db, auth.org_id) if r.id == control_id)
    return {**_control_dict(result), "disclaimer": DISCLAIMER}


class ControlUpdate(BaseModel):
    owner_id: uuid.UUID | None = None
    owner_name: str | None = Field(default=None, max_length=200)
    status_override: ControlStatus | None = None
    override_reason: str | None = Field(default=None, max_length=2000)
    notes: str | None = Field(default=None, max_length=5000)


@router.patch("/compliance/soc2/controls/{control_id}")
def update_control(control_id: str, body: ControlUpdate, request: Request, auth: AuthContext = Depends(writer), db: Session = Depends(get_db)):
    if control_id not in CONTROL_INDEX:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Unknown control")
    changes = body.model_dump(exclude_unset=True)
    if "status_override" in changes and body.status_override and not (body.override_reason or "").strip():
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Explain why the status is overridden")
    state = db.scalar(select(ControlState).where(ControlState.organization_id == auth.org_id, ControlState.control_id == control_id))
    if state is None:
        state = ControlState(organization_id=auth.org_id, framework="SOC2", control_id=control_id)
        db.add(state)
    if "owner_id" in changes:
        if body.owner_id and repo.get_membership(db, body.owner_id, auth.org_id) is None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "The owner must be a member of this organization")
        state.owner_id = body.owner_id
        owner = db.get(User, body.owner_id) if body.owner_id else None
        state.owner_name = (owner.full_name or owner.email) if owner else None
    if "owner_name" in changes and "owner_id" not in changes:
        state.owner_name = body.owner_name
    for field in ("status_override", "override_reason", "notes"):
        if field in changes:
            setattr(state, field, changes[field])
    state.updated_at, state.updated_by_id = datetime.now(UTC), auth.user.id
    audit.record(db, "control.updated", org_id=auth.org_id, user=auth.user, request=request, target_type="control", target_id=control_id,
                 details={"fields": sorted(changes), "status_override": body.status_override})
    db.commit()
    return soc2_control(control_id, auth, db)


# --- evidence -----------------------------------------------------------------------------
class EvidenceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    evidence_key: str
    title: str
    description: str | None
    source: str
    control_ids: list[str]
    account_id: uuid.UUID | None
    scan_id: uuid.UUID | None
    version: int
    file_name: str | None
    content_type: str | None
    sha256: str | None
    file_size: int | None
    collected_at: datetime
    collected_by_id: uuid.UUID | None


class EvidenceDetail(EvidenceOut):
    content: dict | None


@router.get("/evidence/catalog")
def evidence_catalog(auth: AuthContext = Depends(reader)):
    controls_by_key: dict[str, list[str]] = {}
    for c in CONTROL_INDEX.values():
        for k in c.evidence:
            controls_by_key.setdefault(k, []).append(c.id)
    return [{"key": e.key, "title": e.title, "automated": e.automated, "freshness_days": e.freshness_days, "guidance": e.guidance,
             "sources": list(e.satisfied_by()), "controls": controls_by_key.get(e.key, [])} for e in EVIDENCE.values()]


@router.get("/evidence", response_model=list[EvidenceOut])
def list_evidence(key: str | None = None, latest_only: bool = False, limit: int = Query(500, ge=1, le=2000),
                  auth: AuthContext = Depends(reader), db: Session = Depends(get_db)):
    stmt = select(Evidence).where(Evidence.organization_id == auth.org_id)
    if key:
        # A provider-neutral requirement key (e.g. cloud.iam_inventory) lists its AWS and GCP evidence too.
        keys = EVIDENCE[key].satisfied_by() if key in EVIDENCE else (key,)
        stmt = stmt.where(Evidence.evidence_key.in_(keys))
    rows = list(db.scalars(stmt.order_by(Evidence.collected_at.desc()).limit(limit)))
    if latest_only:
        seen, out = set(), []
        for r in rows:
            if r.evidence_key not in seen:
                seen.add(r.evidence_key)
                out.append(r)
        rows = out
    return rows


def _owned_evidence(db: Session, auth: AuthContext, evidence_id: uuid.UUID) -> Evidence:
    row = db.scalar(select(Evidence).where(Evidence.id == evidence_id, Evidence.organization_id == auth.org_id))
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Evidence not found")
    return row


@router.get("/evidence/{evidence_id}", response_model=EvidenceDetail)
def get_evidence(evidence_id: uuid.UUID, auth: AuthContext = Depends(reader), db: Session = Depends(get_db)):
    return _owned_evidence(db, auth, evidence_id)


def validate_evidence_file(name: str, data: bytes) -> tuple[str, str]:
    """Returns (safe file name, content type). Content type comes from our allow-list, never the client."""
    clean = _SAFE_NAME.sub("_", (name or "evidence").replace("\\", "/").split("/")[-1])[:120] or "evidence"
    ext = ("." + clean.rsplit(".", 1)[-1].lower()) if "." in clean else ""
    if ext not in ALLOWED:
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, f"Allowed file types: {', '.join(sorted(ALLOWED))}")
    ctype, magic = ALLOWED[ext]
    if magic is not None:
        if not data.startswith(magic):
            raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "The file content does not match its extension")
    else:
        if b"\x00" in data:
            raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "Text evidence must be UTF-8 text")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "Text evidence must be UTF-8 text") from None
    return clean, ctype


@router.post("/evidence", response_model=EvidenceOut, status_code=status.HTTP_201_CREATED)
async def upload_evidence(
    request: Request,
    file: UploadFile = File(...),
    evidence_key: str = Form(..., max_length=100),
    title: str | None = Form(None, max_length=300),
    description: str | None = Form(None, max_length=5000),
    control_ids: str | None = Form(None, max_length=500, description="comma-separated, e.g. CC6.3,CC7.4"),
    auth: AuthContext = Depends(writer),
    db: Session = Depends(get_db),
):
    """Manual evidence (policies, access reviews, restore tests). Stored as-is, never opened or executed by the server."""
    limit = get_settings().max_evidence_bytes
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, f"Evidence files are limited to {limit // (1024 * 1024)} MB")
    if not data:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "The file is empty")
    if not re.fullmatch(r"[a-z0-9_.-]{3,100}", evidence_key):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "evidence_key may contain lower-case letters, digits, '.', '_' and '-'")
    controls = [c.strip() for c in (control_ids or "").split(",") if c.strip()]
    unknown = [c for c in controls if c not in CONTROL_INDEX]
    if unknown:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"Unknown control(s): {', '.join(unknown)}")
    if not controls:
        controls = [c.id for c in CONTROL_INDEX.values()
                    if any(evidence_key == k or evidence_key in EVIDENCE[k].satisfied_by() for k in c.evidence)]
    name, ctype = validate_evidence_file(file.filename or "evidence", data)
    previous = db.scalar(select(Evidence).where(Evidence.organization_id == auth.org_id, Evidence.evidence_key == evidence_key)
                         .order_by(Evidence.version.desc()).limit(1))
    key = f"{auth.org_id}/evidence/{uuid.uuid4().hex}"
    get_storage().save(key, data)
    row = Evidence(
        organization_id=auth.org_id, evidence_key=evidence_key, title=(title or EVIDENCE.get(evidence_key, None) and EVIDENCE[evidence_key].title or name)[:300],
        description=description, source=EvidenceSource.MANUAL, control_ids=controls, version=(previous.version + 1) if previous else 1,
        storage_key=key, file_name=name, content_type=ctype, sha256=hashlib.sha256(data).hexdigest(), file_size=len(data),
        collected_by_id=auth.user.id,
    )
    db.add(row)
    db.flush()
    audit.record(db, "evidence.uploaded", org_id=auth.org_id, user=auth.user, request=request, target_type="evidence", target_id=row.id,
                 details={"evidence_key": evidence_key, "size": len(data), "version": row.version})
    db.commit()
    return row


@router.get("/evidence/{evidence_id}/download")
def download_evidence(evidence_id: uuid.UUID, request: Request, auth: AuthContext = Depends(reader), db: Session = Depends(get_db)):
    row = _owned_evidence(db, auth, evidence_id)
    if row.storage_key:
        data, ctype, name = get_storage().read(row.storage_key), row.content_type or "application/octet-stream", row.file_name or "evidence"
    else:
        data = json.dumps(row.content or {}, indent=2, default=str).encode()
        ctype, name = "application/json", f"{row.evidence_key}-v{row.version}.json"
    audit.record(db, "evidence.downloaded", org_id=auth.org_id, user=auth.user, request=request, target_type="evidence", target_id=row.id,
                 commit=True)
    return Response(data, media_type=ctype, headers={"Content-Disposition": f'attachment; filename="{name}"', "X-Content-Type-Options": "nosniff"})


@router.delete("/evidence/{evidence_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_evidence(evidence_id: uuid.UUID, request: Request, auth: AuthContext = Depends(writer), db: Session = Depends(get_db)):
    row = _owned_evidence(db, auth, evidence_id)
    if row.source != EvidenceSource.MANUAL or not auth.is_admin:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only admins can delete manual evidence; automated evidence follows retention")
    if row.storage_key:
        get_storage().path(row.storage_key).unlink(missing_ok=True)
    audit.record(db, "evidence.deleted", org_id=auth.org_id, user=auth.user, request=request, target_type="evidence", target_id=row.id,
                 details={"evidence_key": row.evidence_key, "version": row.version})
    db.delete(row)
    db.commit()


@router.get("/compliance/soc2/export")
def export_soc2(request: Request, all_versions: bool = False, auth: AuthContext = Depends(reader), db: Session = Depends(get_db)):
    """ZIP bundle for auditors: README with scope and disclaimer, control matrix (CSV + JSON) and evidence files."""
    results = engine.evaluate(db, auth.org_id)
    summary = engine.summary(results)
    rows = list(db.scalars(select(Evidence).where(Evidence.organization_id == auth.org_id).order_by(Evidence.collected_at.desc())))
    if not all_versions:
        seen, latest = set(), []
        for r in rows:
            if r.evidence_key not in seen:
                seen.add(r.evidence_key)
                latest.append(r)
        rows = latest
    buf = io.BytesIO()
    storage = get_storage()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("README.txt", (
            f"SOC 2 technical evidence export\nOrganization: {auth.organization.name}\nGenerated: {datetime.now(UTC).isoformat()}\n"
            f"Generated by: {auth.user.email}\nReadiness indicator: {summary['readiness_pct']}%\n\n{DISCLAIMER}\n\n"
            "controls.csv / controls.json: control status, owners and evidence state.\n"
            "evidence/: automated evidence (JSON, generated by CloudGuard assessments) and uploaded evidence files.\n"
            "manifest.json: SHA-256 of every evidence file for integrity checks.\n"))
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["control", "category", "title", "status", "computed_status", "owner", "open_findings", "evidence", "override_reason", "notes"])
        for r in results:
            w.writerow([r.id, r.category, r.title, r.status, r.computed_status, r.owner_name or "", len(r.findings),
                        "; ".join(f"{e.key}={e.state}" for e in r.evidence), r.override_reason or "", r.notes or ""])
        z.writestr("controls.csv", out.getvalue())
        z.writestr("controls.json", json.dumps({"summary": summary, "controls": [_control_dict(r) for r in results]}, indent=2, default=str))
        manifest = []
        for r in rows:
            if r.storage_key:
                try:
                    data = storage.read(r.storage_key)
                except OSError:
                    continue
                path = f"evidence/{r.evidence_key}/v{r.version}-{r.file_name}"
            else:
                data = json.dumps({"evidence_key": r.evidence_key, "title": r.title, "collected_at": r.collected_at.isoformat(),
                                   "version": r.version, "content": r.content}, indent=2, default=str).encode()
                path = f"evidence/{r.evidence_key}/v{r.version}.json"
            z.writestr(path, data)
            manifest.append({"path": path, "evidence_key": r.evidence_key, "source": r.source, "version": r.version,
                             "collected_at": r.collected_at.isoformat(), "sha256": hashlib.sha256(data).hexdigest()})
        z.writestr("manifest.json", json.dumps(manifest, indent=2))
    audit.record(db, "compliance.exported", org_id=auth.org_id, user=auth.user, request=request, details={"files": len(rows)}, commit=True)
    name = f"soc2-evidence-{datetime.now(UTC):%Y%m%d}.zip"
    return Response(buf.getvalue(), media_type="application/zip", headers={"Content-Disposition": f'attachment; filename="{name}"'})
