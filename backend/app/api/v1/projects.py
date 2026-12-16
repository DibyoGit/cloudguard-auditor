import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import repositories as repo
from app.api.deps import AuthContext, get_auth, require_writer
from app.db import get_db
from app.models import Project, Scan
from app.models.enums import ScanStatus
from app.schemas import ProjectCreate, ProjectOut, ProjectUpdate, ScanOut
from app.services.scan_service import scan_out

router = APIRouter(prefix="/projects", tags=["projects"])


def _with_stats(db: Session, projects: list[Project]) -> list[ProjectOut]:
    out = []
    for p in projects:
        count = db.scalar(select(func.count()).select_from(Scan).where(Scan.project_id == p.id)) or 0
        latest = db.scalar(
            select(Scan)
            .where(Scan.project_id == p.id, Scan.organization_id == p.organization_id, Scan.status == ScanStatus.COMPLETED)
            .order_by(Scan.created_at.desc())
            .limit(1)
        )
        item = ProjectOut.model_validate(p)
        item.scan_count = count
        item.latest_score = latest.security_score if latest else None
        item.latest_scan_at = latest.created_at if latest else None
        out.append(item)
    return out


def _get(db: Session, auth: AuthContext, project_id: uuid.UUID) -> Project:
    project = repo.get_project(db, auth.org_id, project_id)
    if project is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")
    return project


@router.get("", response_model=list[ProjectOut])
def list_projects(auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    return _with_stats(db, repo.list_projects(db, auth.org_id))


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(body: ProjectCreate, auth: AuthContext = Depends(require_writer), db: Session = Depends(get_db)):
    name = body.name.strip()
    if repo.get_project_by_name(db, auth.org_id, name):
        raise HTTPException(status.HTTP_409_CONFLICT, "A project with this name already exists")
    project = Project(organization_id=auth.org_id, name=name, description=body.description, client_name=body.client_name)
    db.add(project)
    db.commit()
    return _with_stats(db, [project])[0]


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(project_id: uuid.UUID, auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    return _with_stats(db, [_get(db, auth, project_id)])[0]


@router.patch("/{project_id}", response_model=ProjectOut)
def update_project(
    project_id: uuid.UUID, body: ProjectUpdate, auth: AuthContext = Depends(require_writer), db: Session = Depends(get_db)
):
    project = _get(db, auth, project_id)
    if body.name is not None:
        name = body.name.strip()
        other = repo.get_project_by_name(db, auth.org_id, name)
        if other and other.id != project.id:
            raise HTTPException(status.HTTP_409_CONFLICT, "A project with this name already exists")
        project.name = name
    if body.description is not None:
        project.description = body.description
    if body.client_name is not None:
        project.client_name = body.client_name.strip() or None
    db.commit()
    return _with_stats(db, [project])[0]


@router.get("/{project_id}/scans", response_model=list[ScanOut])
def project_scans(project_id: uuid.UUID, auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    project = _get(db, auth, project_id)
    return [scan_out(s, project.name) for s in repo.list_scans(db, auth.org_id, project.id, limit=100)]
