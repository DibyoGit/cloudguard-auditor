"""Organization settings: CI/CLI API keys and white-label report branding."""

from __future__ import annotations

import io
import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, File, HTTPException, Response, UploadFile, status
from sqlalchemy.orm import Session

from app import repositories as repo
from app.api.deps import AuthContext, get_auth, require_writer
from app.core.plans import limits_for
from app.core.security import generate_api_key
from app.db import get_db
from app.models import ApiKey, Organization
from app.schemas import ApiKeyCreate, ApiKeyCreated, ApiKeyOut, BrandingOut, BrandingUpdate
from app.services.storage import get_storage

router = APIRouter(tags=["settings"])

MAX_ACTIVE_KEYS = 20
MAX_LOGO_BYTES = 500 * 1024
MAX_LOGO_PIXELS = 4000 * 4000


# --- API keys ------------------------------------------------------------------------
@router.get("/api-keys", response_model=list[ApiKeyOut])
def list_api_keys(auth: AuthContext = Depends(get_auth), db: Session = Depends(get_db)):
    return repo.list_api_keys(db, auth.org_id)


@router.post("/api-keys", response_model=ApiKeyCreated, status_code=status.HTTP_201_CREATED)
def create_api_key(body: ApiKeyCreate, auth: AuthContext = Depends(require_writer), db: Session = Depends(get_db)):
    active = [k for k in repo.list_api_keys(db, auth.org_id) if k.revoked_at is None]
    if len(active) >= MAX_ACTIVE_KEYS:
        raise HTTPException(status.HTTP_409_CONFLICT, f"At most {MAX_ACTIVE_KEYS} active API keys; revoke one first")
    key, prefix, key_hash = generate_api_key()
    api_key = ApiKey(
        organization_id=auth.org_id, name=body.name.strip(), prefix=prefix, key_hash=key_hash, created_by_id=auth.user.id
    )
    db.add(api_key)
    db.commit()
    return ApiKeyCreated(**ApiKeyOut.model_validate(api_key).model_dump(), key=key)


@router.delete("/api-keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_api_key(key_id: uuid.UUID, auth: AuthContext = Depends(require_writer), db: Session = Depends(get_db)):
    api_key = repo.get_api_key(db, auth.org_id, key_id)
    if api_key is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "API key not found")
    if api_key.revoked_at is None:
        api_key.revoked_at = datetime.now(UTC)
        db.commit()


# --- branding ------------------------------------------------------------------------
def _branding(org: Organization) -> BrandingOut:
    return BrandingOut(
        brand_name=org.brand_name,
        brand_color=org.brand_color,
        has_logo=bool(org.brand_logo_key),
        available=limits_for(org.plan).white_label,
    )


def _require_white_label(auth: AuthContext) -> None:
    if not limits_for(auth.organization.plan).white_label:
        raise HTTPException(status.HTTP_402_PAYMENT_REQUIRED, "White-label reports are part of the Professional plan")


def _logo_key(org_id: uuid.UUID) -> str:
    return f"{org_id}/branding/logo"


@router.get("/branding", response_model=BrandingOut)
def get_branding(auth: AuthContext = Depends(get_auth)):
    return _branding(auth.organization)


@router.put("/branding", response_model=BrandingOut)
def update_branding(body: BrandingUpdate, auth: AuthContext = Depends(require_writer), db: Session = Depends(get_db)):
    _require_white_label(auth)
    org = auth.organization
    org.brand_name = (body.brand_name or "").strip() or None
    org.brand_color = body.brand_color.upper() if body.brand_color else None
    db.commit()
    return _branding(org)


@router.put("/branding/logo", response_model=BrandingOut)
async def upload_logo(
    file: UploadFile = File(...), auth: AuthContext = Depends(require_writer), db: Session = Depends(get_db)
):
    _require_white_label(auth)
    data = await file.read(MAX_LOGO_BYTES + 1)
    if len(data) > MAX_LOGO_BYTES:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "The logo must be at most 500 KB")
    png = normalize_logo(data)
    org = auth.organization
    key = _logo_key(org.id)
    get_storage().save(key, png)
    org.brand_logo_key = key
    db.commit()
    return _branding(org)


@router.get("/branding/logo")
def get_logo(auth: AuthContext = Depends(get_auth)):
    key = auth.organization.brand_logo_key
    if not key or not get_storage().exists(key):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No logo uploaded")
    return Response(get_storage().read(key), media_type="image/png", headers={"Cache-Control": "no-store"})


@router.delete("/branding/logo", response_model=BrandingOut)
def delete_logo(auth: AuthContext = Depends(require_writer), db: Session = Depends(get_db)):
    org = auth.organization
    if org.brand_logo_key:
        path = get_storage().path(org.brand_logo_key)
        path.unlink(missing_ok=True)
        org.brand_logo_key = None
        db.commit()
    return _branding(org)


def normalize_logo(data: bytes) -> bytes:
    """Decodes a PNG/JPEG logo and re-encodes it as a fresh PNG (drops metadata and any trailing payload)."""
    from PIL import Image, UnidentifiedImageError

    Image.MAX_IMAGE_PIXELS = MAX_LOGO_PIXELS
    try:
        # Only the PNG and JPEG decoders may run on uploaded bytes (no TIFF or other plugins).
        with Image.open(io.BytesIO(data), formats=["PNG", "JPEG"]) as img:
            if img.format not in ("PNG", "JPEG"):
                raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "The logo must be a PNG or JPEG image")
            img.load()
            img = img.convert("RGBA")
            img.thumbnail((800, 300))
            out = io.BytesIO()
            img.save(out, format="PNG", optimize=True)
            return out.getvalue()
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError, ValueError):
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "The logo must be a valid PNG or JPEG image") from None
