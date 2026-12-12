"""HTTP Gateway for File Vault Driver (Layer 2): AEAD upload & 60-second HMAC-signed viewing."""

from __future__ import annotations

import hashlib
import hmac
import os
from datetime import datetime, timedelta, timezone
import time
from pathlib import Path
from typing import Literal
from uuid import UUID

from fastapi import FastAPI, File, Form, Header, HTTPException, Query, UploadFile, status
from fastapi.responses import Response

from src.drivers.file_vault import FileVaultDriver


def sign_vault_url(file_id: UUID, secret: bytes, expires_at: int) -> str:
    """Compute hex HMAC-SHA256 signature binding file_id and expiry timestamp."""
    payload = f"{file_id}:{expires_at}".encode("ascii")
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


def verify_vault_signature(file_id: UUID, secret: bytes, expires_at: int, sig: str, now_ts: int | None = None) -> bool:
    """Verify HMAC signature and ensure the 60-second signed link has not expired."""
    current = int(time.time()) if now_ts is None else now_ts
    if expires_at < current:
        return False
    expected = sign_vault_url(file_id, secret, expires_at)
    return hmac.compare_digest(expected, sig)


def create_vault_app(
    vault: FileVaultDriver,
    signing_secret: bytes,
    internal_token: str,
) -> FastAPI:
    """Build isolated Layer-2 File Vault HTTP service for encrypted uploads and 60s signed views."""
    app = FastAPI(title="CMSAstro File Vault Driver (Layer 2)", version="0.8.0")
    file_meta: dict[UUID, tuple[str, str]] = {}  # file_id -> (file_class, mime_type)

    def _require_internal(x_vault_token: str = Header(..., alias="X-Vault-Token")) -> None:
        if not hmac.compare_digest(x_vault_token, internal_token):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid vault token")

    @app.get("/health")
    async def health() -> dict[str, str]:
        """Liveness probe for File Vault container."""
        return {"status": "ok"}

    @app.post("/vault/upload")
    async def upload_file(
        file_id: UUID = Form(...),
        file_class: Literal["pii_vault", "event_ttl"] = Form(...),
        mime_type: str = Form(default="application/pdf"),
        ttl_days: int = Form(default=30),
        file: UploadFile = File(...),
        x_vault_token: str = Header(..., alias="X-Vault-Token"),
    ) -> dict[str, str | int]:
        """Store uploaded bytes encrypted (Class 1 AEAD) or with TTL metadata (Class 2)."""
        _require_internal(x_vault_token)
        raw = await file.read()
        if not raw:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Empty file")
        exp_dt = datetime.now(timezone.utc) + timedelta(days=ttl_days) if file_class == "event_ttl" else None
        vault.store_file(str(file_id), file_class, raw, expires_at=exp_dt)
        file_meta[file_id] = (file_class, mime_type)
        return {"file_id": str(file_id), "file_class": file_class, "size_bytes": len(raw)}

    @app.post("/vault/sign")
    async def issue_signed_view(
        file_id: UUID = Form(...),
        ttl_sec: int = Form(default=60),
        x_vault_token: str = Header(..., alias="X-Vault-Token"),
    ) -> dict[str, str | int]:
        """Mint a short-lived (max 120s, default 60s) HMAC-signed view URL."""
        _require_internal(x_vault_token)
        bounded_ttl = max(10, min(120, ttl_sec))
        exp = int(time.time()) + bounded_ttl
        sig = sign_vault_url(file_id, signing_secret, exp)
        return {
            "file_id": str(file_id),
            "signed_path": f"/vault/view/{file_id}?exp={exp}&sig={sig}",
            "expires_at": exp,
        }

    @app.get("/vault/view/{file_id}")
    async def view_file(
        file_id: UUID,
        exp: int = Query(...),
        sig: str = Query(...),
        file_class: Literal["pii_vault", "event_ttl"] = Query(default="pii_vault"),
    ) -> Response:
        """Verify 60s HMAC signature, decrypt in memory, and stream file with no-store headers."""
        if not verify_vault_signature(file_id, signing_secret, exp, sig):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Signed URL expired or invalid")
        meta = file_meta.get(file_id)
        active_class = meta[0] if meta else file_class
        mime_type = meta[1] if meta else "application/octet-stream"
        try:
            data = vault.read_file(str(file_id), active_class)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found") from exc
        return Response(
            content=data,
            media_type=mime_type,
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate",
                "X-Content-Type-Options": "nosniff",
            },
        )

    return app


def _lazy_vault_app() -> FastAPI:
    """Create production File Vault HTTP app from environment variables."""
    import base64

    key_b64 = os.environ.get("PII_MASTER_KEY_V1", "").strip()
    token = os.environ.get("VAULT_INTERNAL_TOKEN", "").strip()
    if not key_b64 or not token:
        raise RuntimeError("PII_MASTER_KEY_V1 and VAULT_INTERNAL_TOKEN are required.")
    key = base64.b64decode(key_b64)
    root = Path(os.environ.get("FILE_VAULT_ROOT", "/var/lib/olympiad_vault"))
    vault = FileVaultDriver(root, key)
    return create_vault_app(vault=vault, signing_secret=hashlib.sha256(key + b":vault-sign").digest(), internal_token=token)
