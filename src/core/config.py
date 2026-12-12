"""Fail-closed runtime configuration loader for Minimal Core."""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class CoreSettings:
    """Validated Core environment settings loaded at startup."""

    database_url: str
    pii_master_key: bytes
    pii_key_version: int
    log_port_host: str
    log_port_port: int
    session_ttl_hours: int = 24
    cookie_domain: str | None = None

    @classmethod
    def from_env(cls) -> CoreSettings:
        """Load settings from environment variables and fail closed if secrets are missing."""
        db_url = os.environ.get("DATABASE_URL", "").strip()
        if not db_url:
            raise RuntimeError("DATABASE_URL is required (run scripts/init_env.py).")

        key_b64 = os.environ.get("PII_MASTER_KEY_V1", "").strip()
        if not key_b64:
            raise RuntimeError("PII_MASTER_KEY_V1 is required (run scripts/init_env.py).")

        try:
            key_bytes = base64.b64decode(key_b64)
        except Exception as exc:
            raise RuntimeError("PII_MASTER_KEY_V1 must be valid base64.") from exc

        if len(key_bytes) != 32:
            raise RuntimeError("PII_MASTER_KEY_V1 must decode to exactly 32 bytes (AES-256).")

        raw_cookie_domain = os.environ.get("COOKIE_DOMAIN", "").strip()
        return cls(
            database_url=db_url,
            pii_master_key=key_bytes,
            pii_key_version=int(os.environ.get("PII_ACTIVE_KEY_VERSION", "1")),
            log_port_host=os.environ.get("LOG_PORT_HOST", "0.0.0.0"),
            log_port_port=int(os.environ.get("LOG_PORT_PORT", "9100")),
            cookie_domain=raw_cookie_domain or None,
        )
