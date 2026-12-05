#!/usr/bin/env python3
"""Generate a secure .env file with random PostgreSQL credentials and AEAD master key."""

from __future__ import annotations

import argparse
import base64
import os
import secrets
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ENV_PATH = REPO_ROOT / ".env"


def build_env_content() -> str:
    """Create fresh cryptographically strong secrets for .env."""
    db_name = "olympiad"
    db_user = "core_" + secrets.token_hex(4)
    db_pass = secrets.token_urlsafe(32)
    master_key = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    lines = [
        f"POSTGRES_DB={db_name}",
        f"POSTGRES_USER={db_user}",
        f"POSTGRES_PASSWORD={db_pass}",
        f"DATABASE_URL=postgresql://{db_user}:{db_pass}@postgres:5432/{db_name}",
        "",
        "# AEAD Master Key (32 bytes base64) — BACK UP SEPARATELY FROM DB DUMPS!",
        f"PII_MASTER_KEY_V1={master_key}",
        "PII_ACTIVE_KEY_VERSION=1",
        "",
        "# Public domain for Caddy automatic HTTPS (set your domain for TLS)",
        "DOMAIN=:80",
        "COOKIE_SECURE=true",
        "",
        "# Log Port & File Vault",
        "LOG_PORT_HOST=0.0.0.0",
        "LOG_PORT_PORT=9100",
        "EXTERNAL_AUDITOR_ENABLED=false",
        "EXTERNAL_AUDITOR_URL=",
        "FILE_VAULT_ROOT=/var/lib/olympiad_vault",
        "",
    ]
    return chr(10).join(lines)


def main() -> int:
    """Write .env with chmod 0600 unless it already exists (use --force to overwrite)."""
    parser = argparse.ArgumentParser(description="Generate secure .env for Olympiad Core.")
    parser.add_argument("--force", action="store_true", help="Overwrite existing .env")
    args = parser.parse_args()

    if ENV_PATH.exists() and not args.force:
        print(f"REFUSED: {ENV_PATH} already exists. Use --force to overwrite.", file=sys.stderr)
        return 1

    ENV_PATH.write_text(build_env_content(), encoding="utf-8")
    os.chmod(ENV_PATH, 0o600)
    print(f"OK: generated {ENV_PATH} (permissions 0600). Save PII_MASTER_KEY_V1 offline!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
