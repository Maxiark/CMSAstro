"""Two-class centralized File Vault Driver (Class 1: AEAD PII Vault, Class 2: Event TTL cache)."""

from __future__ import annotations

import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class FileExpiredError(FileNotFoundError):
    """Raised when an event_ttl file has passed its expiration timestamp."""


class FileVaultDriver:
    """Stores Class 1 PII files encrypted at-rest (AES-256-GCM) and manages Class 2 TTL expiry."""

    def __init__(self, vault_root: Path, master_key: bytes) -> None:
        """Initialize separate pii/ and ttl/ storage directories with a 32-byte AEAD key."""
        if len(master_key) != 32:
            raise ValueError("FileVaultDriver requires a 32-byte AES-256 master key.")
        self.root = vault_root
        self.pii_dir = vault_root / "pii"
        self.ttl_dir = vault_root / "ttl"
        self.pii_dir.mkdir(parents=True, exist_ok=True)
        self.ttl_dir.mkdir(parents=True, exist_ok=True)
        self._aes = AESGCM(master_key)

    def store_file(
        self,
        file_id: str,
        file_class: Literal["pii_vault", "event_ttl"],
        content: bytes,
        expires_at: datetime | None = None,
    ) -> Path:
        """Save file bytes under opaque file_id (no original filename); encrypt if pii_vault."""
        if file_class == "pii_vault":
            nonce = secrets.token_bytes(12)
            aad = f"file:{file_id}".encode("utf-8")
            encrypted = nonce + self._aes.encrypt(nonce, content, aad)
            target = self.pii_dir / f"{file_id}.enc"
            target.write_bytes(encrypted)
            os.chmod(target, 0o600)
            return target

        if expires_at is None:
            raise ValueError("event_ttl files must specify expires_at.")
        target = self.ttl_dir / f"{file_id}.bin"
        meta_path = self.ttl_dir / f"{file_id}.meta.json"
        target.write_bytes(content)
        meta_path.write_text(
            json.dumps({"file_id": file_id, "expires_at": expires_at.isoformat()}),
            encoding="utf-8",
        )
        return target

    def read_file(self, file_id: str, file_class: Literal["pii_vault", "event_ttl"], now: datetime | None = None) -> bytes:
        """Decrypt and return a Class 1 file, or return a non-expired Class 2 file."""
        if file_class == "pii_vault":
            target = self.pii_dir / f"{file_id}.enc"
            raw = target.read_bytes()
            nonce, ciphertext = raw[:12], raw[12:]
            return self._aes.decrypt(nonce, ciphertext, f"file:{file_id}".encode("utf-8"))

        target = self.ttl_dir / f"{file_id}.bin"
        meta_path = self.ttl_dir / f"{file_id}.meta.json"
        meta = json.loads(meta_path.read_text("utf-8"))
        exp = datetime.fromisoformat(meta["expires_at"])
        current = now or datetime.now(timezone.utc)
        if current >= exp:
            raise FileExpiredError(f"TTL file '{file_id}' expired at {exp.isoformat()}.")
        return target.read_bytes()

    def purge_expired(self, now: datetime | None = None) -> int:
        """Delete expired Class 2 (event_ttl) files; Class 1 (pii_vault) files are never purged."""
        current = now or datetime.now(timezone.utc)
        removed = 0
        for meta_path in list(self.ttl_dir.glob("*.meta.json")):
            meta = json.loads(meta_path.read_text("utf-8"))
            exp = datetime.fromisoformat(meta["expires_at"])
            if current >= exp:
                bin_path = self.ttl_dir / f"{meta['file_id']}.bin"
                if bin_path.exists():
                    bin_path.unlink()
                meta_path.unlink()
                removed += 1
        return removed
