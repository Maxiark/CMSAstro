"""AEAD encryption for pii_vault, password scrypt hashing, and API key digests."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class PiiCipher:
    """AES-256-GCM cipher and HMAC identity hasher for isolated pii_vault storage."""

    def __init__(self, master_key: bytes, key_version: int = 1) -> None:
        """Initialize cipher with a validated 32-byte master key."""
        if len(master_key) != 32:
            raise ValueError("AES-256-GCM requires a 32-byte key.")
        self._aes = AESGCM(master_key)
        self._hmac_key = hashlib.sha256(b"identity-hash:" + master_key).digest()
        self.key_version = key_version

    def encrypt_pii(self, payload: dict[str, Any], aad_gid: str) -> tuple[bytes, bytes]:
        """Encrypt a PII dictionary bound to its subject gid via AAD; return (ciphertext, nonce)."""
        nonce = secrets.token_bytes(12)
        raw = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ciphertext = self._aes.encrypt(nonce, raw, aad_gid.encode("utf-8"))
        return ciphertext, nonce

    def decrypt_pii(self, ciphertext: bytes, nonce: bytes, aad_gid: str) -> dict[str, Any]:
        """Decrypt a pii_vault record and verify integrity against its subject gid AAD."""
        raw = self._aes.decrypt(nonce, ciphertext, aad_gid.encode("utf-8"))
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Decrypted PII payload must be a JSON object.")
        return data

    def identity_hash(self, normalized_identity: str) -> bytes:
        """Compute deterministic HMAC-SHA256 for deduplication without exposing raw PII."""
        norm = normalized_identity.strip().lower().encode("utf-8")
        return hmac.new(self._hmac_key, norm, hashlib.sha256).digest()

    def encrypt_secret(self, plaintext: str, purpose: str) -> str:
        """Encrypt a single secret string with AES-256-GCM bound to its purpose via AAD."""
        val = (plaintext or "").strip()
        if not val:
            return ""
        nonce = secrets.token_bytes(12)
        aad = f"secret:{purpose}".encode("utf-8")
        ct = self._aes.encrypt(nonce, val.encode("utf-8"), aad)
        n_b64 = base64.b64encode(nonce).decode("ascii")
        c_b64 = base64.b64encode(ct).decode("ascii")
        return f"enc:v{self.key_version}:{n_b64}:{c_b64}"

    def decrypt_secret(self, token: str, purpose: str) -> str:
        """Decrypt a secret string previously produced by encrypt_secret."""
        raw = (token or "").strip()
        if not raw:
            return ""
        parts = raw.split(":")
        if len(parts) != 4 or parts[0] != "enc" or not parts[1].startswith("v"):
            raise ValueError("Invalid encrypted secret format.")
        nonce = base64.b64decode(parts[2])
        ct = base64.b64decode(parts[3])
        aad = f"secret:{purpose}".encode("utf-8")
        return self._aes.decrypt(nonce, ct, aad).decode("utf-8")


def mask_secret_hint(plaintext: str) -> str:
    """Return a safe masked preview hint (last 4 chars) for UI display without exposing the secret."""
    val = (plaintext or "").strip()
    if not val:
        return ""
    if len(val) <= 6:
        return "••••••"
    return f"••••{val[-4:]}"



def hash_api_key(raw_key: str) -> str:
    """Return hex SHA-256 digest of a high-entropy module API key."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def verify_api_key(raw_key: str, expected_hash: str) -> bool:
    """Constant-time verification of a module API key against its stored SHA-256 hash."""
    return hmac.compare_digest(hash_api_key(raw_key), expected_hash)


def hash_password(password: str) -> str:
    """Hash a human user password using stdlib scrypt with a random 16-byte salt."""
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a human password against a stored scrypt hash in constant time."""
    parts = stored_hash.split("$")
    if len(parts) != 3 or parts[0] != "scrypt":
        return False
    salt = bytes.fromhex(parts[1])
    expected = bytes.fromhex(parts[2])
    actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return hmac.compare_digest(actual, expected)
