"""Unit tests for AEAD pii_vault encryption, password scrypt, and Log Port PII sanitizer."""

from __future__ import annotations

import secrets
import unittest

from cryptography.exceptions import InvalidTag

from src.core.crypto import PiiCipher, hash_api_key, hash_password, verify_api_key, verify_password
from src.core.log_port import LogPortEmitter


class TestCryptoAndLogPort(unittest.TestCase):
    """Verify encryption integrity and zero PII leakage into Log Port."""

    def test_aead_roundtrip_and_aad_binding(self) -> None:
        cipher = PiiCipher(secrets.token_bytes(32), key_version=1)
        payload = {"full_name": "Иванов Иван", "parent_phone": "+79991234567"}
        ct, nonce = cipher.encrypt_pii(payload, aad_gid="gid-1")

        self.assertEqual(cipher.decrypt_pii(ct, nonce, aad_gid="gid-1"), payload)
        with self.assertRaises(InvalidTag):
            cipher.decrypt_pii(ct, nonce, aad_gid="gid-2")

    def test_wrong_key_cannot_decrypt(self) -> None:
        c1 = PiiCipher(secrets.token_bytes(32))
        c2 = PiiCipher(secrets.token_bytes(32))
        ct, nonce = c1.encrypt_pii({"full_name": "Петров"}, aad_gid="gid-9")
        with self.assertRaises(InvalidTag):
            c2.decrypt_pii(ct, nonce, aad_gid="gid-9")

    def test_password_and_api_key_verification(self) -> None:
        h = hash_password("SuperSecret123!")
        self.assertTrue(verify_password("SuperSecret123!", h))
        self.assertFalse(verify_password("WrongPass", h))

        key_h = hash_api_key("mod_secret_abc")
        self.assertTrue(verify_api_key("mod_secret_abc", key_h))
        self.assertFalse(verify_api_key("mod_secret_xyz", key_h))

    def test_log_port_sanitizes_pii_keys_and_patterns(self) -> None:
        port = LogPortEmitter()
        ev = port.emit(
            actor="module:probnik",
            action="test.event",
            target="ev_1",
            status="ALLOW",
            meta={
                "full_name": "Сидоров",
                "pii.parent_phone": "+79990001122",
                "note": "Write to kid@example.com or call +7 999 123 45 67",
                "count": 5,
            },
        )
        self.assertEqual(ev.meta["full_name"], "[REDACTED]")
        self.assertEqual(ev.meta["pii.parent_phone"], "[REDACTED]")
        self.assertNotIn("kid@example.com", ev.meta["note"])
        self.assertNotIn("999 123 45 67", ev.meta["note"])
        self.assertEqual(ev.meta["count"], 5)


if __name__ == "__main__":
    unittest.main()
