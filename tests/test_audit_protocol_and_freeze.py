"""Tests for Wave 3.5: SHA-256 log chain, actor sanitization, PROTOCOL audit level, and Freeze API."""

from __future__ import annotations

import unittest
from pathlib import Path
from uuid import uuid4

import yaml
from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.contracts import FieldCatalogItem
from src.core.crypto import hash_api_key, hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter, verify_log_chain

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestAuditProtocolAndFreeze(unittest.TestCase):
    """Verify tamper-evident hash chain, PROTOCOL score audit with acted_by, and Freeze endpoints."""

    def setUp(self) -> None:
        self.store = InMemoryCoreStore()
        self.log_port = LogPortEmitter()

        manifest = yaml.safe_load(
            (REPO_ROOT / "src/modules/probnik/manifest.yaml").read_text("utf-8")
        )
        self.mod_id = manifest["module_id"]
        self.mod_key = "audit_test_key"
        self.store.modules[self.mod_id] = (manifest["version"], manifest, hash_api_key(self.mod_key))
        for m in manifest["facts_write"]["metrics"]:
            self.store.field_registry[m["key"]] = FieldCatalogItem(
                field_key=m["key"],
                namespace=f"mod.{self.mod_id}",
                owner_module=self.mod_id,
                data_type=m["data_type"],
                visibility=m["visibility"],
                description=m["description"],
            )

        self.event_id = uuid4()
        self.store.events[self.event_id] = {
            "module_id": self.mod_id,
            "status": "OPEN",
            "frozen_at": None,
            "audit_level": "STANDARD",
        }
        self.gid = uuid4()
        self.store.subjects[self.gid] = {"grade": 10, "region": "Moscow"}
        self.store.users["admin"] = {
            "user_id": uuid4(),
            "role": "ADMIN",
            "password_hash": hash_password("AdminPass!"),
        }
        self.store.users["kid"] = {
            "user_id": uuid4(),
            "role": "APPLICANT",
            "password_hash": hash_password("KidPass!"),
        }

        self.app = create_app(store=self.store, log_port=self.log_port, start_tcp_log_port=False, cookie_secure=False)
        self.client = TestClient(self.app)
        self.mod_headers = {"X-Module-Id": self.mod_id, "X-Module-Key": self.mod_key}

    def test_actor_sanitization_and_hash_chain_tamper_detection(self) -> None:
        # Typing email into login field must be redacted in actor!
        r = self.client.post("/core/auth/login", json={"login": "kid@example.com", "password": "wrong"})
        self.assertEqual(r.status_code, 401)
        events = self.log_port.recent_events()
        self.assertNotIn("kid@example.com", events[-1].actor)
        self.assertIn("[REDACTED_EMAIL]", events[-1].actor)
        self.assertTrue(verify_log_chain(events))

        # Tampering with any event breaks hash chain verification
        tampered = events[0].model_copy(update={"status": "ALLOW"}) if hasattr(events[0], "model_copy") else events[0].copy(update={"status": "ALLOW"})
        self.assertFalse(verify_log_chain([tampered] + events[1:]))

    def test_protocol_audit_logs_score_and_acted_by_without_gid(self) -> None:
        # Admin switches event to PROTOCOL audit level
        self.client.post("/core/auth/login", json={"login": "admin", "password": "AdminPass!"})
        sw = self.client.post(
            f"/core/events/{self.event_id}/audit-level",
            json={"audit_level": "PROTOCOL", "reason": "Официальный отборочный пробник"},
        )
        self.assertEqual(sw.status_code, 200)
        self.assertEqual(sw.json()["audit_level"], "PROTOCOL")

        # Query cohort -> write score with acted_by=user:jury_7
        lid = self.client.post(
            "/core/cohort/query",
            headers=self.mod_headers,
            json={"event_id": str(self.event_id), "filters": {"core.grade": 10}},
        ).json()[0]["local_id"]

        wr = self.client.post(
            "/core/facts/write",
            headers=self.mod_headers,
            json={
                "event_id": str(self.event_id),
                "acted_by": "user:jury_7",
                "items": [
                    {
                        "local_id": lid,
                        "field_key": "mod.probnik_autumn_2026.score",
                        "value": 91,
                        "idempotency_key": "proto_score_1",
                    }
                ],
            },
        )
        self.assertEqual(wr.status_code, 200)

        proto_events = [e for e in self.log_port.recent_events() if e.action == "fact.recorded"]
        self.assertEqual(len(proto_events), 1)
        meta = proto_events[0].meta
        self.assertEqual(meta["local_id"], lid)
        self.assertEqual(meta["value"], 91)
        self.assertEqual(meta["acted_by"], "user:jury_7")
        self.assertNotIn(str(self.gid), str(meta))
        self.assertTrue(verify_log_chain(self.log_port.recent_events()))

    def test_freeze_endpoint_rbac_and_blocking(self) -> None:
        # Applicant cannot freeze -> 403
        self.client.post("/core/auth/login", json={"login": "kid", "password": "KidPass!"})
        r_kid = self.client.post(f"/core/events/{self.event_id}/freeze", json={"reason": "hack"})
        self.assertEqual(r_kid.status_code, 403)

        # Admin freezes -> 200
        self.client.post("/core/auth/login", json={"login": "admin", "password": "AdminPass!"})
        r_adm = self.client.post(
            f"/core/events/{self.event_id}/freeze", json={"reason": "Списки переданы в приказ"}
        )
        self.assertEqual(r_adm.status_code, 200)
        self.assertTrue(r_adm.json()["frozen"])

        # Subsequent module write returns frozen_alert=True
        lid = self.client.post(
            "/core/cohort/query",
            headers=self.mod_headers,
            json={"event_id": str(self.event_id), "filters": {"core.grade": 10}},
        ).json()[0]["local_id"]
        wr = self.client.post(
            "/core/facts/write",
            headers=self.mod_headers,
            json={
                "event_id": str(self.event_id),
                "items": [
                    {
                        "local_id": lid,
                        "field_key": "mod.probnik_autumn_2026.score",
                        "value": 99,
                        "idempotency_key": "after_freeze_1",
                    }
                ],
            },
        )
        self.assertEqual(wr.status_code, 200)
        self.assertEqual(wr.json(), {"recorded": 0, "frozen_alert": True})


if __name__ == "__main__":
    unittest.main()
