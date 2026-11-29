"""Security and functional API tests for Minimal Core (Deny-by-Default + gid<->local_id)."""

from __future__ import annotations

import unittest
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import yaml
from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.contracts import FieldCatalogItem
from src.core.crypto import hash_api_key, hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestCoreApiSecurity(unittest.TestCase):
    """Verify all 9 Core endpoints, deny-by-default 403 guards, and pairwise local_id isolation."""

    def setUp(self) -> None:
        self.store = InMemoryCoreStore()
        self.log_port = LogPortEmitter()

        manifest = yaml.safe_load(
            (REPO_ROOT / "examples/probnik_module/manifest.yaml").read_text("utf-8")
        )
        self.mod_id = manifest["module_id"]
        self.mod_key = "secret_probnik_key_123"
        self.store.modules[self.mod_id] = (manifest["version"], manifest, hash_api_key(self.mod_key))

        # Register metrics from manifest into field_registry
        for m in manifest["facts_write"]["metrics"]:
            self.store.field_registry[m["key"]] = FieldCatalogItem(
                field_key=m["key"],
                namespace=f"mod.{self.mod_id}",
                owner_module=self.mod_id,
                data_type=m["data_type"],
                visibility=m["visibility"],
                description=m["description"],
            )

        self.event1_id = uuid4()
        self.event2_id = uuid4()
        self.store.events[self.event1_id] = {"module_id": self.mod_id, "frozen_at": None}
        self.store.events[self.event2_id] = {"module_id": self.mod_id, "frozen_at": None}

        self.gid_1 = uuid4()
        self.gid_2 = uuid4()
        self.store.subjects[self.gid_1] = {"grade": 9, "region": "Moscow"}
        self.store.subjects[self.gid_2] = {"grade": 11, "region": "SPb"}

        self.store.users["admin"] = {
            "user_id": uuid4(),
            "role": "ADMIN",
            "password_hash": hash_password("AdminPass!"),
        }
        self.store.users["kid"] = {
            "user_id": uuid4(),
            "role": "APPLICANT",
            "password_hash": hash_password("KidPass!"),
            "subject_gid": self.gid_1,
        }

        self.app = create_app(store=self.store, log_port=self.log_port, start_tcp_log_port=False, cookie_secure=False)
        self.client = TestClient(self.app)
        self.mod_headers = {"X-Module-Id": self.mod_id, "X-Module-Key": self.mod_key}

    def test_health(self) -> None:
        r = self.client.get("/health")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json(), {"status": "ok"})

    def test_bad_module_key_returns_401(self) -> None:
        r = self.client.post(
            "/core/cohort/query",
            headers={"X-Module-Id": self.mod_id, "X-Module-Key": "wrong"},
            json={"event_id": str(self.event1_id), "filters": {"core.grade": 9}},
        )
        self.assertEqual(r.status_code, 401)

    def test_cohort_query_blocks_pii_and_isolates_local_ids(self) -> None:
        # 1. PII field request MUST return 403
        bad = self.client.post(
            "/core/cohort/query",
            headers=self.mod_headers,
            json={
                "event_id": str(self.event1_id),
                "filters": {"core.grade": 9},
                "fields": ["pii.full_name"],
            },
        )
        self.assertEqual(bad.status_code, 403)

        # 2. Valid query returns blind local_id (NOT gid)
        r1 = self.client.post(
            "/core/cohort/query",
            headers=self.mod_headers,
            json={
                "event_id": str(self.event1_id),
                "filters": {"core.grade": 9},
                "fields": ["core.grade", "core.region"],
            },
        )
        self.assertEqual(r1.status_code, 200)
        rows1 = r1.json()
        self.assertEqual(len(rows1), 1)
        loc_ev1 = rows1[0]["local_id"]
        self.assertNotEqual(loc_ev1, str(self.gid_1))
        self.assertEqual(rows1[0]["fields"], {"core.grade": 9, "core.region": "Moscow"})

        # 3. Same gid in event2 MUST get a DIFFERENT local_id (anti-correlation)
        r2 = self.client.post(
            "/core/cohort/query",
            headers=self.mod_headers,
            json={"event_id": str(self.event2_id), "filters": {"core.grade": 9}},
        )
        loc_ev2 = r2.json()[0]["local_id"]
        self.assertNotEqual(loc_ev1, loc_ev2)

    def test_facts_write_enforces_namespace_and_freeze(self) -> None:
        rows = self.client.post(
            "/core/cohort/query",
            headers=self.mod_headers,
            json={"event_id": str(self.event1_id), "filters": {"core.grade": 9}},
        ).json()
        lid = rows[0]["local_id"]

        # Writing to another module's namespace MUST return 403
        bad = self.client.post(
            "/core/facts/write",
            headers=self.mod_headers,
            json={
                "event_id": str(self.event1_id),
                "items": [
                    {
                        "local_id": lid,
                        "field_key": "mod.other_module.score",
                        "value": 100,
                        "idempotency_key": "k_bad_1",
                    }
                ],
            },
        )
        self.assertEqual(bad.status_code, 403)

        # Valid write succeeds and is idempotent
        ok = self.client.post(
            "/core/facts/write",
            headers=self.mod_headers,
            json={
                "event_id": str(self.event1_id),
                "items": [
                    {
                        "local_id": lid,
                        "field_key": "mod.probnik_autumn_2026.score",
                        "value": 78,
                        "idempotency_key": "k_ok_1",
                    }
                ],
            },
        )
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json(), {"recorded": 1, "frozen_alert": False})

        # After Freeze, write returns frozen_alert=True and does not silently mutate
        self.store.events[self.event1_id]["frozen_at"] = datetime.now(timezone.utc)
        frz = self.client.post(
            "/core/facts/write",
            headers=self.mod_headers,
            json={
                "event_id": str(self.event1_id),
                "items": [
                    {
                        "local_id": lid,
                        "field_key": "mod.probnik_autumn_2026.score",
                        "value": 99,
                        "idempotency_key": "k_frz_1",
                    }
                ],
            },
        )
        self.assertEqual(frz.status_code, 200)
        self.assertEqual(frz.json(), {"recorded": 0, "frozen_alert": True})

    def test_notify_and_file_slot_enforce_manifest(self) -> None:
        lid = self.client.post(
            "/core/cohort/query",
            headers=self.mod_headers,
            json={"event_id": str(self.event1_id), "filters": {"core.grade": 9}},
        ).json()[0]["local_id"]

        # Undeclared template -> 403
        bad_tpl = self.client.post(
            "/core/notify",
            headers=self.mod_headers,
            json={
                "event_id": str(self.event1_id),
                "local_ids": [lid],
                "template_id": "spam_template",
                "idempotency_prefix": "pref_1",
            },
        )
        self.assertEqual(bad_tpl.status_code, 403)

        # Allowed template -> 202
        ok_tpl = self.client.post(
            "/core/notify",
            headers=self.mod_headers,
            json={
                "event_id": str(self.event1_id),
                "local_ids": [lid],
                "template_id": "probnik_invite",
                "idempotency_prefix": "pref_2",
            },
        )
        self.assertEqual(ok_tpl.status_code, 202)
        self.assertEqual(ok_tpl.json()["queued_tickets"], 1)

        # Probnik manifest only allows event_ttl, NOT pii_vault -> 403
        bad_file = self.client.post(
            "/core/files/slot",
            headers=self.mod_headers,
            json={
                "event_id": str(self.event1_id),
                "local_id": lid,
                "file_class": "pii_vault",
                "mime_type": "application/pdf",
            },
        )
        self.assertEqual(bad_file.status_code, 403)

        # event_ttl -> 200
        ok_file = self.client.post(
            "/core/files/slot",
            headers=self.mod_headers,
            json={
                "event_id": str(self.event1_id),
                "local_id": lid,
                "file_class": "event_ttl",
                "mime_type": "application/pdf",
            },
        )
        self.assertEqual(ok_file.status_code, 200)
        self.assertEqual(ok_file.json()["file_class"], "event_ttl")

    def test_human_login_catalog_and_file_view_rbac(self) -> None:
        # Applicant cannot read field catalog or view vault files
        r_kid = self.client.post("/core/auth/login", json={"login": "kid", "password": "KidPass!"})
        self.assertEqual(r_kid.status_code, 200)
        self.assertEqual(self.client.get("/core/catalog/fields").status_code, 403)
        self.assertEqual(
            self.client.post(
                "/core/files/view", json={"file_id": str(uuid4()), "reason": "curious"}
            ).status_code,
            403,
        )

        # Admin can read field catalog and request signed view URL (audited)
        r_adm = self.client.post("/core/auth/login", json={"login": "admin", "password": "AdminPass!"})
        self.assertEqual(r_adm.status_code, 200)
        cat = self.client.get("/core/catalog/fields")
        self.assertEqual(cat.status_code, 200)
        keys = {item["field_key"] for item in cat.json()}
        self.assertIn("mod.probnik_autumn_2026.score", keys)

        view = self.client.post(
            "/core/files/view", json={"file_id": str(uuid4()), "reason": "Проверка документа"}
        )
        self.assertEqual(view.status_code, 200)
        self.assertEqual(view.json()["expires_in_sec"], 60)
        self.assertTrue(any(e.action == "files.view" and e.status == "ALLOW" for e in self.log_port.recent_events()))


if __name__ == "__main__":
    unittest.main()
