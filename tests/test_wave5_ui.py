"""Automated tests for Wave 5 Unified SSR/HTMX Portal (/login, /me, /admin, manifest builder)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from uuid import uuid4

import yaml
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator

from src.core.app import create_app
from src.core.contracts import FieldCatalogItem
from src.core.crypto import hash_api_key, hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter

REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST_SCHEMA = json.loads((REPO_ROOT / "contracts/manifest.schema.json").read_text("utf-8"))


class TestWave5UiPortal(unittest.TestCase):
    """Verify SSR login, Student Cabinet (/me), Admin Console (/admin), HTMX search & manifest builder."""

    def setUp(self) -> None:
        self.store = InMemoryCoreStore()
        self.log_port = LogPortEmitter()

        manifest = yaml.safe_load(
            (REPO_ROOT / "src/modules/probnik/manifest.yaml").read_text("utf-8")
        )
        self.mod_id = manifest["module_id"]
        self.store.modules[self.mod_id] = (manifest["version"], manifest, hash_api_key("k1"))
        for m in manifest["facts_write"]["metrics"]:
            self.store.field_registry[m["key"]] = FieldCatalogItem(
                field_key=m["key"],
                namespace=f"mod.{self.mod_id}",
                owner_module=self.mod_id,
                data_type=m["data_type"],
                visibility=m["visibility"],
                visible_to_subject=m.get("visible_to_subject", False),
                description=m["description"],
            )

        self.event_id = uuid4()
        self.store.events[self.event_id] = {
            "event_id": self.event_id,
            "module_id": self.mod_id,
            "module_version": manifest["version"],
            "title": "Осенний пробник №1",
            "status": "OPEN",
            "frozen_at": None,
            "audit_level": "STANDARD",
            "config_json": {},
        }
        self.gid_kid = uuid4()
        self.store.subjects[self.gid_kid] = {"grade": 9, "region": "Moscow", "status": "ACTIVE", "full_name": "Смирнов Алексей"}
        self.store.facts.append({"gid": self.gid_kid, "event_id": self.event_id, "field_key": "mod.probnik_autumn_2026.score", "value": 95, "grade_at_event": 9, "created_by": "module:probnik"})

        self.store.users["admin"] = {"user_id": uuid4(), "role": "ADMIN", "global_roles": {"SYSTEM_ADMIN"}, "password_hash": hash_password("Adm1!")}
        self.store.users["support"] = {"user_id": uuid4(), "role": "SUPPORT", "global_roles": {"SUPPORT"}, "password_hash": hash_password("Sup1!")}
        self.store.users["kid"] = {"user_id": uuid4(), "role": "APPLICANT", "global_roles": {"USER"}, "password_hash": hash_password("Kid1!"), "subject_gid": self.gid_kid}

        self.app = create_app(store=self.store, log_port=self.log_port, start_tcp_log_port=False, cookie_secure=False)
        self.client = TestClient(self.app)

    def test_student_login_me_and_blocked_admin(self) -> None:
        r = self.client.post("/login", data={"login": "kid", "password": "Kid1!"}, follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn("Мой профиль", r.text)
        self.assertIn("95", r.text)
        self.assertNotIn(str(self.gid_kid), r.text)

        # Wave 10: uninvited raw module forms & dead /me/forms/{form_id} route are removed
        self.assertNotIn("probnik_reg", r.text)
        self.assertNotIn("APPLICANT", r.text)
        self.assertEqual(self.client.get("/me/forms/probnik_reg").status_code, 404)

        # Student cannot open /admin -> 403
        self.assertEqual(self.client.get("/admin").status_code, 403)

    def test_admin_console_htmx_search_freeze_and_manifest_builder(self) -> None:
        r = self.client.post("/login", data={"login": "admin", "password": "Adm1!"}, follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn("Каталог полей", self.client.get("/admin/settings").text)
        self.assertIn("Осенний пробник №1", r.text)

        # HTMX search returns pick_uid, never gid
        sr = self.client.get("/admin/search", params={"q": "Смирнов"})
        self.assertEqual(sr.status_code, 200)
        self.assertIn("pick_", sr.text)
        self.assertNotIn(str(self.gid_kid), sr.text)

        # HTMX toggle PROTOCOL + Freeze
        al = self.client.post(f"/admin/events/{self.event_id}/audit-level", data={"audit_level": "PROTOCOL"})
        self.assertEqual(al.status_code, 200)
        self.assertIn("PROTOCOL", al.text)

        fr = self.client.post(f"/admin/events/{self.event_id}/freeze")
        self.assertEqual(fr.status_code, 200)
        self.assertIn("FROZEN", fr.text)

        # HTMX Manifest Builder produces schema-valid YAML!
        mp = self.client.post(
            "/admin/manifest-preview",
            data={
                "module_id": "winter_camp_2027",
                "display_name": "Зимние сборы 2027",
                "selected_fields": ["core.grade", "core.region", "pii.full_name"],
            },
        )
        self.assertEqual(mp.status_code, 200)
        # Extract YAML from <pre>...</pre> and validate against manifest.schema.json
        yaml_str = mp.text.split('<pre class="yaml-out">', 1)[1].split("</pre>", 1)[0]
        parsed = yaml.safe_load(yaml_str)
        self.assertNotIn("pii.full_name", parsed["cohort_read"]["allowed_filters"])
        errors = list(Draft202012Validator(MANIFEST_SCHEMA).iter_errors(parsed))
        self.assertEqual(errors, [])

    def test_support_sees_masked_search_and_cannot_freeze_in_ui(self) -> None:
        self.client.post("/login", data={"login": "support", "password": "Sup1!"}, follow_redirects=True)
        sr = self.client.get("/admin/search", params={"q": "Смирнов"})
        self.assertEqual(sr.status_code, 200)
        self.assertIn("***", sr.text)
        self.assertEqual(self.client.post(f"/admin/events/{self.event_id}/freeze").status_code, 403)


if __name__ == "__main__":
    unittest.main()
