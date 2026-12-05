"""Tests for Wave 4: extensible module event_roles, pick_uid (zero gid exposure), /core/me, and SUPPORT merge."""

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
from src.core.log_port import LogPortEmitter

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestWave4RolesPickAndMerge(unittest.TestCase):
    """Verify extensible module roles, session-scoped pick_uid, /core/me isolation, and SUPPORT boundaries."""

    def setUp(self) -> None:
        self.store = InMemoryCoreStore()
        self.log_port = LogPortEmitter()

        manifest = yaml.safe_load(
            (REPO_ROOT / "src/modules/probnik/manifest.yaml").read_text("utf-8")
        )
        self.mod_id = manifest["module_id"]
        self.mod_key = "wave4_secret_key"
        self.store.modules[self.mod_id] = (manifest["version"], manifest, hash_api_key(self.mod_key))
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
        # Add a hidden trainer note field (visible_to_subject=False)
        self.store.field_registry["mod.probnik_autumn_2026.internal_note"] = FieldCatalogItem(
            field_key="mod.probnik_autumn_2026.internal_note",
            namespace=f"mod.{self.mod_id}",
            owner_module=self.mod_id,
            data_type="string",
            visibility="private_to_owner",
            visible_to_subject=False,
            description="Внутренняя заметка тренера",
        )

        self.event_id = uuid4()
        self.store.events[self.event_id] = {
            "module_id": self.mod_id,
            "status": "OPEN",
            "frozen_at": None,
            "audit_level": "STANDARD",
            "config_json": {"quota": 30},
        }

        self.gid_1 = uuid4()
        self.gid_dup = uuid4()
        self.store.subjects[self.gid_1] = {"grade": 10, "region": "Moscow", "status": "ACTIVE", "full_name": "Иванов Иван"}
        self.store.subjects[self.gid_dup] = {"grade": 10, "region": "Moscow", "status": "ACTIVE", "full_name": "Иванов Иван (дубль)"}

        self.admin_uid = uuid4()
        self.support_uid = uuid4()
        self.jury_uid = uuid4()
        self.kid_uid = uuid4()

        self.store.users["admin"] = {"user_id": self.admin_uid, "role": "ADMIN", "global_roles": {"SYSTEM_ADMIN"}, "password_hash": hash_password("Adm1!")}
        self.store.users["support"] = {"user_id": self.support_uid, "role": "SUPPORT", "global_roles": {"SUPPORT"}, "password_hash": hash_password("Sup1!")}
        self.store.users["jury"] = {"user_id": self.jury_uid, "role": "USER", "global_roles": {"USER"}, "password_hash": hash_password("Jur1!")}
        self.store.users["kid"] = {"user_id": self.kid_uid, "role": "APPLICANT", "global_roles": {"USER"}, "password_hash": hash_password("Kid1!"), "subject_gid": self.gid_1}

        # Seed one visible fact and one hidden trainer note for gid_1
        self.store.facts.append({"gid": self.gid_1, "event_id": self.event_id, "field_key": "mod.probnik_autumn_2026.score", "value": 88, "grade_at_event": 10, "created_by": "module:probnik"})
        self.store.facts.append({"gid": self.gid_1, "event_id": self.event_id, "field_key": "mod.probnik_autumn_2026.internal_note", "value": "Подозрение на списывание", "grade_at_event": 10, "created_by": "user:trainer"})

        self.app = create_app(store=self.store, log_port=self.log_port, start_tcp_log_port=False, cookie_secure=False)
        self.client = TestClient(self.app)

    def test_my_profile_filters_hidden_fields_and_never_leaks_gid(self) -> None:
        self.client.post("/core/auth/login", json={"login": "kid", "password": "Kid1!"})
        r = self.client.get("/core/me/profile")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertNotIn(str(self.gid_1), str(body))
        self.assertEqual(body["visible_facts"]["mod.probnik_autumn_2026.score"], 88)
        self.assertNotIn("mod.probnik_autumn_2026.internal_note", body["visible_facts"])

    def test_event_roles_validated_against_module_manifest(self) -> None:
        self.client.post("/core/auth/login", json={"login": "admin", "password": "Adm1!"})

        # Undeclared role must fail with 400
        bad = self.client.post(
            f"/core/events/{self.event_id}/roles",
            json={"user_id": str(self.jury_uid), "role_code": "SUPER_HACKER"},
        )
        self.assertEqual(bad.status_code, 400)

        # Declared role JURY_MEMBER succeeds
        ok = self.client.post(
            f"/core/events/{self.event_id}/roles",
            json={"user_id": str(self.jury_uid), "role_code": "JURY_MEMBER", "scope": {"room": "101"}},
        )
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json()["role_code"], "JURY_MEMBER")

    def test_pick_uid_search_and_manual_add_never_expose_gid(self) -> None:
        self.client.post("/core/auth/login", json={"login": "admin", "password": "Adm1!"})
        sr = self.client.get("/core/admin/subjects/search", params={"q": "Иванов"})
        self.assertEqual(sr.status_code, 200)
        hits = sr.json()
        self.assertEqual(len(hits), 2)
        self.assertNotIn(str(self.gid_1), str(hits))
        self.assertTrue(hits[0]["pick_uid"].startswith("pick_"))

        # Manual add using pick_uid works and logs reason
        add = self.client.post(
            f"/core/events/{self.event_id}/manual-add",
            json={"pick_uid": hits[0]["pick_uid"], "reason": "Допквота региона"},
        )
        self.assertEqual(add.status_code, 200)
        self.assertTrue(add.json()["local_id"].startswith("loc_"))
        self.assertTrue(any(e.action == "cohort.manual_add" and e.status == "ALLOW" for e in self.log_port.recent_events()))

        # Another session (support) cannot reuse admin's pick_uid!
        c2 = TestClient(self.app)
        c2.post("/core/auth/login", json={"login": "support", "password": "Sup1!"})
        bad_reuse = c2.post(
            "/core/support/subjects/merge",
            json={"loser_pick_uid": hits[1]["pick_uid"], "winner_pick_uid": hits[0]["pick_uid"], "reason": "stolen pick"},
        )
        self.assertEqual(bad_reuse.status_code, 404)

    def test_support_can_merge_duplicates_but_cannot_freeze_or_view_pii_files(self) -> None:
        self.client.post("/core/auth/login", json={"login": "support", "password": "Sup1!"})

        # SUPPORT is blocked from Freeze and Vault file viewing
        self.assertEqual(
            self.client.post(f"/core/events/{self.event_id}/freeze", json={"reason": "support_try"}).status_code,
            403,
        )
        self.assertEqual(
            self.client.post("/core/files/view", json={"file_id": str(uuid4()), "reason": "support_try"}).status_code,
            403,
        )

        # SUPPORT searches (masked display) and merges duplicate via session-scoped pick_uid
        hits = self.client.get("/core/admin/subjects/search", params={"q": "Иванов"}).json()
        self.assertEqual(len(hits), 2)
        self.assertIn("***", hits[0]["display_label"])  # SUPPORT sees masked name, not raw PII

        m = self.client.post(
            "/core/support/subjects/merge",
            json={
                "loser_pick_uid": hits[1]["pick_uid"],
                "winner_pick_uid": hits[0]["pick_uid"],
                "reason": "Ученик создал второй аккаунт",
            },
        )
        self.assertEqual(m.status_code, 200)
        self.assertEqual(m.json()["status"], "MERGED")
        self.assertTrue(any(e.action == "subjects.merge" and e.status == "ALLOW" for e in self.log_port.recent_events()))


if __name__ == "__main__":
    unittest.main()
