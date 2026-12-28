"""Wave 9 tests: Invite registration CHECK fix + Copy button, bulk student import,
Settings module sync + decluttered /admin, and full on-camp operations (CHECKED_IN/DEPARTED, scores, staff).
"""

from __future__ import annotations

import asyncio
import unittest
from uuid import uuid4

from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.crypto import hash_password
from src.core.db import InMemoryCoreStore, _map_legacy_role
from src.core.log_port import LogPortEmitter


class TestWave9RosterCampOpsAndFixes(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InMemoryCoreStore()
        self.log_port = LogPortEmitter()
        self.admin_uid = uuid4()
        self.store.users["admin"] = {
            "user_id": self.admin_uid,
            "login": "admin",
            "password_hash": hash_password("AdminPass123!"),
            "role": "ADMIN",
            "subject_gid": None,
            "global_roles": {"SYSTEM_ADMIN"},
            "status": "ACTIVE",
        }
        self.app = create_app(store=self.store, log_port=self.log_port, start_tcp_log_port=False, cookie_secure=False)
        self.client = TestClient(self.app)
        self.client.post("/login", data={"login": "admin", "password": "AdminPass123!"}, follow_redirects=False)

    def test_invite_registration_legacy_role_mapping_and_copy_button(self) -> None:
        # Verify every global role maps to a valid 001_init_core.sql core.users.role CHECK value
        valid_pg_roles = {"ADMIN", "TRAINER", "REVIEWER", "VENUE_ADMIN", "APPLICANT"}
        for role_code in (
            "STUDENT",
            "PARENT",
            "TEAM_LEADER",
            "JURY",
            "JURY_CHAIR",
            "EVENT_ORGANIZER",
            "LEADER_MODERATOR",
            "VENUE_ADMIN",
            "SUPPORT",
            "SYSTEM_ADMIN",
        ):
            self.assertIn(_map_legacy_role(role_code), valid_pg_roles)

        # Enable invite_only mode and create invite
        self.client.post(
            "/admin/settings",
            data={"site_title": "CMSAstro", "registration_mode": "invite_only"},
            follow_redirects=False,
        )
        self.client.post(
            "/admin/invites/create",
            data={"label": "Тест ученики", "preset_global_role": "STUDENT", "max_uses": "5", "expires_hours": "24"},
            follow_redirects=False,
        )
        r_users = self.client.get("/admin/users")
        self.assertEqual(r_users.status_code, 200)
        self.assertIn("copyInviteUrl", r_users.text)
        self.assertIn("Копировать", r_users.text)

        inv_code = next(iter(self.store.invites.keys()))
        anon = TestClient(self.app)
        r_reg = anon.post(
            "/register",
            data={"login": "new_kid", "password": "KidPassword1!", "grade": "10", "region": "Москва", "invite_code": inv_code},
        )
        self.assertEqual(r_reg.status_code, 201)
        self.assertEqual(self.store.users["new_kid"]["role"], "APPLICANT")

    def test_bulk_student_roster_import_and_credentials_download(self) -> None:
        csv_body = (
            "full_name,grade,region,school\n"
            "Абрамов Артём Сергеевич,11,Москва,Школа ЦПМ\n"
            "Белова Алиса Дмитриевна,10,Санкт-Петербург,ФМЛ 239\n"
        ).encode("utf-8")
        r_imp = self.client.post(
            "/admin/import/students",
            files={"file": ("roster.csv", csv_body, "text/csv")},
        )
        self.assertEqual(r_imp.status_code, 200)
        self.assertIn("создано <strong>2</strong>", r_imp.text)
        self.assertIn("abramov_a_11", self.store.users)
        self.assertIn("belova_a_10", self.store.users)

        # Re-importing the same CSV updates without creating duplicates
        r_imp2 = self.client.post(
            "/admin/import/students",
            files={"file": ("roster.csv", csv_body, "text/csv")},
        )
        self.assertEqual(r_imp2.status_code, 200)
        self.assertIn("обновлено <strong>2</strong>", r_imp2.text)

        # Sample CSV endpoint works
        r_sample = self.client.get("/admin/import/sample-students.csv")
        self.assertEqual(r_sample.status_code, 200)
        self.assertIn("Абрамов Артём Сергеевич", r_sample.text)

    def test_settings_builtin_module_sync_decluttered_admin_and_camp_operations(self) -> None:
        # /admin should NOT contain the manifest builder anymore; /admin/settings SHOULD
        r_admin = self.client.get("/admin")
        self.assertEqual(r_admin.status_code, 200)
        self.assertNotIn("Мастер manifest.yaml", r_admin.text)

        r_set = self.client.get("/admin/settings")
        self.assertEqual(r_set.status_code, 200)
        self.assertIn("Мастер manifest.yaml", r_set.text)

        # 1-click sync registers built-in probnik and camp modules
        r_sync = self.client.post("/admin/settings/sync-builtin-modules", follow_redirects=False)
        self.assertEqual(r_sync.status_code, 303)
        mod_ids = {m["module_id"] for m in asyncio.run(self.store.list_modules())}
        self.assertIn("camp", mod_ids)
        self.assertIn("works", mod_ids)

        # Create camp event, bulk import 1 student & 1 teacher, run full camp ops
        self.client.post("/admin/events/create", data={"module_ref": "camp|1.0.0", "title": "Зимние сборы"}, follow_redirects=False)
        ev = next(iter(self.store.events.values()))
        ev_id = ev["event_id"]

        asyncio.run(
            self.store.bulk_import_students(
                [{"full_name": "Волков Максим", "login": "volkov_m", "grade": 10, "region": "Москва"}],
                default_role="STUDENT",
            )
        )
        asyncio.run(
            self.store.bulk_import_students(
                [{"full_name": "Преподаватель Астро", "login": "teacher_1", "grade": None, "region": "Москва"}],
                default_role="TEAM_LEADER",
            )
        )
        stu_gid = self.store.users["volkov_m"]["subject_gid"]
        teacher_uid = self.store.users["teacher_1"]["user_id"]
        app_row = asyncio.run(self.store.add_camp_application(ev_id, stu_gid, source="manual"))
        lid = app_row["local_id"]

        # Assign staff to event
        r_st = self.client.post(
            f"/admin/camps/{ev_id}/staff/add",
            data={"user_id": str(teacher_uid), "role_code": "TEAM_LEADER"},
            follow_redirects=False,
        )
        self.assertEqual(r_st.status_code, 303)

        # Check-in -> record two internal tour scores -> mark departed with reason
        self.client.post(
            f"/admin/camps/{ev_id}/operational-status",
            data={"local_id": lid, "status_val": "CHECKED_IN"},
            follow_redirects=False,
        )
        self.client.post(
            f"/admin/camps/{ev_id}/record-score",
            data={"local_id": lid, "tour_key": "tour_1", "score": "24.5"},
            follow_redirects=False,
        )
        self.client.post(
            f"/admin/camps/{ev_id}/record-score",
            data={"local_id": lid, "tour_key": "tour_2", "score": "19.0"},
            follow_redirects=False,
        )
        self.client.post(
            f"/admin/camps/{ev_id}/operational-status",
            data={"local_id": lid, "status_val": "DEPARTED", "comment": "Уехал 18.12 по заявлению родителей"},
            follow_redirects=False,
        )

        r_camp = self.client.get(f"/admin/camps/{ev_id}")
        self.assertEqual(r_camp.status_code, 200)
        self.assertIn("Подтвердил", r_camp.text)
        self.assertIn("Уехал 18.12 по заявлению родителей", r_camp.text)
        self.assertIn("teacher_1", r_camp.text)
        from uuid import UUID as _UUID
        scores = asyncio.run(self.store.list_camp_scores(_UUID(str(ev_id))))
        self.assertAlmostEqual(scores[lid]["total"], 43.5)


if __name__ == "__main__":
    unittest.main()
