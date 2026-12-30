"""Wave 26 tests:
1. Close legacy core.users.role='ADMIN' privilege leak when global_roles is non-empty,
   and demote legacy ADMIN/SUPPORT on set_user_global_role.
2. Confirm prompt before removing roles in /admin/users (badge x and dropdown).
3. Default camp questionnaire in /admin/settings?tab=camp_form: profile-linked fields
   selector + reusable_key for documents, inherited by newly created camps.
4. Reusable document vault across camps (zero-copy file_id reuse, Camp 2 staff access,
   and strict anti-IDOR owner_gid enforcement).
"""

from __future__ import annotations

import asyncio
import unittest
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.crypto import hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter


class Wave26Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InMemoryCoreStore()
        self.log_port = LogPortEmitter()
        self.app = create_app(
            store=self.store,
            log_port=self.log_port,
            start_tcp_log_port=False,
            cookie_secure=False,
        )
        self._seed_users()

    def _run(self, coro):
        return asyncio.run(coro)

    def _seed_users(self) -> None:
        self.sysadmin_uid = uuid4()
        self.legacy_site_admin_uid = uuid4()
        self.camp2_org_uid = uuid4()
        self.st1_uid = uuid4()
        self.st2_uid = uuid4()
        self.st1_gid = uuid4()
        self.st2_gid = uuid4()

        self.store.subjects[self.st1_gid] = {
            "gid": self.st1_gid,
            "grade": 10,
            "region": "Москва",
            "school": "Школа 57",
            "is_active": True,
            "status": "ACTIVE",
            "full_name": "Иванов Иван",
        }
        self.store.subjects[self.st2_gid] = {
            "gid": self.st2_gid,
            "grade": 11,
            "region": "Санкт-Петербург",
            "school": "ФМЛ 239",
            "is_active": True,
            "status": "ACTIVE",
            "full_name": "Петров Пётр",
        }
        self.store.users["sysadmin"] = {
            "user_id": self.sysadmin_uid,
            "password_hash": hash_password("SysAdm1!"),
            "role": "ADMIN",
            "global_roles": {"SYSTEM_ADMIN"},
            "subject_gid": None,
            "is_active": True,
            "status": "ACTIVE",
        }
        # Reproduces TestAdmin bug: legacy core.users.role='ADMIN' while global_roles has only SITE_ADMIN + EVENT_ORGANIZER
        self.store.users["TestAdmin"] = {
            "user_id": self.legacy_site_admin_uid,
            "password_hash": hash_password("TestAdm1!"),
            "role": "ADMIN",
            "global_roles": {"SITE_ADMIN", "EVENT_ORGANIZER"},
            "subject_gid": None,
            "is_active": True,
            "status": "ACTIVE",
        }
        self.store.users["camp2_org"] = {
            "user_id": self.camp2_org_uid,
            "password_hash": hash_password("Org2Pass!"),
            "role": "USER",
            "global_roles": {"EVENT_ORGANIZER"},
            "subject_gid": None,
            "is_active": True,
            "status": "ACTIVE",
        }
        self.store.users["student1"] = {
            "user_id": self.st1_uid,
            "password_hash": hash_password("Stud1Pass!"),
            "role": "USER",
            "global_roles": {"STUDENT"},
            "subject_gid": self.st1_gid,
            "is_active": True,
            "status": "ACTIVE",
        }
        self.store.users["student2"] = {
            "user_id": self.st2_uid,
            "password_hash": hash_password("Stud2Pass!"),
            "role": "USER",
            "global_roles": {"STUDENT"},
            "subject_gid": self.st2_gid,
            "is_active": True,
            "status": "ACTIVE",
        }

    def _login(self, login: str, password: str) -> TestClient:
        c = TestClient(self.app)
        r = c.post("/login", data={"login": login, "password": password})
        self.assertEqual(r.status_code, 200)
        return c

    def test_01_legacy_admin_column_cannot_bypass_rbac_and_demotes_on_role_update(self) -> None:
        # TestAdmin has legacy role='ADMIN' but global_roles={'SITE_ADMIN', 'EVENT_ORGANIZER'}
        ta = self._login("TestAdmin", "TestAdm1!")
        r_set = ta.get("/admin/settings", follow_redirects=False)
        self.assertEqual(r_set.status_code, 403)

        r_help = ta.get("/help/sysadmin", follow_redirects=False)
        self.assertEqual(r_help.status_code, 403)

        r_users = ta.get("/admin/users")
        self.assertEqual(r_users.status_code, 200)
        nav_html = r_users.text.split("</nav>")[0]
        self.assertNotIn('href="/admin/settings"', nav_html)

        # True SYSTEM_ADMIN still accesses /admin/settings and sees the nav link
        sa = self._login("sysadmin", "SysAdm1!")
        r_sa_set = sa.get("/admin/settings")
        self.assertEqual(r_sa_set.status_code, 200)
        self.assertIn('href="/admin/settings"', r_sa_set.text)

        # When sysadmin removes EVENT_ORGANIZER from TestAdmin, legacy role='ADMIN' is demoted to 'USER'
        r_rem = sa.post(
            f"/admin/users/{self.legacy_site_admin_uid}/role",
            data={"role_code": "EVENT_ORGANIZER", "action": "remove", "tab": "staff"},
            follow_redirects=False,
        )
        self.assertEqual(r_rem.status_code, 303)
        self.assertEqual(self.store.users["TestAdmin"]["role"], "USER")
        self.assertEqual(self.store.users["TestAdmin"]["global_roles"], {"SITE_ADMIN"})

    def test_02_role_removal_forms_require_js_confirmation(self) -> None:
        sa = self._login("sysadmin", "SysAdm1!")
        r = sa.get("/admin/users?tab=staff")
        self.assertEqual(r.status_code, 200)
        # Both badge x button and dropdown remove-role forms should have confirm()
        self.assertGreaterEqual(r.text.count("onsubmit=\"return confirm("), 2)
        self.assertIn("Снять роль", r.text)

    def test_03_default_camp_form_supports_profile_fields_and_reusable_keys(self) -> None:
        sa = self._login("sysadmin", "SysAdm1!")
        r_get = sa.get("/admin/settings?tab=camp_form")
        self.assertEqual(r_get.status_code, 200)
        self.assertIn('name="profile_key"', r_get.text)
        self.assertIn('value="school"', r_get.text)
        self.assertIn('list="default-reusable-doc-keys"', r_get.text)

        # Add a profile-linked field to default camp form
        r_q = sa.post(
            "/admin/settings/default-camp-form",
            data={"action": "add_question", "profile_key": "school"},
            follow_redirects=False,
        )
        self.assertEqual(r_q.status_code, 303)

        # Add a reusable document slot (snils) to default camp form
        r_d = sa.post(
            "/admin/settings/default-camp-form",
            data={
                "action": "add_document",
                "label": "Скан СНИЛС",
                "storage_class": "pii_vault",
                "reusable_key": "snils",
                "required": "1",
            },
            follow_redirects=False,
        )
        self.assertEqual(r_d.status_code, 303)

        settings = self._run(self.store.get_site_settings())
        schema = settings["default_camp_form"]
        q_profile_keys = [q.get("profile_key") for q in schema["questions"]]
        self.assertIn("school", q_profile_keys)
        d_reusable = {d["label"]: d.get("reusable_key") for d in schema["documents"]}
        self.assertEqual(d_reusable.get("Скан СНИЛС"), "snils")

        # Newly created camp inherits both profile_key='school' and reusable_key='snils'
        ev = self._run(
            self.store.create_event(
                module_id="camp",
                module_version="1.0.0",
                title="Летние сборы 2027",
                config_json={},
            )
        )
        camp_id = UUID(str(ev["event_id"]))
        r_camp = sa.get(f"/admin/camps/{camp_id}?tab=form")
        self.assertEqual(r_camp.status_code, 200)
        self.assertIn("Скан СНИЛС", r_camp.text)
        self.assertIn("ID: snils", r_camp.text)
        self.assertIn("Школа", r_camp.text)

    def test_04_reusable_document_vault_zero_copy_staff_access_and_anti_idor(self) -> None:
        ev1 = self._run(
            self.store.create_event(module_id="camp", module_version="1.0.0", title="Сборы 1", config_json={})
        )
        ev2 = self._run(
            self.store.create_event(module_id="camp", module_version="1.0.0", title="Сборы 2", config_json={})
        )
        camp1_id = UUID(str(ev1["event_id"]))
        camp2_id = UUID(str(ev2["event_id"]))
        # Assign camp2_org ONLY to Camp 2 (not Camp 1)
        self._run(
            self.store.assign_event_role(
                camp2_id, self.camp2_org_uid, "EVENT_ORGANIZER", {}, self.sysadmin_uid
            )
        )

        # Invite student1 & student2 to both camps
        for cid in (camp1_id, camp2_id):
            for gid in (self.st1_gid, self.st2_gid):
                self.store.camp_applications[(cid, gid)] = {
                    "event_id": cid,
                    "gid": gid,
                    "status": "INVITED",
                    "questionnaire": {},
                    "docs": {},
                    "moderator_comment": "",
                    "selected_score": None,
                    "invited_at": None,
                }

        # Student 1 uploads passport_scan to Camp 1
        st1 = self._login("student1", "Stud1Pass!")
        pdf_bytes = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n"
        r_up = st1.post(
            f"/me/camps/{camp1_id}/submit",
            data={"ans_medical_notes": "Нет аллергий"},
            files={"file_passport_scan": ("passport_ivanov.pdf", pdf_bytes, "application/pdf")},
            follow_redirects=False,
        )
        self.assertEqual(r_up.status_code, 303)
        self.assertEqual(len(self.store.files), 1)
        file_id_1 = str(next(iter(self.store.files.keys())))

        # Student 1 opens Camp 2 -> sees reusable document suggestion with file_id_1
        r_c2_get = st1.get(f"/me/camps/{camp2_id}")
        self.assertEqual(r_c2_get.status_code, 200)
        self.assertIn('name="reuse_doc_passport_scan"', r_c2_get.text)
        self.assertIn(file_id_1, r_c2_get.text)
        self.assertIn("Подтверждаю, что документ не изменился", r_c2_get.text)

        # Student 1 submits Camp 2 confirming reuse without uploading a new file
        r_c2_sub = st1.post(
            f"/me/camps/{camp2_id}/submit",
            data={
                "ans_medical_notes": "Нет аллергий",
                "reuse_doc_passport_scan": file_id_1,
            },
            follow_redirects=False,
        )
        self.assertEqual(r_c2_sub.status_code, 303)
        # Zero vault duplication: still exactly 1 file in store.files
        self.assertEqual(len(self.store.files), 1)

        st1_app = self._run(self.store.get_my_camp_application(camp2_id, self.st1_gid))
        self.assertIsNotNone(st1_app)
        self.assertEqual(st1_app["status"], "DOCS_UPLOADED")
        self.assertEqual(st1_app["docs"]["passport_scan"]["file_id"], file_id_1)
        self.assertTrue(st1_app["docs"]["passport_scan"].get("reused"))

        # Camp 2 staff (assigned ONLY to Camp 2) can view the reused file via Camp 2 endpoint
        org2 = self._login("camp2_org", "Org2Pass!")
        r_view = org2.get(f"/admin/camps/{camp2_id}/files/{file_id_1}")
        self.assertEqual(r_view.status_code, 200)
        self.assertEqual(r_view.content, pdf_bytes)
        self.assertEqual(r_view.headers.get("cache-control"), "no-store")

        # Anti-IDOR: Student 2 tries to reuse Student 1's file_id_1 -> 403 Forbidden
        st2 = self._login("student2", "Stud2Pass!")
        r_idor = st2.post(
            f"/me/camps/{camp2_id}/submit",
            data={
                "ans_medical_notes": "ОК",
                "reuse_doc_passport_scan": file_id_1,
            },
            follow_redirects=False,
        )
        self.assertEqual(r_idor.status_code, 403)
        idor_events = [
            e.model_dump() for e in self.log_port.recent_events()
            if e.action == "camp.doc_reuse" and e.status == "DENY"
        ]
        self.assertTrue(idor_events, "Expected DENY audit event for IDOR reuse attempt")


if __name__ == "__main__":
    unittest.main()
