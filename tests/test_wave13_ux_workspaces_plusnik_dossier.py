"""Wave 13 tests: Clean Admin UX, Archive, Excel Sample, 5 Camp Workspaces, Plusnik, and Student Dossiers."""

from __future__ import annotations

import io
import unittest
from uuid import uuid4

from fastapi.testclient import TestClient
from openpyxl import load_workbook

from src.core.app import create_app
from src.core.log_port import LogPortEmitter
from src.core.db import InMemoryCoreStore
from src.core.crypto import hash_password


class TestWave13UxWorkspacesPlusnikAndDossier(unittest.TestCase):
    """End-to-end verification of Wave 13A, 13B, and 13C features and RBAC boundaries."""

    def setUp(self) -> None:
        self.store = InMemoryCoreStore()
        self.audit = LogPortEmitter()
        self.app = create_app(store=self.store, log_port=self.audit, cookie_secure=False)
        self.admin = TestClient(self.app)
        self.student_client = TestClient(self.app)
        self.viewer_client = TestClient(self.app)
        self.jury_client = TestClient(self.app)

        # Register built-in modules
        self.store.modules["camp"] = ("1.0.0", {"module_id": "camp", "display_name": "Сборы"}, "k1")
        self.store.modules["probnik"] = ("1.0.0", {"module_id": "probnik", "display_name": "Пробник"}, "k2")

        # Seed Admin (SYSTEM_ADMIN)
        self.store.users["admin"] = {
            "user_id": uuid4(),
            "login": "admin",
            "password_hash": hash_password("AdminPass1!"),
            "role": "ADMIN",
            "global_roles": {"SYSTEM_ADMIN"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": None,
        }
        # Seed DOSSIER_VIEWER (brief dossier only, NO full dossier)
        self.store.users["viewer"] = {
            "user_id": uuid4(),
            "login": "viewer",
            "password_hash": hash_password("ViewerPass1!"),
            "role": "STAFF",
            "global_roles": {"DOSSIER_VIEWER"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": None,
        }
        # Seed unassigned JURY (no dossier access)
        self.store.users["jury_other"] = {
            "user_id": uuid4(),
            "login": "jury_other",
            "password_hash": hash_password("JuryPass1!"),
            "role": "STAFF",
            "global_roles": {"JURY"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": None,
        }
        # Seed 2 students
        self.gid_1 = uuid4()
        self.gid_2 = uuid4()
        self.store.subjects[self.gid_1] = {
            "gid": self.gid_1,
            "full_name": "Соколова Анна Сергеевна",
            "grade": 10,
            "region": "Москва",
            "school": "Школа 179",
            "status": "ACTIVE",
        }
        self.store.subjects[self.gid_2] = {
            "gid": self.gid_2,
            "full_name": "Петров Максим Олегович",
            "grade": 10,
            "region": "Казань",
            "school": "Лицей 131",
            "status": "ACTIVE",
        }
        self.store.users["sokolova"] = {
            "user_id": uuid4(),
            "login": "sokolova",
            "password_hash": hash_password("KidPass1!"),
            "role": "APPLICANT",
            "global_roles": {"STUDENT"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": self.gid_1,
        }
        self.store.users["petrov"] = {
            "user_id": uuid4(),
            "login": "petrov",
            "password_hash": hash_password("KidPass1!"),
            "role": "APPLICANT",
            "global_roles": {"STUDENT"},
            "status": "PENDING",
            "is_active": True,
            "subject_gid": self.gid_2,
        }

        self.admin.post("/login", data={"login": "admin", "password": "AdminPass1!"})
        self.student_client.post("/login", data={"login": "sokolova", "password": "KidPass1!"})
        self.viewer_client.post("/login", data={"login": "viewer", "password": "ViewerPass1!"})
        self.jury_client.post("/login", data={"login": "jury_other", "password": "JuryPass1!"})

    def test_wave13a_clean_admin_archive_excel_import_and_smart_user_search(self) -> None:
        # 1. Clean /admin: no sysadmin button, no pick_uid leak text, no 'load' on search
        r = self.admin.get("/admin")
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("Модули и манифесты →", r.text)
        self.assertNotIn("без утечки gid", r.text)
        self.assertNotIn("delay:400ms, load", r.text)

        # Empty search returns hint, not full roster
        r_empty = self.admin.get("/admin/search", params={"q": ""})
        self.assertEqual(r_empty.status_code, 200)
        self.assertNotIn("Соколова", r_empty.text)

        # 2. Create event with dates and archive/unarchive it
        r_cr = self.admin.post(
            "/admin/events/create",
            data={"module_ref": "probnik|1.0.0", "title": "Осенний пробник", "dates": "10–12 октября 2026"},
            follow_redirects=False,
        )
        self.assertEqual(r_cr.status_code, 303)
        ev_id = next(iter(self.store.events.keys()))

        r_act = self.admin.get("/admin?show=active")
        self.assertIn("10–12 октября 2026", r_act.text)
        self.assertIn("Осенний пробник", r_act.text)

        r_arch = self.admin.post(f"/admin/events/{ev_id}/archive", data={"archived": "1"})
        self.assertEqual(r_arch.status_code, 200)
        self.assertIn("В архиве", r_arch.text)
        self.assertNotIn("Осенний пробник", self.admin.get("/admin?show=active").text)
        self.assertIn("Осенний пробник", self.admin.get("/admin?show=archived").text)

        # 3. Excel (.xlsx) sample download
        r_xlsx = self.admin.get("/admin/import/sample-students.xlsx")
        self.assertEqual(r_xlsx.status_code, 200)
        self.assertIn("spreadsheetml.sheet", r_xlsx.headers["content-type"])
        wb = load_workbook(io.BytesIO(r_xlsx.content))
        ws = wb.active
        self.assertEqual(ws.cell(1, 1).value, "ФИО")

        # 4. Auto-generated metric_key from human Russian metric_name
        csv_bytes = "ФИО,Балл\nСоколова Анна Сергеевна,88.5\n".encode("utf-8")
        r_imp = self.admin.post(
            "/admin/import",
            data={"event_id": str(ev_id), "metric_name": "Осенний тур 1"},
            files={"file": ("scores.csv", csv_bytes, "text/csv")},
        )
        self.assertEqual(r_imp.status_code, 200)
        self.assertTrue(
            any(f["field_key"] == "mod.probnik.osenniy_tur_1" and f["value"] == 88.5 for f in self.store.facts)
        )

        # 5. Smart /admin/users: PENDING shown immediately, search by FIO works
        r_u = self.admin.get("/admin/users")
        self.assertEqual(r_u.status_code, 200)
        self.assertIn("Ожидают одобрения (1)", r_u.text)
        self.assertIn("Петров Максим Олегович", r_u.text)
        self.assertNotIn("Соколова Анна Сергеевна", r_u.text)  # hidden until searched

        r_us = self.admin.get("/admin/users/search", params={"q": "Соколова"})
        self.assertEqual(r_us.status_code, 200)
        self.assertIn("Соколова Анна Сергеевна", r_us.text)
        self.assertNotIn("Петров Максим Олегович", r_us.text)

    def test_wave13b_and_13c_five_camp_workspaces_plusnik_and_dossiers(self) -> None:
        # Create camp and add both students
        self.admin.post(
            "/admin/events/create",
            data={"module_ref": "camp|1.0.0", "title": "Зимние сборы 2026", "dates": "10–20 января 2027"},
            follow_redirects=False,
        )
        camp_id = next(iter(self.store.events.keys()))
        r_s1 = self.admin.get("/admin/search", params={"q": "Соколова", "fixed_event_id": str(camp_id)})
        self.assertEqual(r_s1.status_code, 200)
        # Grab pick_uid from hidden input
        import re
        m1 = re.search(r'name="pick_uid" value="([^"]+)"', r_s1.text)
        assert m1 is not None
        pick_1 = m1.group(1)
        self.admin.post("/admin/manual-add", data={"pick_uid": pick_1, "event_id": str(camp_id), "reason": "Тест"})

        r_s2 = self.admin.get("/admin/search", params={"q": "Петров", "fixed_event_id": str(camp_id)})
        m2 = re.search(r'name="pick_uid" value="([^"]+)"', r_s2.text)
        assert m2 is not None
        self.admin.post("/admin/manual-add", data={"pick_uid": m2.group(1), "event_id": str(camp_id), "reason": "Тест"})

        lid_1 = self.store.rev_id_map[(camp_id, self.gid_1)]
        lid_2 = self.store.rev_id_map[(camp_id, self.gid_2)]

        # Workspace 1 (docs): clean Actions dropdown
        r_docs = self.admin.get(f"/admin/camps/{camp_id}?tab=docs")
        self.assertEqual(r_docs.status_code, 200)
        self.assertIn("Действия ▾", r_docs.text)
        self.assertIn("Расписание", r_docs.text)
        self.assertIn("Плюсник / Оценки", r_docs.text)

        # Workspace 3 (groups): create group and assign student 1
        self.admin.post(
            f"/admin/camps/{camp_id}/groups/save",
            data={"name": "Группа А", "curator": "Иван Преп", "room": "Ауд. 101"},
            follow_redirects=False,
        )
        self.admin.post(
            f"/admin/camps/{camp_id}/groups/assign",
            data={"local_id": lid_1, "group_name": "Группа А"},
            follow_redirects=False,
        )
        r_grp = self.admin.get(f"/admin/camps/{camp_id}?tab=groups")
        self.assertIn("Группа А", r_grp.text)
        self.assertIn("Соколова Анна Сергеевна", r_grp.text)

        # Workspace 2 (schedule): add slot for Группа А and verify student sees it in /me/camps/{camp_id}
        self.admin.post(
            f"/admin/camps/{camp_id}/schedule/save",
            data={
                "day": "День 1",
                "time_range": "09:30–11:00",
                "group_name": "Группа А",
                "subject": "Небесная механика",
                "teacher": "Иван Преп",
                "room": "101",
            },
            follow_redirects=False,
        )
        r_sched = self.admin.get(f"/admin/camps/{camp_id}?tab=schedule")
        self.assertIn("Небесная механика", r_sched.text)
        r_me = self.student_client.get(f"/me/camps/{camp_id}")
        self.assertEqual(r_me.status_code, 200)
        self.assertIn("Моё расписание", r_me.text)
        self.assertIn("Небесная механика", r_me.text)

        # Workspace 4 (grades / Plusnik): create sheet, put '+' and '±', verify OOB total 1.5 and core.facts sync
        r_sh = self.admin.post(
            f"/admin/camps/{camp_id}/plusnik/create-sheet",
            data={"title": "Листок 1", "problems_count": "4"},
            follow_redirects=False,
        )
        self.assertEqual(r_sh.status_code, 303)
        sheet_id = self.store.events[camp_id]["config_json"]["plusnik"]["sheets"][0]["sheet_id"]
        r_m1 = self.admin.post(
            f"/admin/camps/{camp_id}/plusnik/mark",
            data={"sheet_id": sheet_id, "local_id": lid_1, "problem": "1", "mark": "+"},
        )
        self.assertEqual(r_m1.status_code, 200)
        r_m2 = self.admin.post(
            f"/admin/camps/{camp_id}/plusnik/mark",
            data={"sheet_id": sheet_id, "local_id": lid_1, "problem": "2", "mark": "±"},
        )
        self.assertEqual(r_m2.status_code, 200)
        self.assertIn(">1.5<", r_m2.text)
        self.assertTrue(
            any(f["field_key"] == f"mod.camp_plusnik.{sheet_id}" and f["value"] == 1.5 for f in self.store.facts)
        )

        # Workspace 5 (housing): assign both students to room 305
        self.admin.post(f"/admin/camps/{camp_id}/housing/assign", data={"local_id": lid_1, "room": "305"}, follow_redirects=False)
        self.admin.post(f"/admin/camps/{camp_id}/housing/assign", data={"local_id": lid_2, "room": "305"}, follow_redirects=False)
        r_house = self.admin.get(f"/admin/camps/{camp_id}?tab=housing")
        self.assertIn("Комната 305", r_house.text)
        self.assertIn("2 чел.", r_house.text)

        # Wave C: Brief Student Dossier RBAC & Edit
        # Unassigned jury and student are blocked (403)
        self.assertEqual(self.jury_client.get(f"/admin/students/gid/{self.gid_1}").status_code, 403)
        self.assertEqual(self.student_client.get(f"/admin/students/gid/{self.gid_1}").status_code, 403)

        # DOSSIER_VIEWER can view Brief Dossier, but NOT Full Dossier
        r_bv = self.viewer_client.get(f"/admin/students/gid/{self.gid_1}")
        self.assertEqual(r_bv.status_code, 200)
        self.assertIn("Соколова Анна Сергеевна", r_bv.text)
        self.assertEqual(self.viewer_client.get(f"/admin/students/gid/{self.gid_1}/full-dossier").status_code, 403)

        # Admin edits PII card and views Achievements tab
        self.admin.post(
            f"/admin/students/gid/{self.gid_1}/edit",
            data={
                "full_name": "Соколова Анна Сергеевна",
                "birth_date": "15.05.2010",
                "grade": "10",
                "region": "Москва",
                "school": "Школа 179",
                "parent_name": "Соколова Мария Ивановна",
                "parent_phone": "+79990001122",
            },
            follow_redirects=False,
        )
        r_prof = self.admin.get(f"/admin/students/gid/{self.gid_1}")
        self.assertIn("15.05.2010", r_prof.text)
        self.assertIn("+79990001122", r_prof.text)

        r_ach = self.admin.get(f"/admin/students/gid/{self.gid_1}?tab=achievements")
        self.assertIn("Зимние сборы 2026", r_ach.text)
        self.assertIn("1.5", r_ach.text)

        # Wave C: Break-Glass Full Dossier with Roommate History & PROTOCOL Audit
        r_gate = self.admin.get(f"/admin/students/gid/{self.gid_1}/full-dossier")
        self.assertEqual(r_gate.status_code, 200)
        self.assertIn("Требуется обоснование доступа", r_gate.text)
        self.assertNotIn("Петров Максим Олегович", r_gate.text)  # hidden before break-glass!

        # Short reason rejected (400)
        r_bad = self.admin.post(f"/admin/students/gid/{self.gid_1}/full-dossier", data={"reason": "123"})
        self.assertEqual(r_bad.status_code, 400)

        # Valid reason unlocks Full Dossier with Roommate History and logs PROTOCOL audit
        r_full = self.admin.post(
            f"/admin/students/gid/{self.gid_1}/full-dossier",
            data={"reason": "Проверка расселения по запросу организатора"},
        )
        self.assertEqual(r_full.status_code, 200)
        self.assertIn("Комн. 305", r_full.text)
        self.assertIn("Петров Максим Олегович", r_full.text)
        self.assertTrue(
            any(
                ev.action == "dossier.full_access"
                and ev.status == "ALLOW"
                and (ev.meta or {}).get("audit_level") == "PROTOCOL"
                for ev in self.audit._recent
            )
        )


if __name__ == "__main__":
    unittest.main()
