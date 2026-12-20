"""Wave 14 integration tests: Postgres dossier SQL audit, module-grouped admin + calendar,
Контингент, Работы task-based workbench + Excel template, and camp template timetable & columnar groups."""

from __future__ import annotations

import asyncio
import io
import unittest
from datetime import date, timedelta
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from openpyxl import load_workbook

from src.core.app import create_app
from src.core.crypto import hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter


class TestWave14ModulesCalendarWorksTimetable(unittest.TestCase):
    """End-to-end tests for all Wave 14 features and the Postgres dossier SQL fix."""

    def setUp(self) -> None:
        self.store = InMemoryCoreStore()
        self.audit = LogPortEmitter()
        self.app = create_app(store=self.store, log_port=self.audit, cookie_secure=False)
        self.client = TestClient(self.app)
        self.student_client = TestClient(self.app)

        # Seed Admin
        self.store.users["admin14"] = {
            "user_id": uuid4(),
            "login": "admin14",
            "password_hash": hash_password("AdminPass14!"),
            "role": "ADMIN",
            "global_roles": {"SYSTEM_ADMIN"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": None,
        }

        # Seed two students
        self.gid1 = uuid4()
        self.store.subjects[self.gid1] = {
            "gid": self.gid1,
            "full_name": "Иванов Пётр Сергеевич",
            "grade": 10,
            "region": "Москва",
            "contacts": {"email": "ivanov14@example.com"},
        }
        self.store.users["ivanov14"] = {
            "user_id": uuid4(),
            "login": "ivanov14",
            "password_hash": hash_password("StudPass14!"),
            "role": "STUDENT",
            "global_roles": {"STUDENT"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": self.gid1,
        }

        self.gid2 = uuid4()
        self.store.subjects[self.gid2] = {
            "gid": self.gid2,
            "full_name": "Смирнова Анна Олеговна",
            "grade": 11,
            "region": "Санкт-Петербург",
            "contacts": {"email": "smirnova14@example.com"},
        }
        self.store.users["smirnova14"] = {
            "user_id": uuid4(),
            "login": "smirnova14",
            "password_hash": hash_password("StudPass14!"),
            "role": "STUDENT",
            "global_roles": {"STUDENT"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": self.gid2,
        }

    def _login(self, client: TestClient, login: str, password: str) -> None:
        r = client.post("/login", data={"login": login, "password": password}, follow_redirects=False)
        self.assertEqual(r.status_code, 303)

    def test_postgres_dossier_sql_uses_verified_schema_columns(self) -> None:
        """Static SQL audit: ensure PostgresCoreStore.get_student_dossier uses child_gid and created_at."""
        with open("src/core/db.py", encoding="utf-8") as f:
            src = f.read()
        pg_idx = src.find("class PostgresCoreStore")
        idx = src.find("async def get_student_dossier(", pg_idx)
        self.assertGreater(idx, 0)
        method_src = src[idx : idx + 3500]
        self.assertIn("r.child_gid = $1", method_src)
        self.assertNotIn("r.subject_gid", method_src)
        self.assertIn("created_at", method_src)
        self.assertNotIn("ORDER BY recorded_at", method_src)

    def test_admin_module_sidebar_upcoming_past_calendar_and_kontingent(self) -> None:
        """Admin console groups events by module, splits upcoming/past, renders calendar, and moves search to Контингент."""
        self._login(self.client, "admin14", "AdminPass14!")
        r_sync = self.client.post("/admin/settings/sync-builtin-modules", follow_redirects=False)
        self.assertEqual(r_sync.status_code, 303)

        today = date.today()
        future_start = (today + timedelta(days=5)).isoformat()
        future_end = (today + timedelta(days=10)).isoformat()
        past_start = (today - timedelta(days=20)).isoformat()
        past_end = (today - timedelta(days=15)).isoformat()

        r1 = self.client.post(
            "/admin/events/create",
            data={
                "module_ref": "camp|1.0.0",
                "title": "Весенние сборы 2027",
                "start_date": future_start,
                "end_date": future_end,
            },
            follow_redirects=False,
        )
        self.assertEqual(r1.status_code, 303)
        r2 = self.client.post(
            "/admin/events/create",
            data={
                "module_ref": "probnik|1.0.0",
                "title": "Диагностическая работа №1",
                "start_date": past_start,
                "end_date": past_end,
            },
            follow_redirects=False,
        )
        self.assertEqual(r2.status_code, 303)

        r_adm = self.client.get("/admin")
        self.assertEqual(r_adm.status_code, 200)
        html = r_adm.text
        self.assertIn("Контингент", html)
        self.assertNotIn('href="/admin/import">Импорт</a>', html)
        self.assertIn("Работы", html)
        self.assertIn("Ближайшие и текущие", html)
        self.assertIn("Прошедшие", html)
        self.assertIn("Весенние сборы 2027", html)
        self.assertIn("Диагностическая работа №1", html)
        self.assertIn("События месяца", html)

        # Filter by module=probnik
        r_mod = self.client.get("/admin?module=probnik")
        self.assertEqual(r_mod.status_code, 200)
        main_section = r_mod.text.split("<section")[1].split("</section>")[0]
        self.assertIn("Диагностическая работа №1", main_section)
        self.assertNotIn("Весенние сборы 2027", main_section)

        # Check Контингент (/admin/users) has embedded Excel student import
        r_users = self.client.get("/admin/users")
        self.assertEqual(r_users.status_code, 200)
        self.assertIn("Контингент", r_users.text)
        self.assertIn("/admin/import/students", r_users.text)
        self.assertIn("/admin/import/sample-students.xlsx", r_users.text)

    def test_works_task_based_grading_htmx_autosum_and_excel_template(self) -> None:
        """Работы (/admin/events/{id}) supports task setup, HTMX inline scoring with auto-sum, Excel download, and settings."""
        self._login(self.client, "admin14", "AdminPass14!")
        self.client.post("/admin/settings/sync-builtin-modules", follow_redirects=False)
        self.client.post(
            "/admin/events/create",
            data={"module_ref": "probnik|1.0.0", "title": "Отборочная работа №2", "start_date": "2026-12-20"},
            follow_redirects=False,
        )
        evs = asyncio.run(self.store.list_events())
        work_ev = next(e for e in evs if e["title"] == "Отборочная работа №2")
        ev_id: UUID = work_ev["event_id"]
        lid1 = asyncio.run(self.store.manual_add_subject(ev_id, self.gid1))

        # Configure 3 tasks with max 8 points each
        r_tasks = self.client.post(
            f"/admin/events/{ev_id}/tasks",
            data={"tasks_count": "3", "default_max": "8"},
            follow_redirects=False,
        )
        self.assertEqual(r_tasks.status_code, 303)

        # Inline HTMX score entry for task 1 & task 2
        r_sc1 = self.client.post(
            f"/admin/events/{ev_id}/task-score",
            data={"local_id": lid1, "task_id": "t1", "score": "7.5"},
        )
        self.assertEqual(r_sc1.status_code, 200)
        self.assertIn("7.5", r_sc1.text)

        r_sc2 = self.client.post(
            f"/admin/events/{ev_id}/task-score",
            data={"local_id": lid1, "task_id": "t2", "score": "6"},
        )
        self.assertEqual(r_sc2.status_code, 200)
        self.assertIn("13.5", r_sc2.text)

        # Download pre-filled Excel template
        r_xlsx = self.client.get(f"/admin/events/{ev_id}/template.xlsx")
        self.assertEqual(r_xlsx.status_code, 200)
        wb = load_workbook(io.BytesIO(r_xlsx.content))
        ws = wb.active
        headers = [ws.cell(row=1, column=c).value for c in range(1, ws.max_column + 1)]
        self.assertIn("ФИО", headers)
        self.assertTrue(any("Задача 1" in str(h) for h in headers))
        self.assertIn("Сумма", headers)
        self.assertEqual(ws.cell(row=2, column=ws.max_column).value, 13.5)

        # Save settings (custom dates + metric_key override)
        r_set = self.client.post(
            f"/admin/events/{ev_id}/settings",
            data={"start_date": "2026-12-20", "end_date": "2026-12-21", "metric_key": "mod.probnik.custom_work2"},
            follow_redirects=False,
        )
        self.assertEqual(r_set.status_code, 303)
        r_set_page = self.client.get(f"/admin/events/{ev_id}?tab=settings")
        self.assertEqual(r_set_page.status_code, 200)
        self.assertIn("mod.probnik.custom_work2", r_set_page.text)

    def test_camp_template_timetable_student_view_and_columnar_groups(self) -> None:
        """Camp schedule builds a template day matrix, edits 3-line cells, shows to students, and groups use columnar ⇄ transfer."""
        self._login(self.client, "admin14", "AdminPass14!")
        self.client.post("/admin/settings/sync-builtin-modules", follow_redirects=False)
        self.client.post(
            "/admin/events/create",
            data={"module_ref": "camp|1.0.0", "title": "Декабрьские сборы 2026", "start_date": "2026-12-20"},
            follow_redirects=False,
        )
        evs = asyncio.run(self.store.list_events())
        camp_ev = next(e for e in evs if e["title"] == "Декабрьские сборы 2026")
        ev_id: UUID = camp_ev["event_id"]
        lid1 = asyncio.run(self.store.manual_add_subject(ev_id, self.gid1))
        lid2 = asyncio.run(self.store.manual_add_subject(ev_id, self.gid2))
        self.store.camp_applications[(ev_id, self.gid1)] = {
            "event_id": ev_id,
            "gid": self.gid1,
            "local_id": lid1,
            "status": "CONFIRMED",
            "selection_source": "manual",
            "score": None,
            "questionnaire": {},
            "docs": {},
            "moderator_comment": "",
            "invited_at": None,
            "reminded_count": 0,
            "reminded_at": None,
            "confirmed_at": None,
            "updated_at": "",
        }

        # Create 2 groups and assign students
        self.client.post(f"/admin/camps/{ev_id}/groups/save", data={"name": "Группа 1", "curator": "Федоров В. С.", "room": "кз"}, follow_redirects=False)
        self.client.post(f"/admin/camps/{ev_id}/groups/save", data={"name": "Группа 2", "curator": "Татарникова А. А.", "room": "50.1"}, follow_redirects=False)
        self.client.post(f"/admin/camps/{ev_id}/groups/assign", data={"local_id": lid1, "group_name": "Группа 1"}, follow_redirects=False)
        self.client.post(f"/admin/camps/{ev_id}/groups/assign", data={"local_id": lid2, "group_name": "Группа 2"}, follow_redirects=False)

        # Verify columnar groups board & transfer button ⇄
        r_grp = self.client.get(f"/admin/camps/{ev_id}?tab=groups")
        self.assertEqual(r_grp.status_code, 200)
        self.assertIn("group-columns", r_grp.text)
        self.assertIn("⇄", r_grp.text)

        # Initialize template day matching user's screenshot
        r_init = self.client.post(
            f"/admin/camps/{ev_id}/timetable/init-day",
            data={
                "day_key": "2026-12-20",
                "day_label": "20.12.2026, воскресенье",
                "pairs_count": "5",
                "pair_time_1": "9:15 - 10:45",
            },
            follow_redirects=False,
        )
        self.assertEqual(r_init.status_code, 303)

        # Edit 1st pair for Группа 1
        r_cell = self.client.post(
            f"/admin/camps/{ev_id}/timetable/cell",
            data={
                "day_key": "2026-12-20",
                "row_id": "r_pair_1",
                "group_name": "Группа 1",
                "subject": "Праки",
                "teacher": "Федоров В. С. / Аркушин М. М.",
                "room": "кз",
            },
            follow_redirects=False,
        )
        self.assertEqual(r_cell.status_code, 303)

        r_sched = self.client.get(f"/admin/camps/{ev_id}?tab=schedule&day_filter=2026-12-20")
        self.assertEqual(r_sched.status_code, 200)
        self.assertIn("20.12.2026, воскресенье", r_sched.text)
        self.assertIn("Подъем", r_sched.text)
        self.assertIn("Праки", r_sched.text)
        self.assertIn("Федоров В. С. / Аркушин М. М.", r_sched.text)

        # Login as student 1 (Группа 1) and verify they see regime + their pair
        self._login(self.student_client, "ivanov14", "StudPass14!")
        r_me = self.student_client.get(f"/me/camps/{ev_id}")
        self.assertEqual(r_me.status_code, 200)
        self.assertIn("Подъем", r_me.text)
        self.assertIn("Праки", r_me.text)


if __name__ == "__main__":
    unittest.main()
