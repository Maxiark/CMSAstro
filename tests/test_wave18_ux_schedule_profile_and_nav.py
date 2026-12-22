"""Wave 18 tests: client-side sorting, self-edit profile + updated timestamp, Мероприятия & modal, sysadmin gate, module rename, and decoupled camp schedule."""

from __future__ import annotations

import asyncio
import base64
import unittest
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.crypto import hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter


class Wave18Tests(unittest.TestCase):
    """End-to-end verification of Wave 18 UX, navigation, profile self-edit, and modular camp schedule."""

    def setUp(self) -> None:
        self.store = InMemoryCoreStore()
        self.log_port = LogPortEmitter()
        self.app = create_app(
            store=self.store,
            log_port=self.log_port,
            cookie_secure=False,
        )
        self.client = TestClient(self.app)
        self.admin_uid = uuid4()
        self.store.users["admin"] = {
            "user_id": self.admin_uid,
            "login": "admin",
            "password_hash": hash_password("adminpass1"),
            "role": "SYSTEM_ADMIN",
            "global_roles": {"SYSTEM_ADMIN"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": None,
        }
        self._login("admin", "adminpass1")
        self.client.post("/admin/settings/sync-builtin-modules", follow_redirects=False)

    def _login(self, login: str, password: str) -> None:
        r = self.client.post("/login", data={"login": login, "password": password}, follow_redirects=False)
        self.assertEqual(r.status_code, 303)

    def _seed_student(self, login: str, fio: str, grade: int = 10) -> tuple[UUID, UUID]:
        gid = uuid4()
        self.store.subjects[gid] = {
            "gid": gid,
            "full_name": fio,
            "grade": grade,
            "region": "Москва",
            "status": "ACTIVE",
            "pii": {"full_name": fio, "school": "Школа 179"},
        }
        uid = uuid4()
        self.store.users[login] = {
            "user_id": uid,
            "login": login,
            "password_hash": hash_password("pass1234"),
            "role": "STUDENT",
            "global_roles": {"STUDENT"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": gid,
        }
        return uid, gid

    def test_01_nav_user_menu_meropriyatiya_modal_deadlines_and_module_rename(self) -> None:
        """Verify header user menu, Мероприятия label, collapsed Меню button, + Новое мероприятие modal, deadlines in /admin, and module rename."""
        r = self.client.get("/admin")
        self.assertEqual(r.status_code, 200)
        self.assertIn(">Мероприятия</a>", r.text)
        self.assertIn("Меню ⇄", r.text)
        self.assertIn("+ Новое мероприятие", r.text)
        self.assertIn('id="createEventModal"', r.text)
        self.assertIn('id="deadlines-card"', r.text)
        # User menu contains Личный кабинет, Справка, Выйти
        self.assertIn('href="/me">Личный кабинет</a>', r.text)
        self.assertIn('href="/help">Справка</a>', r.text)
        # Default probnik module name is Работы, not Осенний пробник 2026
        self.assertIn("Работы", r.text)
        self.assertNotIn("Осенний пробник 2026", r.text)

        # Add deadline from /admin redirects back to /admin#deadlines-card
        r_dl = self.client.post(
            "/admin/settings/deadlines/add",
            data={"due_date": "25.12.2026", "title": "Сдать анкету", "url": "/me", "next_url": "/admin#deadlines-card"},
            follow_redirects=False,
        )
        self.assertEqual(r_dl.status_code, 303)
        self.assertEqual(r_dl.headers["location"], "/admin#deadlines-card")
        self.assertIn("Сдать анкету", self.client.get("/admin").text)

        # Settings hides modules/apps behind sysadmin warning gate & supports renaming modules
        rs = self.client.get("/admin/settings")
        self.assertEqual(rs.status_code, 200)
        self.assertIn("Расширенные настройки (сисадмин)", rs.text)
        self.assertIn("опасная системная зона", rs.text)
        self.assertIn("/admin/settings/modules/rename", rs.text)

        r_ren = self.client.post(
            "/admin/settings/modules/rename",
            data={"module_id": "probnik_autumn_2026", "display_name": "Олимпиадные работы"},
            follow_redirects=False,
        )
        self.assertEqual(r_ren.status_code, 303)
        self.assertIn("Олимпиадные работы", self.client.get("/admin").text)

    def test_02_me_profile_self_edit_and_dossier_updated_timestamp(self) -> None:
        """Student edits personal info in /me; timestamp appears in /me and admin dossier."""
        _, gid = self._seed_student("st_edit", "Соколов Артём", grade=9)
        self._login("st_edit", "pass1234")

        r_me = self.client.get("/me")
        self.assertEqual(r_me.status_code, 200)
        self.assertIn("Редактировать личные данные", r_me.text)

        r_post = self.client.post(
            "/me/profile",
            data={
                "full_name": "Соколов Артём Игоревич",
                "birth_date": "12.05.2011",
                "grade": "10",
                "region": "Санкт-Петербург",
                "school": "ФМЛ 239",
                "phone": "+79991112233",
                "email": "artem@example.org",
                "telegram": "@artem_astro",
                "parent_name": "Соколов Игорь",
                "parent_phone": "+79990000000",
            },
            follow_redirects=False,
        )
        self.assertEqual(r_post.status_code, 303)

        r_me2 = self.client.get("/me")
        self.assertIn("Соколов Артём Игоревич", r_me2.text)
        self.assertIn("ФМЛ 239", r_me2.text)
        self.assertIn("Данные обновлены:", r_me2.text)

        # Admin sees the updated timestamp in student dossier
        self._login("admin", "adminpass1")
        r_dos = self.client.get(f"/admin/students/gid/{gid}")
        self.assertEqual(r_dos.status_code, 200)
        self.assertIn("Соколов Артём Игоревич", r_dos.text)
        self.assertIn("Данные обновлены:", r_dos.text)

    def test_03_decoupled_camp_schedule_spoilers_bulk_edit_template_copy_and_merged_swap(self) -> None:
        """Test all-days spoilers, bulk save, editable common events, template save, day copy, and merged-cell swap."""
        self.client.post(
            "/admin/events/create",
            data={"module_ref": "camp|1.0.0", "title": "Зимние сборы 2027", "start_date": "2027-01-10", "end_date": "2027-01-12"},
            follow_redirects=False,
        )
        events = asyncio.run(self.store.list_events())
        ev_id = next(e["event_id"] for e in events if e["title"] == "Зимние сборы 2027")

        # Create 3 study groups and verify client-side sorting in groups tab (no server reload links in <th>)
        for gn in ("Группа 1", "Группа 2", "Группа 3"):
            self.client.post(f"/admin/camps/{ev_id}/groups/save", data={"name": gn}, follow_redirects=False)
        r_grp = self.client.get(f"/admin/camps/{ev_id}?tab=groups")
        self.assertEqual(r_grp.status_code, 200)
        self.assertNotIn("&sort_by=name", r_grp.text)

        # Schedule tab lists all 3 days in spoilers with 'Добавить расписание на этот день'
        r_sch0 = self.client.get(f"/admin/camps/{ev_id}?tab=schedule")
        self.assertEqual(r_sch0.status_code, 200)
        self.assertIn('id="day-2027-01-10"', r_sch0.text)
        self.assertIn('id="day-2027-01-11"', r_sch0.text)
        self.assertIn('id="day-2027-01-12"', r_sch0.text)
        self.assertIn("Добавить расписание на этот день", r_sch0.text)

        # Init Day 1 from default template
        self.client.post(
            f"/admin/camps/{ev_id}/timetable/init-day",
            data={"day_key": "2027-01-10"},
            follow_redirects=False,
        )
        cfg = asyncio.run(self.store.get_event_config(ev_id))
        rows = cfg["timetable"]["days"]["2027-01-10"]["rows"]
        pair_rows = [r for r in rows if r["kind"] == "pair"]
        self.assertGreaterEqual(len(pair_rows), 2)

        # Bulk-save Day 1: Pair 1 has merged lecture (span=2 for Группа 1+2) and Группа 3 separate; Pair 2 has 3 separate subjects
        r1_id = pair_rows[0]["row_id"]
        r2_id = pair_rows[1]["row_id"]
        for r in rows:
            if r["row_id"] == r1_id:
                r["cells"] = {
                    "Группа 1": {"subject": "Общая лекция", "teacher": "Иванов", "room": "Актовый", "span": 2},
                    "Группа 3": {"subject": "Телескопы", "teacher": "Петров", "room": "50.2", "span": 1},
                }
            elif r["row_id"] == r2_id:
                r["cells"] = {
                    "Группа 1": {"subject": "Праки Г1", "teacher": "А1", "room": "101", "span": 1},
                    "Группа 2": {"subject": "Праки Г2", "teacher": "А2", "room": "102", "span": 1},
                    "Группа 3": {"subject": "Праки Г3", "teacher": "А3", "room": "103", "span": 1},
                }
            elif r["kind"] == "common" and r.get("title") == "Обед":
                r["title"] = "Праздничный обед"

        r_save = self.client.post(
            f"/admin/camps/{ev_id}/timetable/save-day",
            json={"day_key": "2027-01-10", "rows": rows},
        )
        self.assertEqual(r_save.status_code, 200)
        self.assertTrue(r_save.json()["ok"])

        # Swap Pair 1 (merged span=2 at group_idx=0) DOWN with Pair 2 -> must move BOTH Группа 1 & Группа 2 cells together, leaving Группа 3 untouched!
        r_sw = self.client.post(
            f"/admin/camps/{ev_id}/timetable/swap",
            data={"day_key": "2027-01-10", "row_id": r1_id, "group_idx": "0", "direction": "down"},
        )
        self.assertEqual(r_sw.status_code, 200)
        self.assertTrue(r_sw.json()["ok"])

        cfg2 = asyncio.run(self.store.get_event_config(ev_id))
        rows2 = {r["row_id"]: r for r in cfg2["timetable"]["days"]["2027-01-10"]["rows"]}
        # Merged lecture moved to r2_id; Праки Г1 and Праки Г2 moved to r1_id; Группа 3 stayed in place
        self.assertEqual(rows2[r2_id]["cells"]["Группа 1"]["subject"], "Общая лекция")
        self.assertEqual(rows2[r2_id]["cells"]["Группа 1"]["span"], 2)
        self.assertEqual(rows2[r1_id]["cells"]["Группа 1"]["subject"], "Праки Г1")
        self.assertEqual(rows2[r1_id]["cells"]["Группа 2"]["subject"], "Праки Г2")
        self.assertEqual(rows2[r1_id]["cells"]["Группа 3"]["subject"], "Телескопы")
        self.assertEqual(rows2[r2_id]["cells"]["Группа 3"]["subject"], "Праки Г3")

        # Save Day 1 as template -> strips subjects/teachers, keeps structure & edited common row title
        self.client.post(
            f"/admin/camps/{ev_id}/timetable/save-template",
            data={"day_key": "2027-01-10"},
            follow_redirects=False,
        )
        # Init Day 2 from saved template -> has 'Праздничный обед' and empty subjects
        self.client.post(
            f"/admin/camps/{ev_id}/timetable/init-day",
            data={"day_key": "2027-01-11"},
            follow_redirects=False,
        )
        cfg3 = asyncio.run(self.store.get_event_config(ev_id))
        d2_rows = cfg3["timetable"]["days"]["2027-01-11"]["rows"]
        self.assertTrue(any(r.get("title") == "Праздничный обед" for r in d2_rows))
        self.assertFalse(any(
            c.get("subject")
            for r in d2_rows if r["kind"] == "pair"
            for c in (r.get("cells") or {}).values()
        ))

        # Copy Day 1 directly into Day 3 -> preserves subjects
        self.client.post(
            f"/admin/camps/{ev_id}/timetable/init-day",
            data={"day_key": "2027-01-12", "source_day_key": "2027-01-10"},
            follow_redirects=False,
        )
        cfg4 = asyncio.run(self.store.get_event_config(ev_id))
        d3_rows = cfg4["timetable"]["days"]["2027-01-12"]["rows"]
        self.assertTrue(any(
            c.get("subject") == "Общая лекция"
            for r in d3_rows if r["kind"] == "pair"
            for c in (r.get("cells") or {}).values()
        ))

        # Schedule tables must have data-no-sort="1"
        r_sch = self.client.get(f"/admin/camps/{ev_id}?tab=schedule")
        self.assertEqual(r_sch.status_code, 200)
        self.assertIn('class="tt-table" data-no-sort="1"', r_sch.text)


if __name__ == "__main__":
    unittest.main()
