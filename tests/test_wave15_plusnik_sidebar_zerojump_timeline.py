"""Wave 15 tests: unified camp left-sidebar, multi-sheet plusnik, zero-jump HTMX, Excel housing, daily presence timeline, calendar dates, and +Задача in Works."""

from __future__ import annotations

import asyncio
import io
import unittest
from uuid import UUID, uuid4

import openpyxl
from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.crypto import hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter


class Wave15PlusnikSidebarZeroJumpTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InMemoryCoreStore()
        self.audit = LogPortEmitter()
        self.app = create_app(store=self.store, log_port=self.audit, cookie_secure=False)
        self.client = TestClient(self.app)
        self.store.users["admin15"] = {
            "user_id": uuid4(),
            "login": "admin15",
            "password_hash": hash_password("AdminPass15!"),
            "role": "ADMIN",
            "global_roles": {"SYSTEM_ADMIN"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": None,
        }
        r = self.client.post(
            "/login",
            data={"login": "admin15", "password": "AdminPass15!"},
            follow_redirects=False,
        )
        self.assertEqual(r.status_code, 303)

    def _seed_camp_with_students(self) -> tuple[str, str, str]:
        async def _go():
            ev = await self.store.create_event("camp", "2026-2027", "Зимние сборы 2026", {})
            ev_id = ev["event_id"]
            g1, g2 = uuid4(), uuid4()
            self.store.subjects[g1] = {"gid": g1, "full_name": "Иванов Иван", "grade": 9, "region": "Москва"}
            self.store.subjects[g2] = {"gid": g2, "full_name": "Петрова Анна", "grade": 11, "region": "СПб"}
            lid1 = await self.store.manual_add_subject(ev_id, g1)
            lid2 = await self.store.manual_add_subject(ev_id, g2)
            for gid_v, lid_v in ((g1, lid1), (g2, lid2)):
                self.store.camp_applications[(ev_id, gid_v)] = {
                    "event_id": ev_id,
                    "gid": gid_v,
                    "local_id": lid_v,
                    "status": "CONFIRMED",
                    "selection_source": "manual",
                    "questionnaire": {},
                    "docs": {},
                    "moderator_comment": "",
                    "invited_at": None,
                    "reminded_at": None,
                }
            return str(ev_id), lid1, lid2

        return asyncio.run(_go())

    def test_01_camp_sidebar_tabs_and_calendar_dates_sync(self) -> None:
        ev_id, _, _ = self._seed_camp_with_students()
        r_info = self.client.post(
            f"/admin/camps/{ev_id}/info",
            data={
                "start_date": "2026-12-18",
                "end_date": "2026-12-22",
                "location": "База МФТИ",
            },
            follow_redirects=False,
        )
        self.assertEqual(r_info.status_code, 303)

        r_adm = self.client.get("/admin?cal_month=2026-12")
        self.assertEqual(r_adm.status_code, 200)
        self.assertIn("Зимние сборы 2026", r_adm.text)

        for tab_name in (
            "participants", "docs", "groups", "schedule", "grades", "housing",
            "headcount", "summary", "selection", "announcements", "form", "settings",
        ):
            r_tab = self.client.get(f"/admin/camps/{ev_id}?tab={tab_name}")
            self.assertEqual(r_tab.status_code, 200, f"Tab {tab_name} failed")
            self.assertIn("ws-sidebar", r_tab.text)
            self.assertIn("Сводная ведомость", r_tab.text)

    def test_02_multi_sheet_plusnik_numeric_add_problem_and_summary_autosum(self) -> None:
        ev_id, lid1, _ = self._seed_camp_with_students()

        r1 = self.client.post(
            f"/admin/camps/{ev_id}/plusnik/create-sheet",
            data={"title": "Праки 1-2", "problems_count": "2", "date_str": "19.12.2026", "default_max": "1"},
            follow_redirects=False,
        )
        self.assertEqual(r1.status_code, 303)
        r2 = self.client.post(
            f"/admin/camps/{ev_id}/plusnik/create-sheet",
            data={"title": "Календари", "problems_count": "2", "date_str": "20.12.2026", "default_max": "1"},
            follow_redirects=False,
        )
        self.assertEqual(r2.status_code, 303)

        pl = asyncio.run(self.store.get_camp_plusnik(UUID(ev_id)))
        sh1_id = pl["sheets"][0]["sheet_id"]
        sh2_id = pl["sheets"][1]["sheet_id"]

        r_addp = self.client.post(
            f"/admin/camps/{ev_id}/plusnik/add-problem",
            data={"sheet_id": sh1_id, "label": "М", "max_score": "5"},
            follow_redirects=False,
        )
        self.assertEqual(r_addp.status_code, 303)

        rm1 = self.client.post(
            f"/admin/camps/{ev_id}/plusnik/mark",
            data={"sheet_id": sh1_id, "local_id": lid1, "problem": "1", "mark": "+"},
        )
        self.assertEqual(rm1.status_code, 200)
        self.assertIn(f"pl-pct-{sh1_id}-{lid1}", rm1.text)
        self.assertIn(f"pl-ov-sum-{lid1}", rm1.text)

        rm2 = self.client.post(
            f"/admin/camps/{ev_id}/plusnik/mark",
            data={"sheet_id": sh1_id, "local_id": lid1, "problem": "2", "mark": "0,8"},
        )
        self.assertEqual(rm2.status_code, 200)

        rm3 = self.client.post(
            f"/admin/camps/{ev_id}/plusnik/mark",
            data={"sheet_id": sh1_id, "local_id": lid1, "problem": "М", "mark": "5"},
        )
        self.assertEqual(rm3.status_code, 200)
        self.assertIn("6.8", rm3.text)

        rm4 = self.client.post(
            f"/admin/camps/{ev_id}/plusnik/mark",
            data={"sheet_id": sh2_id, "local_id": lid1, "problem": "1", "mark": "1"},
        )
        self.assertEqual(rm4.status_code, 200)
        self.assertIn("7.8", rm4.text)

        r_grades = self.client.get(f"/admin/camps/{ev_id}?tab=grades")
        self.assertEqual(r_grades.status_code, 200)
        self.assertIn("Праки 1-2", r_grades.text)
        self.assertIn("Календари", r_grades.text)
        self.assertIn("+ Задача", r_grades.text)

        r_sum = self.client.get(f"/admin/camps/{ev_id}?tab=summary")
        self.assertEqual(r_sum.status_code, 200)
        self.assertIn("Листики (сумма)", r_sum.text)
        self.assertIn("7.8", r_sum.text)

    def test_03_zero_jump_htmx_groups_housing_and_excel_template(self) -> None:
        ev_id, lid1, lid2 = self._seed_camp_with_students()
        self.client.post(f"/admin/camps/{ev_id}/groups/save", data={"name": "Группа 1"}, follow_redirects=False)
        self.client.post(f"/admin/camps/{ev_id}/groups/save", data={"name": "Группа 2"}, follow_redirects=False)

        r_grp = self.client.post(
            f"/admin/camps/{ev_id}/groups/assign",
            data={"local_id": lid1, "group_name": "Группа 1"},
            headers={"HX-Request": "true"},
        )
        self.assertEqual(r_grp.status_code, 200)
        self.assertIn("camp-groups-board", r_grp.text)
        self.assertIn("Иванов Иван", r_grp.text)

        r_gf = self.client.get(f"/admin/camps/{ev_id}?tab=groups&grade_filter=11&sort_by=grade_desc")
        self.assertEqual(r_gf.status_code, 200)
        self.assertIn("Петрова Анна", r_gf.text)
        self.assertNotIn("Иванов Иван", r_gf.text)

        r_h = self.client.post(
            f"/admin/camps/{ev_id}/housing/assign",
            data={"local_id": lid1, "room": "305"},
            headers={"HX-Request": "true"},
        )
        self.assertEqual(r_h.status_code, 200)
        self.assertIn("camp-housing-board", r_h.text)
        self.assertIn("Комната 305", r_h.text)

        r_tpl = self.client.get(f"/admin/camps/{ev_id}/housing/template.xlsx")
        self.assertEqual(r_tpl.status_code, 200)
        wb = openpyxl.load_workbook(io.BytesIO(r_tpl.content))
        ws = wb.active
        rows = list(ws.iter_rows(values_only=True))
        self.assertEqual(rows[0][4], "Комната")
        for r_idx in range(2, ws.max_row + 1):
            if ws.cell(r_idx, 1).value == lid2:
                ws.cell(r_idx, 5).value = "412"
        buf = io.BytesIO()
        wb.save(buf)
        r_imp = self.client.post(
            f"/admin/camps/{ev_id}/housing/import",
            files={"file": ("housing.xlsx", buf.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
            follow_redirects=False,
        )
        self.assertEqual(r_imp.status_code, 303)
        r_h2 = self.client.get(f"/admin/camps/{ev_id}?tab=housing")
        self.assertIn("Комната 412", r_h2.text)

    def test_04_multi_arrival_daily_presence_timeline_autosave(self) -> None:
        ev_id, lid1, _ = self._seed_camp_with_students()
        self.client.post(
            f"/admin/camps/{ev_id}/info",
            data={"start_date": "2026-12-20", "end_date": "2026-12-23"},
            follow_redirects=False,
        )
        r_hc = self.client.get(f"/admin/camps/{ev_id}?tab=headcount")
        self.assertEqual(r_hc.status_code, 200)
        self.assertIn('id="hc-meal-b-2026-12-21">2<', r_hc.text)

        r_off = self.client.post(
            f"/admin/camps/{ev_id}/headcount/toggle-day",
            data={"kind": "student", "person_key": lid1, "day_iso": "2026-12-21", "next_present": "0"},
        )
        self.assertEqual(r_off.status_code, 200)
        self.assertIn("×", r_off.text)
        self.assertIn('id="hc-meal-b-2026-12-21" hx-swap-oob="true">1<', r_off.text)

        r_on = self.client.post(
            f"/admin/camps/{ev_id}/headcount/toggle-day",
            data={"kind": "student", "person_key": lid1, "day_iso": "2026-12-21", "next_present": "1"},
        )
        self.assertEqual(r_on.status_code, 200)
        self.assertIn("✓", r_on.text)
        self.assertIn('id="hc-meal-b-2026-12-21" hx-swap-oob="true">2<', r_on.text)

    def test_05_work_add_task_column(self) -> None:
        ev_id = str(asyncio.run(self.store.create_event("probnik", "2026-2027", "Пробник декабрь", {}))["event_id"])
        r_add = self.client.post(
            f"/admin/events/{ev_id}/tasks/add",
            data={"label": "Доп. задача", "max_score": "12"},
            follow_redirects=False,
        )
        self.assertEqual(r_add.status_code, 303)
        r_page = self.client.get(f"/admin/events/{ev_id}?tab=scores")
        self.assertEqual(r_page.status_code, 200)
        self.assertIn("Доп. задача", r_page.text)


if __name__ == "__main__":
    unittest.main()
