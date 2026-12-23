"""Wave 20 tests: presence journal FIO/actor, timetable UX/scroll/merge/swap/ready, work title edit, profile validation, student schedule."""

from __future__ import annotations

import asyncio
from datetime import timedelta
import unittest
from uuid import uuid4

from fastapi.testclient import TestClient

from src.core.app import create_app, sync_builtin_modules
from src.core.crypto import PiiCipher, hash_password
from src.core.db import InMemoryCoreStore
from src.modules.camp import schedule as camp_schedule


class Wave20Tests(unittest.TestCase):
    """Verify all 5 Wave 20 UX & functional improvements."""

    def setUp(self) -> None:
        self.store = InMemoryCoreStore()
        self.pii_cipher = PiiCipher(b"0" * 32)
        asyncio.run(sync_builtin_modules(self.store))
        self.admin_uid = uuid4()
        self.store.users["admin_w20"] = {
            "user_id": self.admin_uid,
            "login": "admin_w20",
            "password_hash": hash_password("adminpass1"),
            "role": "SYSTEM_ADMIN",
            "global_roles": {"SYSTEM_ADMIN"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": None,
        }
        self.student_gid = uuid4()
        self.student_uid = uuid4()
        self.store.subjects[self.student_gid] = {
            "gid": self.student_gid,
            "grade": 10,
            "region": "Москва",
        }
        asyncio.run(self.store.update_student_pii_card(self.student_gid, {"full_name": "Иванов Иван Петрович"}))
        self.store.users["student_w20"] = {
            "user_id": self.student_uid,
            "login": "student_w20",
            "password_hash": hash_password("studpass1"),
            "role": "STUDENT",
            "global_roles": {"STUDENT"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": self.student_gid,
        }
        self.app = create_app(store=self.store, start_tcp_log_port=False, cookie_secure=False)
        self.client = TestClient(self.app)

    def _login(self, login: str, password: str) -> None:
        r = self.client.post("/login", data={"login": login, "password": password}, follow_redirects=False)
        self.assertEqual(r.status_code, 303)

    def _create_camp_with_student(self) -> tuple[str, str]:
        self._login("admin_w20", "adminpass1")
        r = self.client.post("/admin/events/create", data={"module_ref": "camp|1.0.0", "title": "Сборы W20"}, follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        camp_id = next(ev["event_id"] for ev in self.store.events.values() if ev["module_id"] == "camp")
        local_id = asyncio.run(self.store.manual_add_subject(camp_id, self.student_gid))
        self.store.camp_applications[(camp_id, self.student_gid)] = {"event_id": camp_id, "gid": self.student_gid, "status": "CONFIRMED", "selection_source": "manual", "moderator_comment": "", "invited_at": None, "reminded_at": None, "submitted_at": None, "questionnaire": {}, "docs": {}}
        return str(camp_id), local_id

    def test_01_presence_log_shows_fio_and_actor_login_instead_of_raw_ids(self) -> None:
        """Presence journal displays student FIO and staff login instead of raw local_id and actor UUID."""
        camp_id, local_id = self._create_camp_with_student()
        r_chk = self.client.post(
            f"/admin/camps/{camp_id}/headcount/quick-checkin",
            data={"local_id": local_id, "checked": "1"},
            follow_redirects=False,
        )
        self.assertIn(r_chk.status_code, (200, 303))
        r_hc = self.client.get(f"/admin/camps/{camp_id}?tab=headcount")
        self.assertEqual(r_hc.status_code, 200)
        self.assertIn("Иванов Иван Петрович", r_hc.text)
        self.assertIn("admin_w20", r_hc.text)
        self.assertNotIn(str(self.admin_uid), r_hc.text)

    def test_02_timetable_scroll_strict_readonly_span_merge_horizontal_swap_and_ready_toggle(self) -> None:
        """Timetable has scroll wrap, strict read-only CSS, live span cleanup, horizontal swap, and Ready toggle."""
        camp_id, _ = self._create_camp_with_student()
        for g in ("Группа А", "Группа Б", "Группа В"):
            self.client.post(f"/admin/camps/{camp_id}/groups/save", data={"name": g}, follow_redirects=False)

        today = camp_schedule.current_camp_today_iso()
        self.client.post(f"/admin/camps/{camp_id}/timetable/init-day", data={"day_key": today}, follow_redirects=False)

        r_page = self.client.get(f"/admin/camps/{camp_id}?tab=schedule")
        self.assertEqual(r_page.status_code, 200)
        self.assertIn("tt-scroll-wrap", r_page.text)
        self.assertIn(".tt-day-box:not(.is-editing) .tt-edit-only", r_page.text)
        self.assertIn("onSpanChange(this)", r_page.text)
        self.assertIn("Объединить групп:", r_page.text)
        self.assertIn("Отметить готовым", r_page.text)

        # Save merged cell spanning 2 groups (Группа А + Группа Б) + single cell in Группа В
        ev_uuid = next(ev["event_id"] for ev in self.store.events.values() if ev["module_id"] == "camp")
        tt = asyncio.run(self.store.get_camp_timetable(ev_uuid))
        rows = tt["days"][today]["rows"]
        pair_row = next(r for r in rows if r["kind"] == "pair")
        pair_row["cells"] = {
            "Группа А": {"subject": "Общая лекция", "teacher": "Иванов", "room": "Акт", "span": 2},
            "Группа Б": {"subject": "Старый хвост", "teacher": "", "room": "", "span": 1},
            "Группа В": {"subject": "Семинар В", "teacher": "Петров", "room": "102", "span": 1},
        }
        r_save = self.client.post(
            f"/admin/camps/{camp_id}/timetable/save-day",
            json={"day_key": today, "rows": rows},
        )
        self.assertEqual(r_save.status_code, 200)
        self.assertTrue(r_save.json()["ok"])

        # Absorbed cell Группа Б should be stripped on save
        tt_after = asyncio.run(self.store.get_camp_timetable(ev_uuid))
        saved_pair = next(r for r in tt_after["days"][today]["rows"] if r["row_id"] == pair_row["row_id"])
        self.assertNotIn("Группа Б", saved_pair["cells"])
        self.assertEqual(saved_pair["cells"]["Группа А"]["span"], 2)

        # Horizontal swap right: moves 2-col block after Группа В
        r_swap = self.client.post(
            f"/admin/camps/{camp_id}/timetable/swap",
            data={"day_key": today, "row_id": pair_row["row_id"], "group_idx": 0, "direction": "right"},
        )
        self.assertEqual(r_swap.status_code, 200)
        self.assertTrue(r_swap.json()["ok"])
        tt_swapped = asyncio.run(self.store.get_camp_timetable(ev_uuid))
        sw_pair = next(r for r in tt_swapped["days"][today]["rows"] if r["row_id"] == pair_row["row_id"])
        self.assertEqual(sw_pair["cells"]["Группа А"]["subject"], "Семинар В")
        self.assertEqual(sw_pair["cells"]["Группа Б"]["subject"], "Общая лекция")
        self.assertEqual(sw_pair["cells"]["Группа Б"]["span"], 2)

        # Toggle Ready flag
        r_ready = self.client.post(
            f"/admin/camps/{camp_id}/timetable/toggle-ready",
            data={"day_key": today, "is_ready": "1"},
            follow_redirects=False,
        )
        self.assertEqual(r_ready.status_code, 303)
        tt_ready = asyncio.run(self.store.get_camp_timetable(ev_uuid))
        self.assertTrue(tt_ready["days"][today]["is_ready"])

    def test_03_work_title_rename_in_settings(self) -> None:
        """Admin can rename a Work event right inside /admin/events/{id}/settings."""
        self._login("admin_w20", "adminpass1")
        r = self.client.post(
            "/admin/events/create",
            data={"module_ref": "works|1.0.0", "title": "Старое название работы"},
            follow_redirects=False,
        )
        self.assertEqual(r.status_code, 303)
        work_id = next(ev["event_id"] for ev in self.store.events.values() if ev["module_id"] == "works")

        r_save = self.client.post(
            f"/admin/events/{work_id}/settings",
            data={"title": "Осенний тур (переименовано)", "start_date": "2026-11-10"},
            follow_redirects=False,
        )
        self.assertEqual(r_save.status_code, 303)
        self.assertEqual(self.store.events[work_id]["title"], "Осенний тур (переименовано)")
        r_page = self.client.get(f"/admin/events/{work_id}?tab=settings")
        self.assertEqual(r_page.status_code, 200)
        self.assertIn("Осенний тур (переименовано)", r_page.text)

    def test_04_profile_and_camp_form_validation_rejects_garbage_and_accepts_valid(self) -> None:
        """Profile self-edit rejects invalid email/phone/birth_date/telegram/grade and saves valid values."""
        self._login("student_w20", "studpass1")
        r_bad = self.client.post(
            "/me/profile",
            data={
                "full_name": "Иванов Иван Петрович",
                "birth_date": "99.99.9999",
                "grade": "99",
                "phone": "abc-xyz",
                "email": "not-an-email",
                "telegram": "!!",
            },
            follow_redirects=False,
        )
        self.assertEqual(r_bad.status_code, 303)
        self.assertIn("err=", r_bad.headers["location"])
        # Verify garbage was NOT saved
        self.assertNotEqual((asyncio.run(self.store.get_student_dossier(self.student_gid)) or {}).get("pii", {}).get("email"), "not-an-email")

        # Valid submission succeeds
        r_ok = self.client.post(
            "/me/profile",
            data={
                "full_name": "Иванов Иван Петрович",
                "birth_date": "14.05.2010",
                "grade": "10",
                "phone": "+7 999 123-45-67",
                "email": "astro@example.ru",
                "telegram": "@astro_kid",
            },
            follow_redirects=False,
        )
        self.assertEqual(r_ok.status_code, 303)
        self.assertIn("msg=", r_ok.headers["location"])
        self.assertEqual((asyncio.run(self.store.get_student_dossier(self.student_gid)) or {}).get("pii", {}).get("email"), "astro@example.ru")

    def test_05_student_schedule_day_separation_dark_common_rows_and_ready_visibility(self) -> None:
        """Student sees today automatically (including merged cells & dark common rows); tomorrow only when Ready."""
        camp_id, local_id = self._create_camp_with_student()
        ev_uuid = next(ev["event_id"] for ev in self.store.events.values() if ev["module_id"] == "camp")
        for g in ("Группа А", "Группа Б"):
            self.client.post(f"/admin/camps/{camp_id}/groups/save", data={"name": g}, follow_redirects=False)
        # Assign student to Группа Б (2nd column, inside a span=2 lecture starting at Группа А)
        asyncio.run(self.store.set_camp_sheet_cell(ev_uuid, local_id, "study_group", "Группа Б"))

        today_s = camp_schedule.current_camp_today_iso()
        today_d = camp_schedule._parse_iso(today_s)
        assert today_d is not None
        tomorrow_s = (today_d + timedelta(days=1)).isoformat()

        for dk, subj in ((today_s, "Лекция сегодня"), (tomorrow_s, "Лекция завтра")):
            self.client.post(f"/admin/camps/{camp_id}/timetable/init-day", data={"day_key": dk}, follow_redirects=False)
            tt = asyncio.run(self.store.get_camp_timetable(ev_uuid))
            rows = tt["days"][dk]["rows"]
            pair_row = next(r for r in rows if r["kind"] == "pair")
            pair_row["cells"] = {
                "Группа А": {"subject": subj, "teacher": "Лектор", "room": "Зал", "span": 2}
            }
            self.client.post(f"/admin/camps/{camp_id}/timetable/save-day", json={"day_key": dk, "rows": rows})

        # Student views /me/camps/{id}: sees today + merged lecture + dark common row, does NOT see unready tomorrow
        self._login("student_w20", "studpass1")
        r_st1 = self.client.get(f"/me/camps/{camp_id}")
        self.assertEqual(r_st1.status_code, 200)
        self.assertIn("Лекция сегодня", r_st1.text)
        self.assertIn("tt-regime-student", r_st1.text)
        self.assertNotIn("Лекция завтра", r_st1.text)
        self.assertIn("появится после публикации", r_st1.text)

        # Admin marks tomorrow Ready -> student now sees tomorrow separated cleanly
        self._login("admin_w20", "adminpass1")
        self.client.post(
            f"/admin/camps/{camp_id}/timetable/toggle-ready",
            data={"day_key": tomorrow_s, "is_ready": "1"},
            follow_redirects=False,
        )
        self._login("student_w20", "studpass1")
        r_st2 = self.client.get(f"/me/camps/{camp_id}")
        self.assertEqual(r_st2.status_code, 200)
        self.assertIn("Лекция сегодня", r_st2.text)
        self.assertIn("Лекция завтра", r_st2.text)


if __name__ == "__main__":
    unittest.main()
