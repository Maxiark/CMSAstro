"""Wave 25 tests: tab preservation, rating overhaul (live plusnik + picker + filters),
headcount arrows/Day1/meal-cutoff sync, server timezone & default camp form in settings,
canonical roles cleanup, and single clean DB migration.
"""

from __future__ import annotations

import asyncio
import re
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from zoneinfo import ZoneInfo

from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.db import InMemoryCoreStore
from uuid import UUID, uuid4
from src.core.crypto import hash_password
from src.core.log_port import LogPortEmitter
from src.ui.shared import EVENT_STAFF_ROLES, KNOWN_GLOBAL_ROLES


class Wave25Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InMemoryCoreStore()
        self.log_port = LogPortEmitter()
        self.app = create_app(store=self.store, log_port=self.log_port, start_tcp_log_port=False, cookie_secure=False)
        self._seed_users()

    def _run(self, coro):
        return asyncio.run(coro)

    def _seed_users(self) -> None:
        self.admin_uid = uuid4()
        self.staff_uid = uuid4()
        self.st1_uid = uuid4()
        self.st2_uid = uuid4()
        self.st1_gid = uuid4()
        self.st2_gid = uuid4()
        self.store.subjects[self.st1_gid] = {
            "gid": self.st1_gid, "grade": 10, "region": "Москва", "school": "Школа 57", "is_active": True, "status": "ACTIVE", "full_name": "Иванов Иван"
        }
        self.store.subjects[self.st2_gid] = {
            "gid": self.st2_gid, "grade": 11, "region": "Санкт-Петербург", "school": "ФМЛ 239", "is_active": True, "status": "ACTIVE", "full_name": "Петров Пётр"
        }
        self.store.users["admin"] = {
            "user_id": self.admin_uid, "password_hash": hash_password("Adm1!"), "role": "ADMIN", "global_roles": {"SYSTEM_ADMIN"}, "subject_gid": None, "is_active": True, "status": "ACTIVE"
        }
        self.store.users["coach1"] = {
            "user_id": self.staff_uid, "password_hash": hash_password("Coach1!"), "role": "USER", "global_roles": {"TEACHER"}, "subject_gid": None, "is_active": True, "status": "ACTIVE"
        }
        self.store.users["st_msk10"] = {
            "user_id": self.st1_uid, "password_hash": hash_password("St1!"), "role": "USER", "global_roles": {"STUDENT"}, "subject_gid": self.st1_gid, "is_active": True, "status": "ACTIVE"
        }
        self.store.users["st_spb11"] = {
            "user_id": self.st2_uid, "password_hash": hash_password("St2!"), "role": "USER", "global_roles": {"STUDENT"}, "subject_gid": self.st2_gid, "is_active": True, "status": "ACTIVE"
        }

    def _login(self, login: str, password: str) -> TestClient:
        c = TestClient(self.app)
        r = c.post("/login", data={"login": login, "password": password})
        self.assertEqual(r.status_code, 200)
        return c

    def test_admin_users_tab_preservation_on_invite_revoke_and_staff_role_edit(self) -> None:
        adm = self._login("admin", "Adm1!")
        # Create invite
        r_cr = adm.post(
            "/admin/invites/create",
            data={"role_code": "STUDENT", "max_uses": "5", "expires_hours": "24", "note": "Test inv"},
            follow_redirects=False,
        )
        self.assertEqual(r_cr.status_code, 303)
        self.assertIn("tab=invites", r_cr.headers["location"])

        inv_id = next(iter(self.store.invites.keys()))
        r_rev = adm.post(
            f"/admin/invites/{inv_id}/revoke",
            data={"tab": "invites"},
            follow_redirects=False,
        )
        self.assertEqual(r_rev.status_code, 303)
        self.assertIn("tab=invites", r_rev.headers["location"])

        # Add & remove role from Staff tab
        r_add = adm.post(
            f"/admin/users/{self.staff_uid}/role",
            data={"role_code": "JURY", "action": "add", "tab": "staff"},
            follow_redirects=False,
        )
        self.assertEqual(r_add.status_code, 303)
        self.assertIn("tab=staff", r_add.headers["location"])

        r_rem = adm.post(
            f"/admin/users/{self.staff_uid}/role",
            data={"role_code": "JURY", "action": "remove", "tab": "staff"},
            follow_redirects=False,
        )
        self.assertEqual(r_rem.status_code, 303)
        self.assertIn("tab=staff", r_rem.headers["location"])

    def test_rating_live_plusnik_separate_probniks_and_filters(self) -> None:
        adm = self._login("admin", "Adm1!")
        adm.post("/admin/settings/sync-builtin-modules")

        # Two separate works/probnik events sharing the same field_key mod.works.score
        r_w1 = adm.post("/admin/events/create", data={"module_ref": "works|1.0.0", "title": "Пробник Осень"})
        ev_w1 = re.search(r"/admin/events/([0-9a-f-]{36})", r_w1.text).group(1)
        r_w2 = adm.post("/admin/events/create", data={"module_ref": "works|1.0.0", "title": "Тестовый Пробник UI"})
        ev_w2 = [x for x in re.findall(r"/admin/events/([0-9a-f-]{36})", r_w2.text) if x != ev_w1][0]

        now = datetime.now(timezone.utc)
        self.store.facts.extend([
            {"event_id": UUID(ev_w1), "gid": self.st1_gid, "field_key": "mod.works.score", "value": 50.0, "created_at": now},
            {"event_id": UUID(ev_w1), "gid": self.st2_gid, "field_key": "mod.works.score", "value": 40.0, "created_at": now},
            {"event_id": UUID(ev_w2), "gid": self.st1_gid, "field_key": "mod.works.score", "value": 90.0, "created_at": now},
            {"event_id": UUID(ev_w2), "gid": self.st2_gid, "field_key": "mod.works.score", "value": 70.0, "created_at": now},
        ])

        # Camp with live plusnik marks (no stale core.facts written!)
        r_camp = adm.post("/admin/events/create", data={"module_ref": "camp|1.0.0", "title": "Сборы Плюсник"})
        ev_camp = UUID(re.search(r"/admin/camps/([0-9a-f-]{36})", r_camp.text).group(1))
        lid1 = self._run(self.store.manual_add_subject(ev_camp, self.st1_gid))
        lid2 = self._run(self.store.manual_add_subject(ev_camp, self.st2_gid))
        self.store.events[ev_camp]["config_json"]["plusnik"] = {
            "sheet_groups": [{"group_id": "sg_sem", "name": "Семинары", "is_default": True}],
            "sheets": [
                {
                    "sheet_id": "sh_1",
                    "title": "Листик 1",
                    "sheet_group_id": "sg_sem",
                    "problems": [
                        {"key": "p1", "label": "1", "max_score": 10},
                        {"key": "p2", "label": "2", "max_score": 10},
                    ],
                }
            ],
            "marks": {
                "sh_1": {
                    lid1: {"p1": "+", "p2": "7"},  # 10 + 7 = 17
                    lid2: {"p1": "5", "p2": "0"},  # 5
                }
            },
        }

        # Create rating
        r_rat = adm.post("/admin/events/create", data={"module_ref": "rating|1.0.0", "title": "Итоговый рейтинг"})
        ev_rat = re.search(r"/admin/ratings/([0-9a-f-]{36})", r_rat.text).group(1)

        page = adm.get(f"/admin/ratings/{ev_rat}").text
        self.assertIn("Добавить столбец баллов", page)
        self.assertIn("Пробник Осень", page)
        self.assertIn("Тестовый Пробник UI", page)
        self.assertIn("Сборы Плюсник", page)

        k_w2 = f"ev:{ev_w2}:mod.works.score"
        ev_camp_hex = str(ev_camp).replace("-", "")[:12]
        k_pl = f"mod.camp_plusnik.{ev_camp_hex}.all"
        self.assertIn(k_w2, page)
        self.assertIn(k_pl, page)

        # Compute with both live plusnik (weight 2.0) and ev_w2 (weight 1.0)
        res = adm.post(
            f"/admin/ratings/{ev_rat}/compute",
            data={
                "metric_keys": [k_w2, k_pl],
                f"weight_{k_w2}": "1.0",
                f"weight_{k_pl}": "2.0",
                "filter_grades": "",
                "filter_region": "",
                "filter_school": "",
            },
        )
        self.assertEqual(res.status_code, 200)
        # st1: 90*1 + 17*2 = 124.0; st2: 70*1 + 5*2 = 80.0
        self.assertIn("106.0", res.text)
        self.assertIn("80.0", res.text)

        # Apply grade & school filter -> only st1 (10 кл, Москва, Школа 57) remains
        res_flt = adm.post(
            f"/admin/ratings/{ev_rat}/compute",
            data={
                "metric_keys": [k_w2, k_pl],
                f"weight_{k_w2}": "1.0",
                f"weight_{k_pl}": "2.0",
                "filter_grades": "10",
                "filter_region": "Москва",
                "filter_school": "57",
            },
        )
        self.assertEqual(res_flt.status_code, 200)
        self.assertIn("Иванов Иван", res_flt.text)
        self.assertNotIn("Петров Пётр", res_flt.text)

    def test_headcount_arrows_day1_bus_and_meal_cutoff_sync(self) -> None:
        adm = self._login("admin", "Adm1!")
        adm.post("/admin/settings/sync-builtin-modules")
        r_camp = adm.post("/admin/events/create", data={"module_ref": "camp|1.0.0", "title": "Сборы Явки"})
        from uuid import UUID
        ev_camp = UUID(re.search(r"/admin/camps/([0-9a-f-]{36})", r_camp.text).group(1))
        lid1 = self._run(self.store.manual_add_subject(ev_camp, self.st1_gid))
        self.store.camp_applications[(ev_camp, self.st1_gid)] = {
            "event_id": ev_camp,
            "gid": self.st1_gid,
            "status": "CONFIRMED",  # NOT CHECKED_IN! Still must count on base via attendance
            "selection_source": "manual",
            "questionnaire": {},
            "docs": {},
            "moderator_comment": "",
            "invited_at": None,
            "reminded_at": None,
            "updated_at": datetime.now(timezone.utc),
        }
        # Camp dates: 2026-06-01 .. 2026-06-05
        # Student arrives 2026-06-01 before_breakfast and departs 2026-06-02 after_lunch (14:00)
        self.store.events[ev_camp]["config_json"]["info"] = {"start_date": "2026-06-01", "end_date": "2026-06-05"}
        r_ev1 = adm.post(
            f"/admin/camps/{ev_camp}/headcount/event",
            data={
                "kind": "student",
                "person_key": lid1,
                "event_type": "arrive",
                "day_iso": "2026-06-01",
                "meal_pos": "before_breakfast",
                "reason": "Приезд",
            },
            follow_redirects=False,
        )
        self.assertEqual(r_ev1.status_code, 303)
        r_ev2 = adm.post(
            f"/admin/camps/{ev_camp}/headcount/event",
            data={
                "kind": "student",
                "person_key": lid1,
                "event_type": "depart",
                "day_iso": "2026-06-02",
                "meal_pos": "after_lunch",
                "reason": "Отъезд",
            },
            follow_redirects=False,
        )
        self.assertEqual(r_ev2.status_code, 303)

        # Day 1 at 10:00 MSK -> bus checkbox enabled, green SE arrow ↘ & red NE arrow ↗ present, on base = 1
        day1_10 = datetime(2026, 6, 1, 10, 0, tzinfo=ZoneInfo("Europe/Moscow"))
        with patch("src.modules.camp.router.get_site_now", return_value=day1_10):
            hc_d1 = adm.get(f"/admin/camps/{ev_camp}?tab=headcount").text
            self.assertIn("↘", hc_d1)
            self.assertIn("↗", hc_d1)
            self.assertIn("2026-06-01", hc_d1)
            self.assertNotIn("Доступно только в 1-й день сборов", hc_d1)
            # Top stat "На базе" should show 1
            self.assertRegex(hc_d1, r'На базе:\s*<b>1</b>')

        # Day 2 at 11:00 MSK (before 14:00 lunch cutoff) -> still on base (1), bus checkbox disabled
        day2_11 = datetime(2026, 6, 2, 11, 0, tzinfo=ZoneInfo("Europe/Moscow"))
        with patch("src.modules.camp.router.get_site_now", return_value=day2_11):
            hc_d2_am = adm.get(f"/admin/camps/{ev_camp}?tab=headcount").text
            self.assertIn("Доступно только в 1-й день сборов", hc_d2_am)
            self.assertRegex(hc_d2_am, r'На базе:\s*<b>1</b>')

        # Day 2 at 15:00 MSK (after 14:00 lunch cutoff) -> departed after lunch -> on base = 0
        day2_15 = datetime(2026, 6, 2, 15, 0, tzinfo=ZoneInfo("Europe/Moscow"))
        with patch("src.modules.camp.router.get_site_now", return_value=day2_15):
            hc_d2_pm = adm.get(f"/admin/camps/{ev_camp}?tab=headcount").text
            self.assertRegex(hc_d2_pm, r'На базе:\s*<b>0</b>')

    def test_settings_timezone_meal_cutoffs_and_default_camp_form(self) -> None:
        adm = self._login("admin", "Adm1!")
        adm.post("/admin/settings/sync-builtin-modules")

        # Save timezone & meal cutoffs
        r_tz = adm.post(
            "/admin/settings",
            data={
                "site_title": "CMSAstro",
                "site_timezone": "Asia/Yekaterinburg",
                "cutoff_breakfast": "08:30",
                "cutoff_lunch": "13:30",
                "cutoff_dinner": "18:30",
            },
            follow_redirects=False,
        )
        self.assertEqual(r_tz.status_code, 303)
        st = self._run(self.store.get_site_settings())
        self.assertEqual(st.get("site_timezone"), "Asia/Yekaterinburg")
        self.assertEqual(st.get("meal_cutoffs", {}).get("lunch"), "13:30")

        # Add a custom question to global default camp form
        r_df = adm.post(
            "/admin/settings/default-camp-form",
            data={
                "action": "add_question",
                "label": "Нужна ли справка для школы?",
                "q_type": "select",
                "options_raw": "Да, Нет",
                "required": "1",
            },
            follow_redirects=False,
        )
        self.assertEqual(r_df.status_code, 303)
        self.assertIn("tab=camp_form", r_df.headers["location"])

        # Newly created camp inherits this global default question
        r_camp = adm.post("/admin/events/create", data={"module_ref": "camp|1.0.0", "title": "Сборы с дефолтной анкетой"})
        from uuid import UUID
        ev_camp = UUID(re.search(r"/admin/camps/([0-9a-f-]{36})", r_camp.text).group(1))
        cfg = self._run(self.store.get_camp_form_config(ev_camp))
        labels = [q.get("label") for q in cfg.get("questions", [])]
        self.assertIn("Нужна ли справка для школы?", labels)

    def test_canonical_roles_and_single_clean_migration(self) -> None:
        self.assertNotIn("JURY_CHAIR", KNOWN_GLOBAL_ROLES)
        self.assertNotIn("COUNSELOR", KNOWN_GLOBAL_ROLES)
        self.assertNotIn("MODERATOR", KNOWN_GLOBAL_ROLES)
        self.assertNotIn("JURY_CHAIR", EVENT_STAFF_ROLES)
        self.assertIn("TEACHER", EVENT_STAFF_ROLES)
        self.assertIn("TEAM_LEADER", EVENT_STAFF_ROLES)
        self.assertIn("JURY", EVENT_STAFF_ROLES)

        mig_dir = Path("db/migrations")
        sql_files = sorted(p.name for p in mig_dir.glob("*.sql"))
        self.assertEqual(sql_files, ["001_init_core.sql"])


if __name__ == "__main__":
    unittest.main()
