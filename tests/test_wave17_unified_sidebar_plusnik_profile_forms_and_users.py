"""Wave 17 tests: Unified central sidebar (zero emojis), popover auto-close, table sorting,
Plusnik zero-mark transfer fix & no 'Все участники', profile-linked form fields, and Contingent upgrades."""

from __future__ import annotations

import asyncio
import unittest
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.crypto import hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter


class Wave17Tests(unittest.TestCase):
    """End-to-end verification of Wave 17 UX, sidebar, Plusnik, form builder, and Contingent improvements."""

    def setUp(self) -> None:
        """Create an isolated in-memory app with admin, staff, and students."""
        self.store = InMemoryCoreStore()
        self.cipher = None
        self.app = create_app(
            store=self.store,
            log_port=LogPortEmitter(),
            cookie_secure=False,
        )
        self.client = TestClient(self.app)
        self.admin_uid = uuid4()
        self.store.users["admin"] = {
            "user_id": self.admin_uid,
            "login": "admin",
            "password_hash": hash_password("admin123"),
            "role": "ADMIN",
            "global_roles": {"SYSTEM_ADMIN"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": None,
        }
        self.jury_uid = uuid4()
        self.store.users["jury_one"] = {
            "user_id": self.jury_uid,
            "login": "jury_one",
            "password_hash": hash_password("jury123"),
            "role": "JURY",
            "global_roles": {"JURY"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": None,
        }
        # Register built-in modules via admin login
        self._login("admin", "admin123")
        self.client.post("/admin/settings/sync-builtin-modules", follow_redirects=False)

    def _login(self, login: str, password: str) -> None:
        r = self.client.post("/login", data={"login": login, "password": password}, follow_redirects=False)
        self.assertEqual(r.status_code, 303)

    def _seed_student(
        self, login: str, fio: str, grade: int = 10, region: str = "Москва", school: str = "Школа 179", phone: str = ""
    ) -> tuple[UUID, UUID]:
        pii = {"full_name": fio, "school": school}
        if phone:
            pii["phone"] = phone
        gid = uuid4()
        self.store.subjects[gid] = {
            "gid": gid,
            "full_name": fio,
            "grade": grade,
            "region": region,
            "status": "ACTIVE",
            "pii": dict(pii),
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

    def _create_camp(self, title: str = "Зимние сборы 2027") -> UUID:
        r = self.client.post(
            "/admin/events/create",
            data={"module_ref": "camp|1.0.0", "title": title, "start_date": "2027-01-10", "end_date": "2027-01-20"},
            follow_redirects=False,
        )
        self.assertEqual(r.status_code, 303)
        events = asyncio.run(self.store.list_events())
        return next(e["event_id"] for e in events if e["title"] == title)

    def test_01_unified_sidebar_zero_emojis_popover_autoclose_and_table_sorter(self) -> None:
        """All main admin/help pages use unified workspace_sidebar.html without emojis and include global JS."""
        camp_id = self._create_camp()
        # Create a rating and a work too
        self.client.post("/admin/events/create", data={"module_ref": "rating|1.0.0", "title": "Рейтинг 2027"}, follow_redirects=False)
        self.client.post("/admin/events/create", data={"module_ref": "probnik|1.0.0", "title": "Пробник 2027"}, follow_redirects=False)
        events = asyncio.run(self.store.list_events())
        rat_id = next(e["event_id"] for e in events if e["title"] == "Рейтинг 2027")
        wrk_id = next(e["event_id"] for e in events if e["title"] == "Пробник 2027")

        forbidden_emojis = ["👥", "📄", "🎓", "📅", "📊", "📋", "🛏", "🍽", "🎯", "📢", "📝", "🛡", "🏕"]
        for url in [
            "/admin",
            f"/admin/camps/{camp_id}",
            "/admin/settings",
            "/admin/users",
            f"/admin/ratings/{rat_id}",
            f"/admin/events/{wrk_id}",
            "/help",
        ]:
            r = self.client.get(url)
            self.assertEqual(r.status_code, 200, f"Failed GET {url}")
            self.assertIn("ws-sidebar-head", r.text, f"Missing unified sidebar header on {url}")
            self.assertIn("ws-sidebar-item", r.text, f"Missing unified sidebar item on {url}")
            self.assertIn("isFloatingPopover", r.text, f"Missing global popover auto-close on {url}")
            self.assertIn("initSortableTables", r.text, f"Missing universal table sorter on {url}")
            for emo in forbidden_emojis:
                self.assertNotIn(emo, r.text, f"Found forbidden emoji {emo} on {url}")

        # Settings uses left-sidebar panes while keeping key sections in DOM
        rs = self.client.get("/admin/settings")
        self.assertIn('id="pane-portal"', rs.text)
        self.assertIn('id="pane-modules"', rs.text)
        self.assertIn('id="modules-section"', rs.text)
        self.assertIn("Мастер manifest.yaml", rs.text)
        self.assertIn("Каталог полей", rs.text)

    def test_02_plusnik_no_all_participants_and_excludes_zero_mark_transfers(self) -> None:
        """Plusnik omits 'Все участники', requires groups first, and excludes zero-mark transferred students."""
        camp_id = self._create_camp("Сборы Плюсник")
        _, gid1 = self._seed_student("s_mark", "Петров Тимофей", grade=11)
        _, gid2 = self._seed_student("s_zero", "Иванов Кирилл", grade=11)
        _, gid3 = self._seed_student("s_stay", "Фёдорова Варвара", grade=9)
        for g in (gid1, gid2, gid3):
            asyncio.run(self.store.add_camp_application(camp_id, g))
        apps = asyncio.run(self.store.list_camp_applications(camp_id, pii_cipher=self.cipher))
        lid_mark = next(a["local_id"] for a in apps if "Петров" in a["display_label"])
        lid_zero = next(a["local_id"] for a in apps if "Иванов" in a["display_label"])
        lid_stay = next(a["local_id"] for a in apps if "Фёдорова" in a["display_label"])

        # Before groups exist -> prompt to create groups
        r0 = self.client.get(f"/admin/camps/{camp_id}?tab=grades")
        self.assertEqual(r0.status_code, 200)
        self.assertIn("Сначала создайте учебные группы", r0.text)
        self.assertNotIn("Все участники", r0.text)

        # Create 2 groups and assign all 3 initially to Группа 1
        self.client.post(f"/admin/camps/{camp_id}/groups/create", data={"name": "Группа 1"}, follow_redirects=False)
        self.client.post(f"/admin/camps/{camp_id}/groups/create", data={"name": "Группа 2"}, follow_redirects=False)
        for lid in (lid_mark, lid_zero, lid_stay):
            self.client.post(f"/admin/camps/{camp_id}/groups/assign", data={"local_id": lid, "group_name": "Группа 1"}, follow_redirects=False)

        # Create a sheet in Группа 1 and give mark ONLY to Петров Тимофей (lid_mark)
        self.client.post(
            f"/admin/camps/{camp_id}/plusnik/create-sheet",
            data={"title": "Небмех", "problems_count": "3", "group_name": "Группа 1"},
            follow_redirects=False,
        )
        pl = asyncio.run(self.store.get_camp_plusnik(camp_id))
        sh_id = pl["sheets"][0]["sheet_id"]
        self.client.post(
            f"/admin/camps/{camp_id}/plusnik/mark",
            data={"sheet_id": sh_id, "local_id": lid_mark, "problem": "1", "mark": "2"},
        )

        # Transfer BOTH Петров (with mark) and Иванов (with zero marks) to Группа 2
        self.client.post(f"/admin/camps/{camp_id}/groups/assign", data={"local_id": lid_mark, "group_name": "Группа 2"}, follow_redirects=False)
        self.client.post(f"/admin/camps/{camp_id}/groups/assign", data={"local_id": lid_zero, "group_name": "Группа 2"}, follow_redirects=False)

        # Check Группа 1 Plusnik: Фёдорова (stays) + Петров (has mark, with → Группа 2) PRESENT; Иванов (zero marks) ABSENT!
        r_g1 = self.client.get(f"/admin/camps/{camp_id}?tab=grades&group_filter=Группа+1")
        self.assertEqual(r_g1.status_code, 200)
        self.assertNotIn("Все участники", r_g1.text)
        self.assertIn("Фёдорова Варвара", r_g1.text)
        self.assertIn("Петров Тимофей", r_g1.text)
        self.assertIn("→ Группа 2", r_g1.text)
        self.assertNotIn("Иванов Кирилл", r_g1.text)

    def test_03_profile_linked_form_fields_prefill_edit_and_sync_to_pii_card(self) -> None:
        """Form builder supports profile-linked fields; me_camp displays card value + 'Изменить' and syncs updates back."""
        camp_id = self._create_camp("Сборы Анкета")
        _, gid = self._seed_student("s_form", "Смирнов Алексей", phone="+79991112233")
        asyncio.run(self.store.add_camp_application(camp_id, gid))

        # Add profile-linked 'phone' and 'telegram' fields via form builder
        r_add1 = self.client.post(
            f"/admin/camps/{camp_id}/form-config/add-question",
            data={"profile_key": "phone", "label": "Телефон ученика", "field_type": "text", "required": "1"},
            headers={"HX-Request": "true"},
        )
        self.assertEqual(r_add1.status_code, 200)
        self.assertIn("Из карточки", r_add1.text)

        self.client.post(
            f"/admin/camps/{camp_id}/form-config/add-question",
            data={"profile_key": "telegram", "label": "Telegram", "field_type": "text", "required": ""},
            headers={"HX-Request": "true"},
        )

        # Student opens /me/camps/{id}: phone shows existing card value + 'Изменить', telegram shows normal input
        self._login("s_form", "pass1234")
        r_me = self.client.get(f"/me/camps/{camp_id}")
        self.assertEqual(r_me.status_code, 200)
        self.assertIn("+79991112233", r_me.text)
        self.assertIn("Изменить", r_me.text)

        # Student submits updated phone and new telegram -> both sync back to PII card
        r_sub = self.client.post(
            f"/me/camps/{camp_id}/submit",
            data={"action": "submit", "q_phone": "+79990009988", "q_telegram": "@smirnov_astro"},
            follow_redirects=False,
        )
        self.assertEqual(r_sub.status_code, 303)
        pf = asyncio.run(self.store.get_subject_profile_fields(gid, pii_cipher=self.cipher))
        self.assertEqual(pf["phone"], "+79990009988")
        self.assertEqual(pf["telegram"], "@smirnov_astro")

    def test_04_contingent_role_school_filters_open_card_and_role_removal(self) -> None:
        """Contingent page filters by STAFF/role/school, shows 'Открыть карточку', and removes roles safely."""
        _, _ = self._seed_student("st_179", "Кузнецов Пётр", grade=10, school="Школа 179")
        _, _ = self._seed_student("st_57", "Волкова Анна", grade=9, school="Лицей 57")

        # Main Contingent page has Staff tab listing admin and jury_one, not pure students
        r_u = self.client.get("/admin/users?tab=staff")
        self.assertEqual(r_u.status_code, 200)
        self.assertIn("Сотрудники и штаб", r_u.text)
        self.assertIn("jury_one", r_u.text)

        # HTMX search by role_filter=STAFF excludes pure students
        r_staff = self.client.get("/admin/users/search?role_filter=STAFF")
        self.assertEqual(r_staff.status_code, 200)
        self.assertIn("jury_one", r_staff.text)
        self.assertNotIn("st_179", r_staff.text)

        # HTMX search by school_filter finds only Школа 179 and includes 'Открыть карточку'
        r_sch = self.client.get("/admin/users/search?school_filter=179")
        self.assertEqual(r_sch.status_code, 200)
        self.assertIn("Кузнецов Пётр", r_sch.text)
        self.assertIn("Открыть карточку", r_sch.text)
        self.assertNotIn("Волкова Анна", r_sch.text)

        # Remove JURY role from jury_one
        r_rm = self.client.post(
            f"/admin/users/{self.jury_uid}/role",
            data={"role_code": "JURY", "action": "remove"},
            follow_redirects=False,
        )
        self.assertEqual(r_rm.status_code, 303)
        r_jury = self.client.get("/admin/users/search?role_filter=JURY")
        self.assertNotIn("jury_one", r_jury.text)

        # Admin cannot remove own SYSTEM_ADMIN role
        r_self = self.client.post(
            f"/admin/users/{self.admin_uid}/role",
            data={"role_code": "SYSTEM_ADMIN", "action": "remove"},
            follow_redirects=False,
        )
        self.assertEqual(r_self.status_code, 303)
        admin_roles = asyncio.run(self.store.search_users_admin(query="admin"))[0]["global_roles"]
        self.assertIn("SYSTEM_ADMIN", admin_roles)



    def test_06_wave17_fix1_groups_popover_plusnik_recalc_and_quick_checkin(self) -> None:
        """Verify Wave 17 Fix 1: compact group ⇄ popover, instant Plusnik client+server recalc, and quick Day-1 check-in."""
        ev_id = self._create_camp("Сборы Fix1")
        _, gid1 = self._seed_student("fix1_st1", "Тихонова Ксения Андреевна", grade=9)
        self.client.post(f"/admin/camps/{ev_id}/groups/save", data={"name": "Группа 1"}, follow_redirects=False)
        self.client.post(f"/admin/camps/{ev_id}/groups/save", data={"name": "Группа 2"}, follow_redirects=False)
        asyncio.run(self.store.add_camp_application(ev_id, gid1))
        apps = asyncio.run(self.store.list_camp_applications(ev_id, pii_cipher=self.cipher))
        s1_lid = apps[0]["local_id"]
        asyncio.run(self.store.set_camp_sheet_cell(ev_id, s1_lid, "study_group", "Группа 1"))
        self.client.post(
            f"/admin/camps/{ev_id}/plusnik/create-sheet",
            data={"title": "Небмех", "group_name": "Группа 1", "problems_count": "4", "default_max": "1"},
            follow_redirects=False,
        )

        # 1. Study groups card uses compact ⇄ popover instead of wide <select> next to student name
        r_grp = self.client.get(f"/admin/camps/{ev_id}?tab=groups")
        self.assertEqual(r_grp.status_code, 200)
        self.assertIn("Тихонова Ксения Андреевна", r_grp.text)
        self.assertIn('title="Перевести в другую группу">⇄</summary>', r_grp.text)
        self.assertNotIn('title="Мгновенный перевод в другую группу"', r_grp.text)

        # 2. Plusnik inputs carry data-sheet, data-lid, data-max, group_filter and instant recalcPlusnik JS
        r_gr = self.client.get(f"/admin/camps/{ev_id}?tab=grades&group_filter=Группа+1")
        self.assertEqual(r_gr.status_code, 200)
        self.assertIn("function recalcPlusnik(", r_gr.text)
        self.assertIn("data-grand-max=", r_gr.text)
        self.assertIn("data-sheet-max=", r_gr.text)
        self.assertIn('"group_filter": "Группа 1"', r_gr.text)

        # /plusnik/mark accepts group_filter and returns OOB totals
        plusnik = asyncio.run(self.store.get_camp_plusnik(ev_id))
        sh_id = plusnik["sheets"][0]["sheet_id"]
        r_mk = self.client.post(
            f"/admin/camps/{ev_id}/plusnik/mark",
            data={
                "sheet_id": sh_id,
                "local_id": s1_lid,
                "problem": "1",
                "mark": "+",
                "group_filter": "Группа 1",
            },
        )
        self.assertEqual(r_mk.status_code, 200)
        self.assertIn(f'id="pl-sum-{sh_id}-{s1_lid}"', r_mk.text)
        self.assertIn(f'id="pl-ov-sum-{s1_lid}"', r_mk.text)

        # 3. Headcount has quick Day-1 checkbox and /headcount/quick-checkin toggles presence + meal forecast
        r_hc = self.client.get(f"/admin/camps/{ev_id}?tab=headcount")
        self.assertEqual(r_hc.status_code, 200)
        self.assertIn("hc-quick-cb", r_hc.text)
        self.assertIn("toggleQuickCheckin(", r_hc.text)

        r_q1 = self.client.post(
            f"/admin/camps/{ev_id}/headcount/quick-checkin",
            data={"local_id": s1_lid, "present": "1"},
        )
        self.assertEqual(r_q1.status_code, 200)
        j1 = r_q1.json()
        self.assertTrue(j1["ok"])
        self.assertTrue(j1["present"])
        self.assertTrue(all(j1["day_presence"].values()))
        self.assertGreaterEqual(j1["forecast"][0]["total_breakfast"], 1)

        r_q0 = self.client.post(
            f"/admin/camps/{ev_id}/headcount/quick-checkin",
            data={"local_id": s1_lid, "present": "0"},
        )
        self.assertEqual(r_q0.status_code, 200)
        j0 = r_q0.json()
        self.assertTrue(j0["ok"])
        self.assertFalse(j0["present"])
        self.assertFalse(any(j0["day_presence"].values()))


if __name__ == "__main__":
    unittest.main()
