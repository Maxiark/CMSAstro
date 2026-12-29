"""Wave 22 tests: е/ё search equivalence, group column sorting markup, linked past-trial columns in summary sheet,
non-blocking admin dossier format warnings, camp sidebar section order, and separated Selection vs Mailings + Delivery Log."""

from __future__ import annotations

import asyncio
import unittest
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.crypto import PiiCipher, hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter


class Wave22Tests(unittest.TestCase):
    """End-to-end verification of all Wave 22 UX, search, summary, and mailings features."""

    def setUp(self) -> None:
        """Create isolated in-memory app with admin, two students (including ё in surname), and a camp."""
        self.cipher = PiiCipher(b"W" * 32)
        self.store = InMemoryCoreStore()
        self.app = create_app(
            store=self.store,
            log_port=LogPortEmitter(),
            cookie_secure=False,
            pii_cipher=self.cipher,
        )
        self.client = TestClient(self.app)
        self.admin_uid = self._seed_admin("admin_w22", "admin123")
        self._login("admin_w22", "admin123")

        self.gid_fed = self._seed_student(
            "fedorova_v",
            "Фёдорова Варвара Кирилловна",
            grade=9,
            region="Москва",
            email="varvara@example.com",
            telegram_chat_id="123456789",
        )
        self.gid_sem = self._seed_student(
            "semenov_a",
            "Семёнов Артём Игоревич",
            grade=10,
            region="Орёл",
            email="artem@example.com",
        )
        ev = asyncio.run(self.store.create_event("Зимние сборы 2026", "2026-2027", "camp", {}))
        self.event_id: UUID = ev["event_id"]

    def _seed_admin(self, login: str, password: str) -> UUID:
        """Insert a SYSTEM_ADMIN user."""
        uid = uuid4()
        self.store.users[login] = {
            "user_id": uid,
            "login": login,
            "password_hash": hash_password(password),
            "role": "ADMIN",
            "global_roles": {"SYSTEM_ADMIN"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": None,
        }
        return uid

    def _seed_student(
        self,
        login: str,
        full_name: str,
        *,
        grade: int,
        region: str,
        email: str = "",
        telegram_chat_id: str = "",
    ) -> UUID:
        """Insert a student subject and linked user account with encrypted PII."""
        gid = uuid4()
        uid = uuid4()
        pii = {"full_name": full_name, "email": email}
        if telegram_chat_id:
            pii["telegram_chat_id"] = telegram_chat_id
        self.store.subjects[gid] = {
            "gid": gid,
            "grade": grade,
            "region": region,
            "status": "ACTIVE",
            "pii": pii,
            "full_name": full_name,
        }
        self.store.users[login] = {
            "user_id": uid,
            "login": login,
            "password_hash": hash_password("pass1234"),
            "role": "USER",
            "global_roles": {"STUDENT"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": gid,
        }
        return gid

    def _login(self, login: str, password: str) -> None:
        """Authenticate via /login form."""
        r = self.client.post("/login", data={"login": login, "password": password}, follow_redirects=False)
        self.assertEqual(r.status_code, 303)

    def test_01_native_ye_yo_search_equivalence(self) -> None:
        """Searching 'Федорова' or 'Орел' finds 'Фёдорова' and 'Орёл' in both /admin/search and /admin/users/search."""
        r1 = self.client.get("/admin/search", params={"q": "Федорова"})
        self.assertEqual(r1.status_code, 200)
        self.assertIn("Фёдорова Варвара Кирилловна", r1.text)

        r2 = self.client.get("/admin/search", params={"q": "Орел"})
        self.assertEqual(r2.status_code, 200)
        self.assertIn("Семёнов Артём Игоревич", r2.text)

        r3 = self.client.get("/admin/users/search", params={"q": "Семенов"})
        self.assertEqual(r3.status_code, 200)
        self.assertIn("Семёнов Артём Игоревич", r3.text)

    def test_02_group_sorting_markup_and_js_helpers(self) -> None:
        """Groups tab includes data-sort-val on group select cells and base.html exposes normRu + extractCellSortRaw."""
        asyncio.run(self.store.add_camp_application(self.event_id, self.gid_fed, source="manual"))
        asyncio.run(self.store.save_camp_group(self.event_id, "Группа 1 (9-1)"))
        r = self.client.get(f"/admin/camps/{self.event_id}", params={"tab": "groups"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("window.normRu", r.text)
        self.assertIn("extractCellSortRaw", r.text)
        self.assertIn('data-sort-val="', r.text)

    def test_03_summary_linked_past_trial_column(self) -> None:
        """Adding a summary sheet column linked to a past work/rating metric auto-populates student scores."""
        asyncio.run(self.store.add_camp_application(self.event_id, self.gid_fed, source="manual"))
        asyncio.run(self.store.add_camp_application(self.event_id, self.gid_sem, source="manual"))
        past_ev = asyncio.run(self.store.create_event("Осенний пробник 2026", "2026-2027", "works", {}))
        asyncio.run(
            self.store.write_fact(
                self.gid_fed, past_ev["event_id"], "mod.works.probnik_autumn", 87.5, "w22-p1", "mod.works"
            )
        )
        asyncio.run(
            self.store.write_fact(
                self.gid_sem, past_ev["event_id"], "mod.works.probnik_autumn", 62.0, "w22-p2", "mod.works"
            )
        )
        r_add = self.client.post(
            f"/admin/camps/{self.event_id}/sheet/add-column",
            data={
                "source_metric_key": "mod.works.probnik_autumn",
                "label": "Осенний пробник",
                "next_url": f"/admin/camps/{self.event_id}?tab=summary",
            },
            follow_redirects=False,
        )
        self.assertEqual(r_add.status_code, 303)
        self.assertIn("tab=summary", r_add.headers["location"])

        r_sum = self.client.get(f"/admin/camps/{self.event_id}", params={"tab": "summary"})
        self.assertEqual(r_sum.status_code, 200)
        self.assertIn("Осенний пробник", r_sum.text)
        self.assertIn("87.5", r_sum.text)
        self.assertIn("62", r_sum.text)
        self.assertIn("🔗", r_sum.text)

        r_sheet = self.client.get(f"/admin/camps/{self.event_id}/sheet")
        self.assertEqual(r_sheet.status_code, 200)
        self.assertIn("Осенний пробник", r_sheet.text)
        self.assertIn("87.5", r_sheet.text)

    def test_04_admin_dossier_edit_non_blocking_format_warning(self) -> None:
        """Admin can save arbitrary text in phone/email, but receives a clear non-blocking format warning."""
        r_post = self.client.post(
            f"/admin/students/gid/{self.gid_fed}/edit",
            data={
                "full_name": "Фёдорова Варвара Кирилловна",
                "birth_date": "неизвестно",
                "grade": "9",
                "region": "Москва",
                "school": "Лицей 1",
                "phone": "звонить маме после 18",
                "email": "not-an-email",
                "telegram": "плохой ник!",
                "parent_name": "Фёдорова Е.А.",
                "parent_phone": "+79991112233",
            },
            follow_redirects=False,
        )
        self.assertEqual(r_post.status_code, 303)
        loc = r_post.headers["location"]
        self.assertIn("warn=", loc)

        # Follow redirect: verify saved data AND visible amber warning banner
        r_get = self.client.get(loc)
        self.assertEqual(r_get.status_code, 200)
        self.assertIn("alert-warn", r_get.text)
        self.assertIn("звонить маме после 18", r_get.text)
        self.assertIn("not-an-email", r_get.text)

    def test_05_camp_sidebar_section_order_and_separator(self) -> None:
        """Camp sidebar sections appear in frequency order: Учебный процесс -> База -> Участники -> Управление."""
        r = self.client.get(f"/admin/camps/{self.event_id}", params={"tab": "schedule"})
        self.assertEqual(r.status_code, 200)
        html = r.text
        i_study = html.find("Учебный процесс")
        i_base = html.find("База и логистика")
        i_part = html.find("Участники и документы")
        i_mgmt = html.find("Управление сборами")
        self.assertTrue(0 < i_study < i_base < i_part < i_mgmt, f"Bad order: {(i_study, i_base, i_part, i_mgmt)}")
        self.assertIn("border-top: 1px solid #e2e8f0", html)

    def test_06_selection_preview_shows_all_and_mailings_log_cancel_retry(self) -> None:
        """Selection preview lists both already-in-camp and new candidates; Mailings tab supports log, cancel, retry."""
        # Add Fedorova already, leave Semenov new; both pass score >= 50
        asyncio.run(self.store.add_camp_application(self.event_id, self.gid_fed, source="manual"))
        rate_ev = asyncio.run(self.store.create_event("Рейтинг сборной 2026", "2026-2027", "rating", {}))
        asyncio.run(
            self.store.write_fact(
                self.gid_fed, rate_ev["event_id"], "mod.rating.total", 90.0, "w22-r1", "mod.rating"
            )
        )
        asyncio.run(
            self.store.write_fact(
                self.gid_sem, rate_ev["event_id"], "mod.rating.total", 75.0, "w22-r2", "mod.rating"
            )
        )

        # Selection tab links to Mailings and does not clutter with inline invite form
        r_sel = self.client.get(f"/admin/camps/{self.event_id}", params={"tab": "selection"})
        self.assertEqual(r_sel.status_code, 200)
        self.assertIn("tab=mailings", r_sel.text)

        # Preview returns BOTH Fedorova (Уже в сборах) and Semenov (+ Добавить)
        r_prev = self.client.post(
            f"/admin/camps/{self.event_id}/select-rating/preview",
            data={"metric_key": "mod.rating.total", "min_score": "50"},
        )
        self.assertEqual(r_prev.status_code, 200)
        self.assertIn("Фёдорова Варвара Кирилловна", r_prev.text)
        self.assertIn("Уже в сборах", r_prev.text)
        self.assertIn("Семёнов Артём Игоревич", r_prev.text)
        self.assertIn("+ Добавить", r_prev.text)

        # Mailings tab shows Fedorova in SELECTED with TG & EMAIL badges
        r_mail = self.client.get(f"/admin/camps/{self.event_id}", params={"tab": "mailings"})
        self.assertEqual(r_mail.status_code, 200)
        self.assertIn("Журнал рассылок", r_mail.text)
        self.assertIn("Фёдорова Варвара Кирилловна", r_mail.text)
        self.assertIn(">TG<", r_mail.text)
        self.assertIn(">EMAIL<", r_mail.text)

        # Send invitations -> creates PENDING delivery ticket
        r_inv = self.client.post(
            f"/admin/camps/{self.event_id}/invite",
            data={"deadline_text": "до 30 декабря"},
            follow_redirects=False,
        )
        self.assertEqual(r_inv.status_code, 303)
        self.assertIn("tab=mailings", r_inv.headers["location"])

        # Also enqueue custom mailing
        r_cust = self.client.post(
            f"/admin/camps/{self.event_id}/mailings/custom",
            data={"audience": "all", "title": "Сбор у автобуса", "body": "Встречаемся в 08:30"},
            follow_redirects=False,
        )
        self.assertEqual(r_cust.status_code, 303)

        tickets = asyncio.run(self.store.list_event_delivery_tickets(self.event_id, pii_cipher=self.cipher))
        self.assertGreaterEqual(len(tickets), 2)
        tid = tickets[0]["ticket_id"]

        # Cancel ticket -> status becomes CANCELLED
        r_can = self.client.post(
            f"/admin/camps/{self.event_id}/mailings/{tid}/cancel",
            follow_redirects=False,
        )
        self.assertEqual(r_can.status_code, 303)
        t_after_cancel = next(
            t for t in asyncio.run(self.store.list_event_delivery_tickets(self.event_id, pii_cipher=self.cipher))
            if t["ticket_id"] == tid
        )
        self.assertEqual(t_after_cancel["status"], "CANCELLED")

        # Retry ticket -> status returns to PENDING
        r_ret = self.client.post(
            f"/admin/camps/{self.event_id}/mailings/{tid}/retry",
            follow_redirects=False,
        )
        self.assertEqual(r_ret.status_code, 303)
        t_after_retry = next(
            t for t in asyncio.run(self.store.list_event_delivery_tickets(self.event_id, pii_cipher=self.cipher))
            if t["ticket_id"] == tid
        )
        self.assertEqual(t_after_retry["status"], "PENDING")


if __name__ == "__main__":
    unittest.main()
