"""Wave 7 tests: Tabular CSV/XLSX Import + Rejected CSV, Full Camp Lifecycle, and Cascade Notifier (EMAIL->TG->MAX)."""

from __future__ import annotations

import asyncio
import io
import unittest
from uuid import uuid4

import openpyxl
from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.crypto import hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter
from src.drivers.notifier import NotifierDriver
from src.drivers.notifier_worker import (
    BUILTIN_TEMPLATES,
    DryRunTransport,
    NotifierConfig,
    build_notifier_from_config,
    dispatch_with_priority,
)


class _FailingTransport:
    async def send(self, recipient_address: str, text: str) -> None:
        raise ConnectionError("Provider unreachable")


class TestWave7ImportCampAndNotifier(unittest.TestCase):
    """End-to-end verification of Wave 7: Importer, Training Camp lifecycle, and Notifier cascade."""

    def setUp(self) -> None:
        self.store = InMemoryCoreStore()
        self.emitter = LogPortEmitter()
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
        # Seed 3 students (2 namesakes in different grades + 1 unique)
        self.g1, self.g2, self.g3 = uuid4(), uuid4(), uuid4()
        self.store.subjects[self.g1] = {"grade": 10, "region": "Москва", "full_name": "Иванов Пётр Сергеевич"}
        self.store.subjects[self.g2] = {"grade": 9, "region": "Казань", "full_name": "Иванов Петр Сергеевич"}
        self.store.subjects[self.g3] = {"grade": 11, "region": "СПб", "full_name": "Сидорова Анна"}
        self.u1 = uuid4()
        self.store.users["ivanov_10"] = {
            "user_id": self.u1,
            "login": "ivanov_10",
            "password_hash": hash_password("Student123!"),
            "role": "USER",
            "subject_gid": self.g1,
            "global_roles": {"STUDENT"},
            "status": "ACTIVE",
        }

        self.probnik_id = uuid4()
        self.camp_id = uuid4()
        self.store.events[self.probnik_id] = {
            "event_id": self.probnik_id,
            "module_id": "probnik_autumn_2026",
            "module_version": "1.0.0",
            "title": "Осенний пробник 2026",
            "status": "OPEN",
            "audit_level": "STANDARD",
            "frozen_at": None,
        }
        self.store.events[self.camp_id] = {
            "event_id": self.camp_id,
            "module_id": "camp",
            "module_version": "1.0.0",
            "title": "Зимние астрономические сборы",
            "status": "OPEN",
            "audit_level": "STANDARD",
            "frozen_at": None,
        }
        self.app = create_app(store=self.store, log_port=self.emitter, start_tcp_log_port=False, cookie_secure=False)
        self.client = TestClient(self.app)

    def _login(self, client: TestClient, login: str, password: str) -> None:
        r = client.post("/login", data={"login": login, "password": password}, follow_redirects=False)
        self.assertEqual(r.status_code, 303)

    def test_csv_and_xlsx_import_matching_and_rejected_csv_download(self) -> None:
        self._login(self.client, "admin", "AdminPass123!")
        csv_body = (
            "ФИО;Класс;Регион;Балл\n"
            "Иванов Петр Сергеевич;10;Москва;48.5\n"  # matches g1 despite ё/е difference + disambiguated by grade
            "Иванов Петр Сергеевич;;;35\n"             # ambiguous (g1 & g2) -> rejected
            "=cmd|'/C calc';10;Москва;10\n"            # unknown + formula injection -> rejected & sanitized
            "Сидорова Анна;11;СПб;\n"                  # empty score -> rejected
        ).encode("utf-8-sig")

        r = self.client.post(
            "/admin/import",
            data={"event_id": str(self.probnik_id), "field_key": "mod.probnik_autumn_2026.score"},
            files={"file": ("results.csv", csv_body, "text/csv")},
        )
        self.assertEqual(r.status_code, 200)
        self.assertIn("сопоставлено и записано <strong>1</strong>", r.text)
        self.assertIn("брак <strong>3</strong>", r.text)

        batch_id = str(self.store.import_batches[0]["batch_id"])
        r_rej = self.client.get(f"/admin/import/rejected/{batch_id}")
        self.assertEqual(r_rej.status_code, 200)
        rej_text = r_rej.content.decode("utf-8-sig")
        self.assertIn("error_reason", rej_text)
        self.assertIn("Неоднозначное совпадение ФИО", rej_text)
        self.assertIn("'=cmd|'/C calc'", rej_text)  # CSV formula injection neutralized

        # Also test XLSX upload via openpyxl
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.append(["ФИО", "Балл"])
        ws.append(["Сидорова Анна", 52])
        buf = io.BytesIO()
        wb.save(buf)
        r_xlsx = self.client.post(
            "/admin/import",
            data={"event_id": str(self.probnik_id), "field_key": "mod.probnik_autumn_2026.score"},
            files={"file": ("results.xlsx", buf.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
        )
        self.assertEqual(r_xlsx.status_code, 200)
        self.assertIn("сопоставлено и записано <strong>1</strong>", r_xlsx.text)

    def test_full_camp_lifecycle_selection_invites_reminders_docs_moderation_and_export(self) -> None:
        # Seed rating facts: g1=48.5 (passes >=40), g2=30 (below), g3=52 (passes >=40)
        self.store.facts.extend(
            [
                {"gid": self.g1, "event_id": self.probnik_id, "field_key": "mod.probnik_autumn_2026.score", "value": 48.5},
                {"gid": self.g2, "event_id": self.probnik_id, "field_key": "mod.probnik_autumn_2026.score", "value": 30},
                {"gid": self.g3, "event_id": self.probnik_id, "field_key": "mod.probnik_autumn_2026.score", "value": 52},
            ]
        )

        self._login(self.client, "admin", "AdminPass123!")
        # 1. Auto-select by rating >= 40 -> selects g1 and g3 (2 students)
        r_sel = self.client.post(
            f"/admin/camps/{self.camp_id}/select-rating",
            data={"metric_key": "mod.probnik_autumn_2026.score", "min_score": "40"},
            follow_redirects=True,
        )
        self.assertEqual(r_sel.status_code, 200)
        self.assertEqual(len(self.store.camp_applications), 2)

        # 2. Send invitations -> SELECTED -> INVITED + 2 tickets
        self.client.post(f"/admin/camps/{self.camp_id}/invite", data={"deadline_text": "до 20 декабря"})
        self.assertEqual(self.store.camp_applications[(self.camp_id, self.g1)]["status"], "INVITED")
        self.assertEqual(len(self.store.delivery_ticket_rows), 2)

        # 3. Send reminders for stale_hours=0 -> INVITED -> REMINDED + 2 reminder tickets
        self.client.post(f"/admin/camps/{self.camp_id}/remind", data={"stale_hours": "0"})
        self.assertEqual(self.store.camp_applications[(self.camp_id, self.g1)]["status"], "REMINDED")
        self.assertEqual(len(self.store.delivery_ticket_rows), 4)

        # 4. Student submits questionnaire & 4 docs -> DOCS_UPLOADED
        stu_client = TestClient(self.app)
        self._login(stu_client, "ivanov_10", "Student123!")
        r_stu_page = stu_client.get(f"/me/camps/{self.camp_id}")
        self.assertEqual(r_stu_page.status_code, 200)
        stu_client.post(
            f"/me/camps/{self.camp_id}/submit",
            data={
                "action": "submit",
                "tshirt_size": "L",
                "dietary_notes": "Без орехов",
                "emergency_contact": "Мама +79990000000",
                "doc_passport": "1",
                "doc_school": "1",
                "doc_medical": "1",
                "doc_consent": "1",
            },
        )
        self.assertEqual(self.store.camp_applications[(self.camp_id, self.g1)]["status"], "DOCS_UPLOADED")

        # 5. Admin rejects with comment -> DOCS_REJECTED, then approves -> CONFIRMED
        lid1 = self.store.rev_id_map[(self.camp_id, self.g1)]
        self.client.post(
            f"/admin/camps/{self.camp_id}/moderate",
            data={"local_id": lid1, "decision": "reject", "comment": "Справка из школы без печати"},
        )
        self.assertEqual(self.store.camp_applications[(self.camp_id, self.g1)]["status"], "DOCS_REJECTED")
        self.client.post(
            f"/admin/camps/{self.camp_id}/moderate",
            data={"local_id": lid1, "decision": "approve", "comment": ""},
        )
        self.assertEqual(self.store.camp_applications[(self.camp_id, self.g1)]["status"], "CONFIRMED")

        # 6. Export CSV roster (no raw gid leak)
        r_csv = self.client.get(f"/admin/camps/{self.camp_id}/export.csv")
        self.assertEqual(r_csv.status_code, 200)
        csv_text = r_csv.content.decode("utf-8-sig")
        self.assertIn(lid1, csv_text)
        self.assertIn("CONFIRMED", csv_text)
        self.assertNotIn(str(self.g1), csv_text)

    def test_notifier_cascade_priority_email_tg_max_and_dry_run(self) -> None:
        # 1. Dry-run config picks EMAIL first
        cfg = NotifierConfig(dry_run=True, channel_priority=("EMAIL", "TG", "MAX"))
        driver, transports = build_notifier_from_config(cfg)
        out = asyncio.run(
            dispatch_with_priority(
                driver,
                contact_map={"EMAIL": "kid@yandex.ru", "TG": "12345", "MAX": "max_99"},
                template_id="camp_invite",
                flat_vars={"event_title": "Зимние сборы", "portal_url": "https://cms.v.maxiark.ru", "deadline_text": "3 дня"},
            )
        )
        self.assertEqual(out.status, "SENT")
        self.assertEqual(out.channel_used, "EMAIL")
        self.assertEqual(len(transports["EMAIL"].sent), 1)  # type: ignore[attr-defined]

        # 2. If EMAIL fails -> falls back to TG; if TG also fails -> falls back to MAX
        max_tr = DryRunTransport("MAX")
        cascade = NotifierDriver(
            transports={"EMAIL": _FailingTransport(), "TG": _FailingTransport(), "MAX": max_tr},
            templates=BUILTIN_TEMPLATES,
        )
        out2 = asyncio.run(
            dispatch_with_priority(
                cascade,
                contact_map={"EMAIL": "kid@yandex.ru", "TG": "12345", "MAX": "max_99"},
                template_id="camp_reminder",
                flat_vars={"event_title": "Зимние сборы", "portal_url": "https://cms.v.maxiark.ru", "hours_left": "24 ч."},
            )
        )
        self.assertEqual(out2.status, "SENT")
        self.assertEqual(out2.channel_used, "MAX")
        self.assertEqual(len(max_tr.sent), 1)


if __name__ == "__main__":
    unittest.main()
