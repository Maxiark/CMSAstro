"""Wave 12 tests: HTMX form builder with storage classes, auto-synced builtin modules,
camp announcements feed & notification queue, interactive camp spreadsheet with Ctrl+V paste,
and on-site headcount + meal forecast (breakfast/lunch/dinner)."""

from __future__ import annotations

import os
import re
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.crypto import hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter


class Wave12Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.mkdtemp(prefix="test_w12_")
        os.environ["FILE_VAULT_ROOT"] = os.path.join(self._tmpdir, "vault")
        self.store = InMemoryCoreStore()
        self.log_port = LogPortEmitter()

        self.admin_uid = uuid4()
        self.teacher_uid = uuid4()
        self.g1, self.g2 = uuid4(), uuid4()

        self.store.subjects[self.g1] = {"gid": self.g1, "grade": 10, "region": "Москва", "status": "ACTIVE", "full_name": "Соколова Елена"}
        self.store.subjects[self.g2] = {"gid": self.g2, "grade": 11, "region": "Казань", "status": "ACTIVE", "full_name": "Морозов Кирилл"}
        self.store.users["admin"] = {
            "user_id": self.admin_uid, "role": "ADMIN", "global_roles": ["SYSTEM_ADMIN"],
            "password_hash": hash_password("Adm1!"), "status": "ACTIVE",
        }
        self.store.users["teacher1"] = {
            "user_id": self.teacher_uid, "role": "APPLICANT", "global_roles": ["TEAM_LEADER"],
            "password_hash": hash_password("Tch1!"), "status": "ACTIVE",
        }
        self.store.users["sokolova"] = {
            "user_id": uuid4(), "role": "APPLICANT", "global_roles": ["STUDENT"],
            "subject_gid": self.g1, "password_hash": hash_password("St1!"), "status": "ACTIVE",
        }
        self.store.users["morozov"] = {
            "user_id": uuid4(), "role": "APPLICANT", "global_roles": ["STUDENT"],
            "subject_gid": self.g2, "password_hash": hash_password("St2!"), "status": "ACTIVE",
        }
        self.app = create_app(
            store=self.store,
            log_port=self.log_port,
            start_tcp_log_port=False,
            cookie_secure=False,
            auto_sync_builtin_modules=True,
        )

    def _login(self, login: str, password: str) -> TestClient:
        c = TestClient(self.app)
        c.__enter__()
        self.addCleanup(c.__exit__, None, None, None)
        r = c.post("/login", data={"login": login, "password": password})
        self.assertEqual(r.status_code, 200)
        return c

    def _create_camp_with_students(self, adm: TestClient, title: str) -> tuple[str, str, str]:
        adm.post("/admin/events/create", data={"module_ref": "camp|1.0.0", "title": title})
        camp_uuid = next(e["event_id"] for e in self.store.events.values() if e["title"] == title)
        camp_id = str(camp_uuid)
        for name in ("Соколова", "Морозов"):
            r_s = adm.get("/admin/search", params={"q": name, "fixed_event_id": camp_id})
            pick = re.search(r'name="pick_uid"\s+value="([^"]+)"', r_s.text).group(1)
            adm.post("/admin/manual-add", data={"event_id": camp_id, "pick_uid": pick, "reason": "Тест"})
        return camp_id, self.store.rev_id_map[(camp_uuid, self.g1)], self.store.rev_id_map[(camp_uuid, self.g2)]

    def test_layer1_auto_sync_htmx_form_builder_and_storage_classes(self) -> None:
        adm = self._login("admin", "Adm1!")
        stu = self._login("sokolova", "St1!")
        # Builtin modules including rating auto-synced on startup
        self.assertIn("rating", adm.get("/admin").text)
        camp_id, _, _ = self._create_camp_with_students(adm, "Сборы W12 L1")
        adm.post(f"/admin/camps/{camp_id}/invite", data={"deadline_text": "завтра"})

        hx = {"HX-Request": "true"}
        r_add_q = adm.post(f"/admin/camps/{camp_id}/form-config/add-question", headers=hx, data={"label": "Рейс", "field_type": "text", "required": "1"})
        self.assertEqual(r_add_q.status_code, 200)
        self.assertIn('id="camp-form-builder"', r_add_q.text)
        self.assertIn("<details open>", r_add_q.text)

        r_add_d = adm.post(
            f"/admin/camps/{camp_id}/form-config/add-document",
            headers=hx,
            data={"label": "Билет", "storage_class": "event_ttl", "ttl_days": "30", "required": "1"},
        )
        self.assertEqual(r_add_d.status_code, 200)
        self.assertIn("TTL 30 дн.", r_add_d.text)

        camp_uuid = next(e["event_id"] for e in self.store.events.values() if e["title"] == "Сборы W12 L1")
        d_key = self.store.events[camp_uuid]["config_json"]["form_schema"]["documents"][-1]["key"]
        r_sub = stu.post(
            f"/me/camps/{camp_id}/submit",
            data={"q_tshirt_size": "M", "q_dietary_notes": "нет", "q_emergency_contact": "+7900"},
            files={
                "file_passport_scan": ("p.pdf", b"%PDF-1.4 PII", "application/pdf"),
                f"file_{d_key}": ("t.pdf", b"%PDF-1.4 TTL", "application/pdf"),
            },
        )
        self.assertEqual(r_sub.status_code, 200)
        vroot = Path(os.environ["FILE_VAULT_ROOT"])
        self.assertEqual(len(list((vroot / "pii").glob("*.enc"))), 1)
        self.assertEqual(len(list((vroot / "ttl").glob("*.bin"))), 1)

    def test_layer2_announcements_audience_and_delivery_queue(self) -> None:
        adm = self._login("admin", "Adm1!")
        s1 = self._login("sokolova", "St1!")
        s2 = self._login("morozov", "St2!")
        camp_id, _, _ = self._create_camp_with_students(adm, "Сборы W12 L2")
        camp_uuid = next(e["event_id"] for e in self.store.events.values() if e["title"] == "Сборы W12 L2")
        adm.post(f"/admin/camps/{camp_id}/invite", data={"deadline_text": "завтра"})
        self.store.camp_applications[(camp_uuid, self.g1)]["status"] = "CHECKED_IN"

        hx = {"HX-Request": "true"}
        r = adm.post(
            f"/admin/camps/{camp_id}/announcements/create",
            headers=hx,
            data={"title": "Наблюдения в 22:00", "body": "Тёплые куртки!", "audience": "checked_in_only", "pinned": "1", "notify": "1"},
        )
        self.assertEqual(r.status_code, 200)
        self.assertIn("уведомлений в очереди: 1", r.text)
        self.assertIn("Наблюдения в 22:00", s1.get("/me").text)
        self.assertNotIn("Наблюдения в 22:00", s2.get("/me").text)

    def test_layer3_camp_sheet_paste_inline_edit_and_visibility(self) -> None:
        adm = self._login("admin", "Adm1!")
        s1 = self._login("sokolova", "St1!")
        camp_id, lid1, _ = self._create_camp_with_students(adm, "Сборы W12 L3")
        adm.post(f"/admin/camps/{camp_id}/invite", data={"deadline_text": "завтра"})

        tsv = "ФИО\tУчебная группа\tСоцрейтинг\tТур 1\nСоколова Елена\tАстро-1\t15\t95\n"
        adm.post(f"/admin/camps/{camp_id}/sheet/import", data={"pasted_text": tsv})
        r_cell = adm.post(f"/admin/camps/{camp_id}/sheet/cell", data={"local_id": lid1, "col_key": "room", "value": "204"})
        self.assertEqual(r_cell.status_code, 204)

        self.assertTrue(any(k.startswith("mod.camp_sheet.") for k in self.store.field_registry))
        stu_html = s1.get(f"/me/camps/{camp_id}").text
        self.assertIn("Астро-1", stu_html)
        self.assertIn("204", stu_html)
        self.assertNotIn("Соцрейтинг", stu_html)

    def test_layer4_headcount_and_meal_forecast(self) -> None:
        adm = self._login("admin", "Adm1!")
        camp_id, lid1, lid2 = self._create_camp_with_students(adm, "Сборы W12 L4")
        adm.post(f"/admin/camps/{camp_id}/staff/add", data={"user_id": str(self.teacher_uid), "role_code": "TEAM_LEADER"})
        adm.post(f"/admin/camps/{camp_id}/headcount/dates", data={"start_date": "2026-12-20", "end_date": "2026-12-21"})
        adm.post(f"/admin/camps/{camp_id}/headcount/person", data={
            "kind": "student", "person_key": lid1, "status": "CHECKED_IN",
            "arrival_date": "2026-12-20", "arrival_slot": "morning",
            "departure_date": "2026-12-21", "departure_slot": "evening", "dietary": "Без глютена",
        })
        adm.post(f"/admin/camps/{camp_id}/headcount/person", data={
            "kind": "student", "person_key": lid2, "status": "CONFIRMED",
            "arrival_date": "2026-12-21", "arrival_slot": "day",
            "departure_date": "2026-12-21", "departure_slot": "evening", "dietary": "нет",
        })
        adm.post(f"/admin/camps/{camp_id}/headcount/person", data={
            "kind": "staff", "person_key": str(self.teacher_uid), "on_site": "1",
            "arrival_date": "2026-12-20", "arrival_slot": "morning",
            "departure_date": "2026-12-21", "departure_slot": "day", "dietary": "Веган",
        })
        r_hc = adm.get(f"/admin/camps/{camp_id}/headcount")
        self.assertIn("Без глютена", r_hc.text)
        self.assertIn("Веган", r_hc.text)
        lines = [ln.strip() for ln in adm.get(f"/admin/camps/{camp_id}/headcount/export.csv").text.lstrip("\ufeff").splitlines() if ln.strip()]
        self.assertEqual(lines[1], "2026-12-20,1,1,2,1,1,2,1,1,2")
        self.assertEqual(lines[2], "2026-12-21,1,1,2,2,1,3,2,0,2")


if __name__ == "__main__":
    unittest.main()
