"""Wave 8 tests: Layer-2 HTTP File Vault (AEAD + 60s HMAC), Layer-3 Grading Portal SSO, and Team Utilities."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

import httpx
from fastapi.testclient import TestClient

from services.grading_portal.app import CoreApiBridge, SubmissionItem, create_grading_app
from src.core.app import create_app
from src.core.crypto import PiiCipher, hash_api_key, hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter
from src.drivers.file_vault import FileVaultDriver
from src.drivers.file_vault_http import create_vault_app


class TestWave8GradingVaultAndUtilities(unittest.TestCase):
    """End-to-end verification of Wave 8 deliverables and security boundaries."""

    def setUp(self) -> None:
        self.store = InMemoryCoreStore()
        self.emitter = LogPortEmitter()

        # Users: admin (JURY_CHAIR via SYSTEM_ADMIN), jury member, and student
        self.admin_uid = uuid4()
        self.jury_uid = uuid4()
        self.stu_uid = uuid4()
        self.g9, self.g10, self.g11 = uuid4(), uuid4(), uuid4()

        self.store.subjects[self.g9] = {"grade": 9, "region": "Москва", "full_name": "Девятиклассник <script>x</script>", "status": "ACTIVE"}
        self.store.subjects[self.g10] = {"grade": 10, "region": "СПб", "full_name": "Десятиклассник", "status": "ACTIVE"}
        self.store.subjects[self.g11] = {"grade": 11, "region": "Казань", "full_name": "Выпускник", "status": "ACTIVE"}

        self.store.users["admin"] = {
            "user_id": self.admin_uid,
            "login": "admin",
            "password_hash": hash_password("AdminPass123!"),
            "role": "ADMIN",
            "subject_gid": None,
            "global_roles": {"SYSTEM_ADMIN"},
            "status": "ACTIVE",
        }
        self.store.users["jury1"] = {
            "user_id": self.jury_uid,
            "login": "jury1",
            "password_hash": hash_password("JuryPass123!"),
            "role": "USER",
            "subject_gid": None,
            "global_roles": {"JURY"},
            "status": "ACTIVE",
        }
        self.store.users["student1"] = {
            "user_id": self.stu_uid,
            "login": "student1",
            "password_hash": hash_password("Student123!"),
            "role": "USER",
            "subject_gid": self.g9,
            "global_roles": {"STUDENT"},
            "status": "ACTIVE",
        }

        self.grading_key = "mod_grading_secret_key"
        self.grading_event_id = uuid4()
        self.camp_event_id = uuid4()
        self.store.modules["grading_portal"] = (
            "1.0.0",
            {
                "module_id": "grading_portal",
                "version": "1.0.0",
                "display_name": "Онлайн-проверка",
                "cohort_read": {"allowed_filters": ["core.grade"], "returned_fields": ["core.grade"]},
                "facts_write": {
                    "metrics": [
                        {"key": "mod.grading_portal.total_score", "data_type": "decimal", "visibility": "public_to_modules"},
                        {"key": "mod.grading_portal.review_status", "data_type": "enum", "visibility": "public_to_modules"},
                    ]
                },
            },
            hash_api_key(self.grading_key),
        )
        self.store.events[self.grading_event_id] = {
            "event_id": self.grading_event_id,
            "module_id": "grading_portal",
            "module_version": "1.0.0",
            "title": "Теоретический тур 2026",
            "status": "OPEN",
            "audit_level": "PROTOCOL",
            "frozen_at": None,
        }
        self.store.events[self.camp_event_id] = {
            "event_id": self.camp_event_id,
            "module_id": "camp",
            "module_version": "1.0.0",
            "title": "Зимние сборы",
            "status": "OPEN",
            "audit_level": "STANDARD",
            "frozen_at": None,
        }
        self.store.rev_id_map[(self.grading_event_id, self.g9)] = "loc_blind_01"
        self.store.id_map[(self.grading_event_id, "loc_blind_01")] = self.g9

        self.core_app = create_app(store=self.store, log_port=self.emitter, start_tcp_log_port=False, cookie_secure=False)
        self.core_client = TestClient(self.core_app)

    def test_file_vault_http_aead_encryption_and_60s_signed_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = FileVaultDriver(Path(tmp), b"0" * 32)
            vault_app = create_vault_app(vault=vault, signing_secret=b"sign-secret-32-bytes", internal_token="vault_tok")
            vc = TestClient(vault_app)

            fid = uuid4()
            pdf_bytes = b"%PDF-1.7 confidential student passport scan"
            r_up = vc.post(
                "/vault/upload",
                headers={"X-Vault-Token": "vault_tok"},
                data={"file_id": str(fid), "file_class": "pii_vault", "mime_type": "application/pdf"},
                files={"file": ("passport.pdf", pdf_bytes, "application/pdf")},
            )
            self.assertEqual(r_up.status_code, 200)

            # Verify plaintext PDF never sits unencrypted on disk
            raw_disk = list(Path(tmp).rglob("*"))
            file_blobs = [p.read_bytes() for p in raw_disk if p.is_file()]
            self.assertTrue(len(file_blobs) > 0)
            self.assertFalse(any(b"confidential student passport" in b for b in file_blobs))

            # Mint 60s signed URL and download decrypted PDF
            r_sign = vc.post("/vault/sign", headers={"X-Vault-Token": "vault_tok"}, data={"file_id": str(fid), "ttl_sec": "60"})
            self.assertEqual(r_sign.status_code, 200)
            signed_path = r_sign.json()["signed_path"]

            r_view = vc.get(signed_path)
            self.assertEqual(r_view.status_code, 200)
            self.assertEqual(r_view.content, pdf_bytes)
            self.assertIn("no-store", r_view.headers["cache-control"])

            # Tampered signature or expired link -> 403
            r_bad = vc.get(f"/vault/view/{fid}?exp=9999999999&sig=deadbeef")
            self.assertEqual(r_bad.status_code, 403)
            r_exp = vc.get(f"/vault/view/{fid}?exp=1&sig=deadbeef")
            self.assertEqual(r_exp.status_code, 403)

    def test_layer3_grading_portal_blind_workflow_dispute_and_freeze(self) -> None:
        bridge = CoreApiBridge(
            core_url="http://core.local",
            module_id="grading_portal",
            module_key=self.grading_key,
            http_client_factory=lambda: httpx.AsyncClient(app=self.core_app, base_url="http://core.local"),
        )
        sub = SubmissionItem(
            event_id=str(self.grading_event_id),
            local_id="loc_blind_01",
            scan_url="/vault/view/demo-scan",
        )
        grading_app = create_grading_app(bridge=bridge, initial_submissions=[sub])
        gc = TestClient(grading_app)

        # 1. Student session -> 403 Forbidden on /grading
        stu_c = TestClient(self.core_app)
        stu_c.post("/login", data={"login": "student1", "password": "Student123!"}, follow_redirects=False)
        r_stu = gc.get("/grading", cookies={"olympiad_session": stu_c.cookies["olympiad_session"]})
        self.assertEqual(r_stu.status_code, 403)

        # 2. Jury member logs into Core -> accesses /grading via introspect, grades & disputes
        jury_c = TestClient(self.core_app)
        jury_c.post("/login", data={"login": "jury1", "password": "JuryPass123!"}, follow_redirects=False)
        jury_cookie = jury_c.cookies["olympiad_session"]

        r_q = gc.get(f"/grading?event_id={self.grading_event_id}", cookies={"olympiad_session": jury_cookie})
        self.assertEqual(r_q.status_code, 200)
        self.assertIn("loc_blind_01", r_q.text)
        self.assertNotIn(str(self.g9), r_q.text)

        r_disp = gc.post(
            "/grading/score",
            cookies={"olympiad_session": jury_cookie},
            data={
                "event_id": str(self.grading_event_id),
                "local_id": "loc_blind_01",
                "task_1": "10",
                "task_2": "8.5",
                "task_3": "7",
                "comment": "Спорный пункт в задаче 2",
                "action": "dispute",
            },
            follow_redirects=False,
        )
        self.assertEqual(r_disp.status_code, 303)
        self.assertEqual(sub.status, "DISPUTED")
        self.assertEqual(sub.total_score, 25.5)

        # 3. Chair (SYSTEM_ADMIN) finalizes score -> 27.0 written to Core facts
        adm_c = TestClient(self.core_app)
        adm_c.post("/login", data={"login": "admin", "password": "AdminPass123!"}, follow_redirects=False)
        adm_cookie = adm_c.cookies["olympiad_session"]
        r_fin = gc.post(
            "/grading/finalize",
            cookies={"olympiad_session": adm_cookie},
            data={"event_id": str(self.grading_event_id), "local_id": "loc_blind_01", "final_score": "27.0"},
            follow_redirects=False,
        )
        self.assertEqual(r_fin.status_code, 303)
        self.assertEqual(sub.status, "FINALIZED")
        self.assertTrue(any(f["field_key"] == "mod.grading_portal.total_score" and f["value"] == 27.0 for f in self.store.facts))

        # 4. Freeze event in Core -> Grading Portal receives 409 Conflict
        adm_c.post(f"/admin/events/{self.grading_event_id}/freeze")
        r_frozen = gc.post(
            "/grading/finalize",
            cookies={"olympiad_session": adm_cookie},
            data={"event_id": str(self.grading_event_id), "local_id": "loc_blind_01", "final_score": "30.0"},
        )
        self.assertEqual(r_frozen.status_code, 409)

    def test_academic_year_promotion_deadlines_and_printable_attendance_sheet(self) -> None:
        self.core_client.post("/login", data={"login": "admin", "password": "AdminPass123!"}, follow_redirects=False)

        # 1. Add deadline -> visible on /me
        self.core_client.post(
            "/admin/settings/deadlines/add",
            data={"due_date": "25.12.2026", "title": "Сдать медсправку на зимние сборы", "url": "/me"},
        )
        stu_c = TestClient(self.core_app)
        stu_c.post("/login", data={"login": "student1", "password": "Student123!"}, follow_redirects=False)
        r_me = stu_c.get("/me")
        self.assertEqual(r_me.status_code, 200)
        self.assertIn("25.12.2026", r_me.text)
        self.assertIn("Сдать медсправку на зимние сборы", r_me.text)

        # 2. Printable attendance sheet escapes XSS and never leaks gid
        self.store.camp_applications[(self.camp_event_id, self.g9)] = {
            "event_id": self.camp_event_id,
            "gid": self.g9,
            "status": "CONFIRMED",
            "selection_source": "rating",
            "questionnaire": {"tshirt_size": "M", "dietary_notes": "Нет"},
            "docs": {},
            "moderator_comment": "",
            "invited_at": None,
            "reminded_at": None,
            "updated_at": None,
        }
        r_att = self.core_client.get(f"/admin/camps/{self.camp_event_id}/attendance.html")
        self.assertEqual(r_att.status_code, 200)
        self.assertIn("&lt;script&gt;x&lt;/script&gt;", r_att.text)
        self.assertNotIn("<script>x</script>", r_att.text)
        self.assertNotIn(str(self.g9), r_att.text)

        # 3. Promote academic year: wrong confirmation -> 400; PROMOTE -> 9->10, 10->11, 11->GRADUATED
        r_bad_prom = self.core_client.post("/admin/settings/promote-year", data={"confirm_text": "yes"})
        self.assertEqual(r_bad_prom.status_code, 400)

        r_prom = self.core_client.post("/admin/settings/promote-year", data={"confirm_text": "PROMOTE"}, follow_redirects=False)
        self.assertEqual(r_prom.status_code, 303)
        self.assertEqual(self.store.subjects[self.g9]["grade"], 10)
        self.assertEqual(self.store.subjects[self.g10]["grade"], 11)
        self.assertEqual(self.store.subjects[self.g11]["status"], "GRADUATED")


if __name__ == "__main__":
    unittest.main()
