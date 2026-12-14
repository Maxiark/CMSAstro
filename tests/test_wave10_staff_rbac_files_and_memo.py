"""Wave 10 unit tests: Staff event RBAC, Event Memo, encrypted file uploads, and clean student cabinet."""

from __future__ import annotations

import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.crypto import hash_api_key, hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter


class TestWave10StaffRbacFilesAndMemo(unittest.TestCase):
    def setUp(self) -> None:
        self.vault_dir = Path(tempfile.mkdtemp(prefix="wave10_unit_vault_"))
        os.environ["FILE_VAULT_ROOT"] = str(self.vault_dir)
        self.store = InMemoryCoreStore()
        self.log_port = LogPortEmitter()

        self.store.modules["camp"] = ("1.0.0", {"module_id": "camp", "display_name": "Сборы"}, hash_api_key("k1"))
        self.store.modules["probnik"] = ("1.0.0", {"module_id": "probnik", "display_name": "Пробник"}, hash_api_key("k2"))

        self.camp_id = uuid4()
        self.probnik_id = uuid4()
        self.store.events[self.camp_id] = {
            "event_id": self.camp_id,
            "module_id": "camp",
            "module_version": "1.0.0",
            "title": "Зимние сборы 2027",
            "status": "OPEN",
            "audit_level": "STANDARD",
            "frozen_at": None,
            "config_json": {},
        }
        self.store.events[self.probnik_id] = {
            "event_id": self.probnik_id,
            "module_id": "probnik",
            "module_version": "1.0.0",
            "title": "Осенний пробник 2026",
            "status": "OPEN",
            "audit_level": "STANDARD",
            "frozen_at": None,
            "config_json": {},
        }

        self.admin_uid = uuid4()
        self.coach_uid = uuid4()
        self.other_uid = uuid4()
        self.student_gid = uuid4()

        self.store.subjects[self.student_gid] = {
            "gid": self.student_gid,
            "grade": 10,
            "region": "Москва",
            "status": "ACTIVE",
            "full_name": "Соколова Мария",
        }
        self.store.users["admin"] = {
            "user_id": self.admin_uid,
            "role": "ADMIN",
            "global_roles": ["SYSTEM_ADMIN"],
            "password_hash": hash_password("Adm1!"),
            "status": "ACTIVE",
        }
        self.store.users["coach"] = {
            "user_id": self.coach_uid,
            "role": "APPLICANT",
            "global_roles": ["TEAM_LEADER"],
            "password_hash": hash_password("Coa1!"),
            "status": "ACTIVE",
        }
        self.store.users["other_coach"] = {
            "user_id": self.other_uid,
            "role": "APPLICANT",
            "global_roles": ["TEAM_LEADER"],
            "password_hash": hash_password("Oth1!"),
            "status": "ACTIVE",
        }
        self.store.users["student"] = {
            "user_id": uuid4(),
            "role": "APPLICANT",
            "global_roles": ["STUDENT"],
            "password_hash": hash_password("Stu1!"),
            "subject_gid": self.student_gid,
            "status": "ACTIVE",
        }
        # Bind student to both probnik and camp, assign coach to camp
        self.store.event_roles.append({"event_id": self.camp_id, "user_id": self.coach_uid, "role_code": "CAMP_CURATOR", "scope": {}})
        self.store.rev_id_map[(self.probnik_id, self.student_gid)] = "loc_prob_1"
        self.store.id_map[(self.probnik_id, "loc_prob_1")] = self.student_gid
        self.store.rev_id_map[(self.camp_id, self.student_gid)] = "loc_camp_1"
        self.store.id_map[(self.camp_id, "loc_camp_1")] = self.student_gid
        self.store.camp_applications[(self.camp_id, self.student_gid)] = {
            "status": "INVITED",
            "selection_source": "manual",
            "questionnaire": {},
            "docs": {},
            "moderator_comment": "",
            "invited_at": None,
            "reminded_at": None,
            "updated_at": None,
        }

        self.app = create_app(store=self.store, log_port=self.log_port, start_tcp_log_port=False, cookie_secure=False)

    def tearDown(self) -> None:
        shutil.rmtree(self.vault_dir, ignore_errors=True)

    def test_staff_rbac_memo_encrypted_upload_and_clean_student_cabinet(self) -> None:
        admin = TestClient(self.app)
        coach = TestClient(self.app)
        other = TestClient(self.app)
        stu = TestClient(self.app)

        # Admin saves Event Memo
        self.assertEqual(admin.post("/login", data={"login": "admin", "password": "Adm1!"}, follow_redirects=False).status_code, 303)
        r_memo = admin.post(
            f"/admin/camps/{self.camp_id}/info",
            data={
                "dates": "10–20 января 2027",
                "location": "Кампус Сириус",
                "packing_list": "Паспорт, справка 079/у",
                "contacts": "@camp_astro",
                "notes": "Заезд с 14:00",
            },
            follow_redirects=False,
        )
        self.assertEqual(r_memo.status_code, 303)

        # Student logs in -> /me is clean, probnik has no /me/camps link, camp shows Russian status
        self.assertEqual(stu.post("/login", data={"login": "student", "password": "Stu1!"}, follow_redirects=False).status_code, 303)
        r_me = stu.get("/me")
        self.assertEqual(r_me.status_code, 200)
        self.assertIn("Ученик", r_me.text)
        self.assertNotIn("APPLICANT", r_me.text)
        self.assertNotIn("camp_reg", r_me.text)
        self.assertNotIn(f"/me/camps/{self.probnik_id}", r_me.text)
        self.assertIn(f"/me/camps/{self.camp_id}", r_me.text)
        self.assertIn("Приглашены — заполните анкету и загрузите документы", r_me.text)

        # Before confirmation: brief dates/location visible, full packing_list hidden
        r_camp = stu.get(f"/me/camps/{self.camp_id}")
        self.assertIn("10–20 января 2027", r_camp.text)
        self.assertNotIn("Паспорт, справка 079/у", r_camp.text)

        # Student uploads real PDF scan
        pdf_payload = b"%PDF-1.4\n%EncryptedPassportTest\n%%EOF"
        r_up = stu.post(
            f"/me/camps/{self.camp_id}/submit",
            data={"action": "submit", "tshirt_size": "M", "dietary_notes": "Нет", "emergency_contact": "Мама +7900"},
            files={"file_passport": ("passport.pdf", pdf_payload, "application/pdf")},
            follow_redirects=False,
        )
        self.assertEqual(r_up.status_code, 303)

        # Coach logs in -> lands on /staff/events, opens camp, downloads decrypted PDF, approves & sets CHECKED_IN
        r_cl = coach.post("/login", data={"login": "coach", "password": "Coa1!"}, follow_redirects=False)
        self.assertEqual(r_cl.headers["location"], "/staff/events")
        r_cc = coach.get(f"/admin/camps/{self.camp_id}")
        self.assertEqual(r_cc.status_code, 200)
        m = re.search(rf"/admin/camps/{self.camp_id}/files/([0-9a-f-]{{36}})", r_cc.text)
        self.assertIsNotNone(m)
        fid = m.group(1)

        r_file = coach.get(f"/admin/camps/{self.camp_id}/files/{fid}")
        self.assertEqual(r_file.status_code, 200)
        self.assertEqual(r_file.content, pdf_payload)
        self.assertEqual(r_file.headers["cache-control"], "no-store")

        # Unassigned coach and student get 403 on camp & file viewer
        other.post("/login", data={"login": "other_coach", "password": "Oth1!"})
        self.assertEqual(other.get(f"/admin/camps/{self.camp_id}").status_code, 403)
        self.assertEqual(other.get(f"/admin/camps/{self.camp_id}/files/{fid}").status_code, 403)
        self.assertEqual(stu.get(f"/admin/camps/{self.camp_id}/files/{fid}").status_code, 403)

        # Coach approves -> Student now sees full «Памятка участника»
        coach.post(
            f"/admin/camps/{self.camp_id}/moderate",
            data={"local_id": "loc_camp_1", "decision": "approve", "comment": ""},
            follow_redirects=False,
        )
        r_confirmed = stu.get(f"/me/camps/{self.camp_id}")
        self.assertIn("Памятка участника", r_confirmed.text)
        self.assertIn("Паспорт, справка 079/у", r_confirmed.text)
        self.assertIn("@camp_astro", r_confirmed.text)


if __name__ == "__main__":
    unittest.main()
