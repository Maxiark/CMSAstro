"""Wave 23 regression tests: TEACHER/JURY camp access, granular RBAC, session revocation, CSRF guard, magic bytes, flash redirects, and frozen status-change lifecycle."""

from __future__ import annotations

import asyncio
import unittest
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.crypto import PiiCipher, hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter
from src.ui.shared import _flash_redirect


class Wave23SecurityAndLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InMemoryCoreStore()
        self.cipher = PiiCipher(b"W" * 32)
        self.log_port = LogPortEmitter()
        self.app = create_app(
            store=self.store,
            log_port=self.log_port,
            start_tcp_log_port=False,
            cookie_secure=False,
            pii_cipher=self.cipher,
            auto_sync_builtin_modules=True,
        )
        self.adm_uid, _ = self._seed_user("admin_w23", "AdminPass123!", "ADMIN", {"SYSTEM_ADMIN"})
        self.stu_uid, self.stu_gid = self._seed_user("student_w23", "UserPass123!", "USER", {"STUDENT"}, with_subject=True)
        self.tch_uid, _ = self._seed_user("teacher_w23", "UserPass123!", "USER", {"JURY"})
        self.cns_uid, _ = self._seed_user("counselor_w23", "UserPass123!", "USER", {"TEAM_LEADER"})

        ev = asyncio.run(
            self.store.create_event("camp", "1.0.0", "Wave 23 Test Camp", {"season": "2027"})
        )
        self.camp_id = ev["event_id"]
        asyncio.run(self.store.add_camp_application(self.camp_id, self.stu_gid))
        asyncio.run(self.store.send_camp_invitations(self.camp_id, "http://testserver", "2027-01-01"))
        asyncio.run(self.store.assign_event_role(self.camp_id, self.tch_uid, "TEACHER", {}, self.adm_uid))
        asyncio.run(self.store.assign_event_role(self.camp_id, self.cns_uid, "TEAM_LEADER", {}, self.adm_uid))

    def _seed_user(
        self,
        login: str,
        password: str,
        role: str,
        global_roles: set[str],
        *,
        with_subject: bool = False,
    ) -> tuple[UUID, UUID | None]:
        uid = uuid4()
        gid = None
        if with_subject:
            gid = uuid4()
            self.store.subjects[gid] = {"gid": gid, "grade": 10, "region": "Москва", "status": "ACTIVE"}
        self.store.users[login] = {
            "user_id": uid,
            "login": login,
            "password_hash": hash_password(password),
            "role": role,
            "global_roles": set(global_roles),
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": gid,
        }
        return uid, gid

    def _login(self, login: str, password: str) -> TestClient:
        c = TestClient(self.app)
        r = c.post("/login", data={"login": login, "password": password}, follow_redirects=False)
        self.assertEqual(r.status_code, 303, f"Login failed for {login}: {r.status_code}")
        return c

    def test_flash_redirect_preserves_existing_query_string(self) -> None:
        resp1 = _flash_redirect("/admin/camps/123?tab=settings", "Сохранено")
        self.assertIn("?tab=settings&msg=", resp1.headers["location"])
        self.assertEqual(resp1.headers["location"].count("?"), 1)

        resp2 = _flash_redirect("/admin/camps/123", "Готово", param="warn")
        self.assertIn("/admin/camps/123?warn=", resp2.headers["location"])

    def test_teacher_and_jury_can_access_camp_and_granular_rbac_blocks_counselor(self) -> None:
        tch = self._login("teacher_w23", "UserPass123!")
        r = tch.get(f"/admin/camps/{self.camp_id}?tab=grades")
        self.assertEqual(r.status_code, 200)
        self.assertIn("Wave 23 Test Camp", r.text)

        # Counselor should be blocked from camp settings info POST and moderation POST
        cns = self._login("counselor_w23", "UserPass123!")
        r_info = cns.post(f"/admin/camps/{self.camp_id}/info", data={"dates": "2027-01-10"})
        self.assertEqual(r_info.status_code, 403)
        r_mod = cns.post(
            f"/admin/camps/{self.camp_id}/moderate",
            data={"local_id": "loc_x", "decision": "approve", "comment": ""},
        )
        self.assertEqual(r_mod.status_code, 403)

    def test_logout_revokes_server_side_session(self) -> None:
        c = self._login("admin_w23", "AdminPass123!")
        sid = c.cookies.get("olympiad_session")
        self.assertIsNotNone(sid)
        c.post("/logout", follow_redirects=False)
        c2 = TestClient(self.app)
        c2.cookies.set("olympiad_session", str(sid))
        r = c2.get("/admin", follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertEqual(r.headers["location"], "/login")

    def test_csrf_origin_guard_blocks_cross_origin_post(self) -> None:
        c = self._login("admin_w23", "AdminPass123!")
        r = c.post(
            f"/admin/camps/{self.camp_id}/info",
            data={"dates": "2027-01-10"},
            headers={"Origin": "https://evil.example", "Host": "testserver"},
        )
        self.assertEqual(r.status_code, 403)

    def test_magic_bytes_validation_on_scan_upload(self) -> None:
        stu = self._login("student_w23", "UserPass123!")
        r_bad = stu.post(
            f"/me/camps/{self.camp_id}/submit",
            data={"action": "submit"},
            files={"file_passport_scan": ("fake.pdf", b"not-a-real-pdf", "application/pdf")},
        )
        self.assertEqual(r_bad.status_code, 400)

        r_ok = stu.post(
            f"/me/camps/{self.camp_id}/submit",
            data={"action": "submit", "incomplete_docs_comment": "Догружу медсправку завтра"},
            files={"file_passport_scan": ("real.pdf", b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n", "application/pdf")},
            follow_redirects=False,
        )
        self.assertEqual(r_ok.status_code, 303)

    def test_student_frozen_confirmed_and_status_change_request_lifecycle(self) -> None:
        stu = self._login("student_w23", "UserPass123!")
        adm = self._login("admin_w23", "AdminPass123!")

        r_sub = stu.post(
            f"/me/camps/{self.camp_id}/submit",
            data={"action": "submit", "incomplete_docs_comment": "Справка будет в пятницу"},
            follow_redirects=False,
        )
        self.assertEqual(r_sub.status_code, 303)

        apps = asyncio.run(self.store.list_camp_applications(self.camp_id))
        lid = apps[0]["local_id"]
        r_app = adm.post(
            f"/admin/camps/{self.camp_id}/moderate",
            data={"local_id": lid, "decision": "approve", "comment": ""},
            follow_redirects=False,
        )
        self.assertEqual(r_app.status_code, 303)

        # Direct decline after CONFIRMED is blocked
        r_blk = stu.post(
            f"/me/camps/{self.camp_id}/submit",
            data={"action": "decline", "confirm_decline": "1"},
            follow_redirects=False,
        )
        self.assertIn("err=", r_blk.headers["location"])

        # Explicit status-change request (decline)
        r_req = stu.post(
            f"/me/camps/{self.camp_id}/submit",
            data={
                "action": "request_status_change",
                "requested_action": "decline",
                "status_change_reason": "Заболел, не смогу приехать на сборы",
            },
            follow_redirects=False,
        )
        self.assertIn("warn=", r_req.headers["location"])

        # Admin approves -> DECLINED
        r_res = adm.post(
            f"/admin/camps/{self.camp_id}/status-change/resolve",
            data={"local_id": lid, "decision": "approve"},
            follow_redirects=False,
        )
        self.assertEqual(r_res.status_code, 303)
        app_after = asyncio.run(self.store.get_my_camp_application(self.camp_id, self.stu_gid))
        self.assertEqual(app_after["status"], "DECLINED")

        # Direct submit after DECLINED is blocked; request restore -> Admin approves -> INVITED
        r_blk2 = stu.post(
            f"/me/camps/{self.camp_id}/submit",
            data={"action": "submit"},
            follow_redirects=False,
        )
        self.assertIn("err=", r_blk2.headers["location"])

        stu.post(
            f"/me/camps/{self.camp_id}/submit",
            data={
                "action": "request_status_change",
                "requested_action": "restore",
                "status_change_reason": "Выздоровел, готов участвовать в сборах",
            },
            follow_redirects=False,
        )
        adm.post(
            f"/admin/camps/{self.camp_id}/status-change/resolve",
            data={"local_id": lid, "decision": "approve"},
            follow_redirects=False,
        )
        app_restored = asyncio.run(self.store.get_my_camp_application(self.camp_id, self.stu_gid))
        self.assertEqual(app_restored["status"], "INVITED")


if __name__ == "__main__":
    unittest.main()
