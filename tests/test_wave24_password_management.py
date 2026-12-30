"""Wave 24 tests: self-service password change in /me and admin password reset in /admin/users with session revocation and audit logging."""

from __future__ import annotations

import re
import unittest
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.crypto import PiiCipher, hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter


class Wave24PasswordManagementTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InMemoryCoreStore()
        self.cipher = PiiCipher(b"P" * 32)
        self.log_port = LogPortEmitter()
        self.app = create_app(
            store=self.store,
            log_port=self.log_port,
            start_tcp_log_port=False,
            cookie_secure=False,
            pii_cipher=self.cipher,
            auto_sync_builtin_modules=True,
        )
        self.sysadmin_uid, _ = self._seed_user("sysadmin_w24", "SysAdminPass1!", "ADMIN", {"SYSTEM_ADMIN"})
        self.admin_uid, _ = self._seed_user("curator_adm_w24", "AdminPass123!", "USER", {"SITE_ADMIN"})
        self.stu_uid, _ = self._seed_user("student_w24", "OldStudent123!", "USER", {"STUDENT"}, with_subject=True)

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

    def test_01_self_service_password_change_revokes_other_sessions_and_logs_audit(self) -> None:
        # Two simultaneous sessions for the same student (e.g., laptop + phone)
        c_primary = self._login("student_w24", "OldStudent123!")
        c_other = self._login("student_w24", "OldStudent123!")

        # Both sessions initially work
        self.assertEqual(c_primary.get("/me").status_code, 200)
        self.assertEqual(c_other.get("/me").status_code, 200)
        self.assertIn("Сменить пароль", c_primary.get("/me").text)

        # Wrong current password -> rejected + DENY audit event
        r_bad = c_primary.post(
            "/me/password",
            data={
                "current_password": "WrongPassword!",
                "new_password": "NewStudent456!",
                "confirm_password": "NewStudent456!",
            },
            follow_redirects=True,
        )
        self.assertEqual(r_bad.status_code, 200)
        self.assertIn("Текущий пароль указан неверно", r_bad.text)

        # Too short password -> rejected
        r_short = c_primary.post(
            "/me/password",
            data={
                "current_password": "OldStudent123!",
                "new_password": "short",
                "confirm_password": "short",
            },
            follow_redirects=True,
        )
        self.assertIn("не менее 8 символов", r_short.text)

        # Mismatch -> rejected
        r_mis = c_primary.post(
            "/me/password",
            data={
                "current_password": "OldStudent123!",
                "new_password": "NewStudent456!",
                "confirm_password": "Different456!",
            },
            follow_redirects=True,
        )
        self.assertIn("не совпадают", r_mis.text)

        # Valid change -> succeeds, keeps primary session, revokes c_other
        r_ok = c_primary.post(
            "/me/password",
            data={
                "current_password": "OldStudent123!",
                "new_password": "NewStudent456!",
                "confirm_password": "NewStudent456!",
            },
            follow_redirects=True,
        )
        self.assertEqual(r_ok.status_code, 200)
        self.assertIn("Пароль успешно изменён", r_ok.text)

        # Primary session still works, other session is revoked (redirects to /login)
        self.assertEqual(c_primary.get("/me", follow_redirects=False).status_code, 200)
        r_other = c_other.get("/me", follow_redirects=False)
        self.assertEqual(r_other.status_code, 303)
        self.assertEqual(r_other.headers["location"], "/login")

        # Old password no longer logs in; new password logs in
        c_try_old = TestClient(self.app)
        self.assertEqual(
            c_try_old.post("/login", data={"login": "student_w24", "password": "OldStudent123!"}, follow_redirects=False).status_code,
            401,
        )
        c_new = self._login("student_w24", "NewStudent456!")
        self.assertEqual(c_new.get("/me").status_code, 200)

        # Audit log records both DENY and ALLOW without ever leaking any password
        events = [e.model_dump() for e in self.log_port.recent_events()]
        pw_events = [e for e in events if e.get("action") == "users.password_change"]
        self.assertTrue(any(e.get("status") == "DENY" for e in pw_events))
        self.assertTrue(any(e.get("status") == "ALLOW" and e.get("meta", {}).get("sessions_revoked") == 1 for e in pw_events))
        serialized = str(events)
        self.assertNotIn("NewStudent456!", serialized)
        self.assertNotIn("OldStudent123!", serialized)

    def test_02_admin_password_reset_one_time_display_session_revocation_and_rbac(self) -> None:
        c_stu = self._login("student_w24", "OldStudent123!")
        c_adm = self._login("curator_adm_w24", "AdminPass123!")
        c_sys = self._login("sysadmin_w24", "SysAdminPass1!")

        # Non-admin gets 403
        r_forbid = c_stu.post(f"/admin/users/{self.admin_uid}/reset-password", follow_redirects=False)
        self.assertEqual(r_forbid.status_code, 403)

        # Regular ADMIN cannot reset SYSTEM_ADMIN password
        r_priv = c_adm.post(f"/admin/users/{self.sysadmin_uid}/reset-password", follow_redirects=False)
        self.assertEqual(r_priv.status_code, 403)

        # Admin cannot reset own password via admin endpoint (redirected with error to use /me)
        r_self = c_sys.post(f"/admin/users/{self.sysadmin_uid}/reset-password", follow_redirects=True)
        self.assertEqual(r_self.status_code, 200)
        self.assertIn("в личном кабинете", r_self.text)

        # Admin resets student password -> redirects to opaque reset_ref (no password in URL)
        r_reset = c_adm.post(f"/admin/users/{self.stu_uid}/reset-password", follow_redirects=False)
        self.assertEqual(r_reset.status_code, 303)
        loc = r_reset.headers["location"]
        self.assertTrue(loc.startswith("/admin/users?reset_ref="), f"Unexpected redirect: {loc}")

        # First GET shows temporary password once
        r_once = c_adm.get(loc)
        self.assertEqual(r_once.status_code, 200)
        m = re.search(r'id="once-reset-pw"[^>]*>([^<]+)</code>', r_once.text)
        self.assertIsNotNone(m, "Temporary password box not found in one-time response")
        temp_pw = m.group(1).strip()
        self.assertGreaterEqual(len(temp_pw), 10)
        self.assertNotIn(temp_pw, loc)

        # Second GET on same URL does NOT show temporary password again
        r_twice = c_adm.get(loc)
        self.assertEqual(r_twice.status_code, 200)
        self.assertNotIn(temp_pw, r_twice.text)

        # Student's previous session was immediately revoked
        r_stu_after = c_stu.get("/me", follow_redirects=False)
        self.assertEqual(r_stu_after.status_code, 303)
        self.assertEqual(r_stu_after.headers["location"], "/login")

        # Old password fails; temporary password logs in
        self.assertEqual(
            TestClient(self.app).post("/login", data={"login": "student_w24", "password": "OldStudent123!"}, follow_redirects=False).status_code,
            401,
        )
        c_stu_new = self._login("student_w24", temp_pw)
        self.assertEqual(c_stu_new.get("/me").status_code, 200)

        # Audit log records users.password_reset without leaking temp_pw
        events = [e.model_dump() for e in self.log_port.recent_events()]
        reset_events = [e for e in events if e.get("action") == "users.password_reset"]
        self.assertEqual(len(reset_events), 1)
        self.assertEqual(reset_events[0].get("status"), "ALLOW")
        self.assertEqual(reset_events[0].get("meta", {}).get("target_login"), "student_w24")
        self.assertEqual(reset_events[0].get("meta", {}).get("sessions_revoked"), 1)
        self.assertNotIn(temp_pw, str(events))


if __name__ == "__main__":
    unittest.main()
