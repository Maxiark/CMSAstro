"""Tests for strict RBAC separation between SYSTEM_ADMIN (sysadmin) and SITE_ADMIN (events & contingent admin)."""
from __future__ import annotations

import unittest
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.crypto import PiiCipher, hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter


class RoleSplitTests(unittest.TestCase):
    """Verify SITE_ADMIN can manage events/contingent while sysadmin settings/bots remain SYSTEM_ADMIN-only."""

    def setUp(self) -> None:
        """Create an isolated in-memory app with SYSTEM_ADMIN, SITE_ADMIN, and a regular STUDENT."""
        self.store = InMemoryCoreStore()
        self.cipher = PiiCipher(b"S" * 32)
        self.app = create_app(
            store=self.store,
            log_port=LogPortEmitter(),
            cookie_secure=False,
            pii_cipher=self.cipher,
        )
        self.client = TestClient(self.app)
        self.sys_uid = self._seed_user("sys_root", "sys12345", "ADMIN", {"SYSTEM_ADMIN"})
        self.site_uid = self._seed_user("site_mgr", "site12345", "USER", {"SITE_ADMIN"})
        self.stud_uid = self._seed_user("stud_r1", "stud12345", "USER", {"STUDENT"})

    def _seed_user(self, login: str, password: str, role: str, global_roles: set[str]) -> UUID:
        """Insert a user directly into InMemoryCoreStore for RBAC testing."""
        uid = uuid4()
        self.store.users[login] = {
            "user_id": uid,
            "login": login,
            "password_hash": hash_password(password),
            "role": role,
            "global_roles": set(global_roles),
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": None,
        }
        return uid

    def _login(self, login: str, password: str) -> None:
        """Authenticate TestClient session as the given user."""
        self.client.cookies.clear()
        resp = self.client.post("/login", data={"login": login, "password": password}, follow_redirects=False)
        self.assertEqual(resp.status_code, 303, f"Login failed for {login}: {resp.status_code}")

    def test_site_admin_can_manage_events_and_contingent_but_blocked_from_sysadmin(self) -> None:
        """SITE_ADMIN manages events/users/invites, gets 403 on /admin/settings, bots, /help/sysadmin, and escalation."""
        # 1. SYSTEM_ADMIN syncs built-in modules first and sees /admin/settings
        self._login("sys_root", "sys12345")
        r_sync = self.client.post("/admin/settings/sync-builtin-modules", follow_redirects=False)
        self.assertEqual(r_sync.status_code, 303)
        r_sys_set = self.client.get("/admin/settings")
        self.assertEqual(r_sys_set.status_code, 200)
        self.assertIn('href="/admin/settings"', r_sys_set.text)
        r_sys_help = self.client.get("/help/sysadmin")
        self.assertEqual(r_sys_help.status_code, 200)

        # 2. Switch to SITE_ADMIN
        self._login("site_mgr", "site12345")

        # Allowed: /admin, /admin/users, /admin/import, creating events, creating non-sysadmin invites
        r_adm = self.client.get("/admin")
        self.assertEqual(r_adm.status_code, 200)
        self.assertIn('href="/admin/users"', r_adm.text)
        self.assertNotIn('href="/admin/settings"', r_adm.text)

        r_ev = self.client.post(
            "/admin/events/create",
            data={"module_ref": "camp|1.0.0", "title": "Летние сборы SITE_ADMIN", "dates": "2027-07-01 — 2027-07-10"},
            follow_redirects=False,
        )
        self.assertEqual(r_ev.status_code, 303)
        r_adm2 = self.client.get("/admin")
        self.assertIn("Летние сборы SITE_ADMIN", r_adm2.text)

        r_users = self.client.get("/admin/users")
        self.assertEqual(r_users.status_code, 200)
        self.assertNotIn('<option value="SYSTEM_ADMIN">', r_users.text)

        r_inv_ok = self.client.post(
            "/admin/invites/create",
            data={"label": "Вожатые", "preset_global_role": "TEAM_LEADER"},
            follow_redirects=False,
        )
        self.assertEqual(r_inv_ok.status_code, 303)

        r_role_ok = self.client.post(
            f"/admin/users/{self.stud_uid}/role",
            data={"role_code": "TEAM_LEADER", "action": "add"},
            follow_redirects=False,
        )
        self.assertEqual(r_role_ok.status_code, 303)

        r_imp = self.client.get("/admin/import")
        self.assertEqual(r_imp.status_code, 200)

        r_help = self.client.get("/help")
        self.assertEqual(r_help.status_code, 200)
        self.assertNotIn("/help/sysadmin", r_help.text)

        # Blocked (403): all sysadmin settings, notifier/bots, modules, promote-year, /help/sysadmin
        for url in ("/admin/settings", "/help/sysadmin"):
            r = self.client.get(url, follow_redirects=False)
            self.assertEqual(r.status_code, 403, f"Expected 403 for GET {url}, got {r.status_code}")

        r_post_set = self.client.post("/admin/settings", data={"site_title": "Hacked"}, follow_redirects=False)
        self.assertEqual(r_post_set.status_code, 403)

        r_post_not = self.client.post(
            "/admin/settings/notifier",
            data={"tg_enabled": "1", "telegram_bot_token": "evil:token"},
            follow_redirects=False,
        )
        self.assertEqual(r_post_not.status_code, 403)

        r_post_test = self.client.post(
            "/admin/settings/notifier/test",
            data={"channel": "TG", "target": "12345"},
            follow_redirects=False,
        )
        self.assertEqual(r_post_test.status_code, 403)

        r_post_sync = self.client.post("/admin/settings/sync-builtin-modules", follow_redirects=False)
        self.assertEqual(r_post_sync.status_code, 403)

        r_post_prom = self.client.post(
            "/admin/settings/promote-year",
            data={"confirm_text": "PROMOTE"},
            follow_redirects=False,
        )
        self.assertEqual(r_post_prom.status_code, 403)

        # Blocked (403): privilege escalation & tampering with SYSTEM_ADMIN account
        r_esc_role = self.client.post(
            f"/admin/users/{self.site_uid}/role",
            data={"role_code": "SYSTEM_ADMIN", "action": "add"},
            follow_redirects=False,
        )
        self.assertEqual(r_esc_role.status_code, 403)

        r_esc_rm = self.client.post(
            f"/admin/users/{self.sys_uid}/role",
            data={"role_code": "SYSTEM_ADMIN", "action": "remove"},
            follow_redirects=False,
        )
        self.assertEqual(r_esc_rm.status_code, 403)

        r_esc_inv = self.client.post(
            "/admin/invites/create",
            data={"label": "Root invite", "preset_global_role": "SYSTEM_ADMIN"},
            follow_redirects=False,
        )
        self.assertEqual(r_esc_inv.status_code, 403)

        r_blk_sys = self.client.post(
            f"/admin/users/{self.sys_uid}/status",
            data={"status_val": "BLOCKED"},
            follow_redirects=False,
        )
        self.assertEqual(r_blk_sys.status_code, 403)

        r_del_sys = self.client.post(
            f"/admin/users/{self.sys_uid}/delete",
            follow_redirects=False,
        )
        self.assertEqual(r_del_sys.status_code, 403)


if __name__ == "__main__":
    unittest.main()
