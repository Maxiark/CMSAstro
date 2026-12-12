"""Wave 6 tests: Site Settings, External Nav Apps, Invites & User Lifecycle, Parent Link, and External SSO."""

from __future__ import annotations

import unittest
from uuid import uuid4

from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.crypto import hash_api_key, hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter


class TestWave6SettingsInvitesAndExternalSso(unittest.TestCase):
    """Verify Wave 6 admin settings, invite registration, user lifecycle, and Layer-3 SSO."""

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
        self.mod_key = "mod_appeals_secret_key"
        self.event_id = uuid4()
        self.store.modules["appeals_portal"] = (
            "1.0.0",
            {
                "module_id": "appeals_portal",
                "version": "1.0.0",
                "display_name": "Апелляции",
                "cohort_read": {"allowed_filters": ["core.grade"], "returned_fields": ["core.grade"]},
                "facts_write": {"metrics": []},
            },
            hash_api_key(self.mod_key),
        )
        self.store.events[self.event_id] = {
            "event_id": self.event_id,
            "module_id": "appeals_portal",
            "title": "Осенние сборы — Апелляции",
            "status": "OPEN",
            "audit_level": "PROTOCOL",
            "frozen_at": None,
        }
        self.app = create_app(store=self.store, log_port=self.emitter, start_tcp_log_port=False, cookie_secure=False)
        self.client = TestClient(self.app)

    def _login(self, login: str, password: str) -> None:
        r = self.client.post("/login", data={"login": login, "password": password}, follow_redirects=False)
        self.assertEqual(r.status_code, 303)

    def test_site_settings_and_external_nav_apps_role_filtering(self) -> None:
        self._login("admin", "AdminPass123!")
        r = self.client.post(
            "/admin/settings",
            data={
                "site_title": "Астросборы 2026",
                "site_subtitle": "Олимпиадный контингент",
                "support_contact": "@astro_help",
                "registration_mode": "invite_only",
                "announcement_banner": "Регистрация открыта до пятницы",
            },
            follow_redirects=True,
        )
        self.assertEqual(r.status_code, 200)
        self.assertIn("Астросборы 2026", r.text)
        self.assertIn("Регистрация открыта до пятницы", r.text)
        self.assertIn("@astro_help", r.text)

        # Add an external service visible only to JURY (and ADMIN)
        r_add = self.client.post(
            "/admin/settings/apps/add",
            data={
                "app_id": "appeals_portal",
                "title": "Апелляции",
                "url": "https://app.v.maxiark.ru",
                "required_roles": "JURY,JURY_CHAIR",
                "open_in_new_tab": "1",
            },
            follow_redirects=True,
        )
        self.assertEqual(r_add.status_code, 200)
        self.assertIn("Апелляции ↗", r_add.text)

        # Reject javascript: URL
        r_bad = self.client.post(
            "/admin/settings/apps/add",
            data={"app_id": "xss", "title": "Bad", "url": "javascript:alert(1)"},
            follow_redirects=False,
        )
        self.assertEqual(r_bad.status_code, 400)

    def test_invite_lifecycle_approval_block_and_clean_delete(self) -> None:
        # Closed mode blocks registration
        r_closed = self.client.post("/register", data={"login": "vasya", "password": "Password1!"})
        self.assertEqual(r_closed.status_code, 400)
        self.assertIn("закрыта", r_closed.text)

        # Admin switches to invite_only and creates a 1-use invite requiring approval
        self._login("admin", "AdminPass123!")
        self.client.post(
            "/admin/settings",
            data={"site_title": "CMSAstro", "registration_mode": "invite_only"},
        )
        self.client.post(
            "/admin/invites/create",
            data={
                "label": "Жюри теста",
                "preset_global_role": "JURY",
                "preset_event_id": str(self.event_id),
                "max_uses": "1",
                "expires_hours": "24",
                "requires_approval": "1",
            },
        )
        inv_code = next(iter(self.store.invites.keys()))

        # Register via invite -> PENDING (cannot log in yet)
        r_reg = self.client.post(
            "/register",
            data={"login": "jury_1", "password": "Password1!", "grade": "11", "invite_code": inv_code},
        )
        self.assertEqual(r_reg.status_code, 201)
        self.assertIn("одобрения администратором", r_reg.text)

        # Second use of max_uses=1 invite must fail
        r_reg2 = self.client.post(
            "/register",
            data={"login": "jury_2", "password": "Password1!", "invite_code": inv_code},
        )
        self.assertEqual(r_reg2.status_code, 400)
        self.assertIn("Лимит регистраций", r_reg2.text)

        # PENDING user cannot log in
        guest = TestClient(self.app)
        r_fail_login = guest.post("/login", data={"login": "jury_1", "password": "Password1!"}, follow_redirects=False)
        self.assertEqual(r_fail_login.status_code, 401)

        # Admin approves user -> can log in
        jury_uid = self.store.users["jury_1"]["user_id"]
        self.client.post(f"/admin/users/{jury_uid}/status", data={"status_val": "ACTIVE"})
        r_ok_login = guest.post("/login", data={"login": "jury_1", "password": "Password1!"}, follow_redirects=False)
        self.assertEqual(r_ok_login.status_code, 303)

        # Admin blocks user -> active session immediately invalidated
        self.client.post(f"/admin/users/{jury_uid}/status", data={"status_val": "BLOCKED"})
        r_kicked = guest.get("/me", follow_redirects=False)
        self.assertEqual(r_kicked.status_code, 303)
        self.assertEqual(r_kicked.headers["location"], "/login")

        # Clean user with zero facts can be deleted
        r_del = self.client.post(f"/admin/users/{jury_uid}/delete", follow_redirects=False)
        self.assertEqual(r_del.status_code, 303)
        self.assertNotIn("jury_1", self.store.users)

    def test_parent_invite_from_student_cabinet_links_subject_relation(self) -> None:
        self.store.site_settings["registration_mode"] = "open"
        # Register student
        r_stu = self.client.post("/register", data={"login": "student1", "password": "Password1!", "grade": "9"})
        self.assertEqual(r_stu.status_code, 201)
        self._login("student1", "Password1!")

        # Student mints parent invite
        r_pinv = self.client.post("/me/parent-invite")
        self.assertEqual(r_pinv.status_code, 200)
        self.assertIn("/register?invite=inv_", r_pinv.text)
        code = [c for c in self.store.invites if self.store.invites[c]["link_relation_type"] == "PARENT_OF"][0]

        # Parent registers using student's invite
        parent_client = TestClient(self.app)
        r_par = parent_client.post(
            "/register",
            data={"login": "parent1", "password": "Password1!", "invite_code": code},
        )
        self.assertEqual(r_par.status_code, 201)
        self.assertEqual(len(self.store.subject_relations), 1)
        rel = self.store.subject_relations[0]
        self.assertEqual(rel["relation_type"], "PARENT_OF")
        self.assertEqual(rel["to_gid"], self.store.users["student1"]["subject_gid"])

    def test_external_service_introspect_and_single_use_sso_ticket(self) -> None:
        self.store.site_settings["registration_mode"] = "open"
        self.client.post("/register", data={"login": "ivan_10", "password": "Password1!", "grade": "10"})
        stu_gid = self.store.users["ivan_10"]["subject_gid"]
        stu_uid = self.store.users["ivan_10"]["user_id"]
        # Bind student to appeals event
        self.store.rev_id_map[(self.event_id, stu_gid)] = "loc_abc123"
        self.store.id_map[(self.event_id, "loc_abc123")] = stu_gid
        self.store.event_roles.append(
            {"event_id": self.event_id, "user_id": stu_uid, "role_code": "PARTICIPANT", "scope": {}}
        )

        # Student logs in -> get session cookie
        self._login("ivan_10", "Password1!")
        session_cookie = self.client.cookies.get("olympiad_session")
        self.assertIsNotNone(session_cookie)

        # Pattern A: External service calls /core/auth/introspect
        r_intro = self.client.post(
            "/core/auth/introspect",
            headers={"X-Module-Id": "appeals_portal", "X-Module-Key": self.mod_key},
            json={"session_cookie": session_cookie, "event_id": str(self.event_id)},
        )
        self.assertEqual(r_intro.status_code, 200)
        body = r_intro.json()
        self.assertTrue(body["active"])
        self.assertEqual(body["local_id"], "loc_abc123")
        self.assertEqual(body["event_roles"], ["PARTICIPANT"])
        self.assertNotIn(str(stu_gid), r_intro.text)  # gid MUST NEVER leak

        # Pattern B: Cross-domain single-use SSO ticket + exchange
        r_tkt = self.client.post("/core/auth/sso-ticket", json={"module_id": "appeals_portal"})
        self.assertEqual(r_tkt.status_code, 200)
        ticket = r_tkt.json()["ticket"]

        r_ex1 = self.client.post(
            "/core/auth/exchange",
            headers={"X-Module-Id": "appeals_portal", "X-Module-Key": self.mod_key},
            json={"ticket": ticket, "event_id": str(self.event_id)},
        )
        self.assertEqual(r_ex1.status_code, 200)
        self.assertTrue(r_ex1.json()["active"])
        self.assertEqual(r_ex1.json()["local_id"], "loc_abc123")

        # Replay of same ticket must return active=False
        r_ex2 = self.client.post(
            "/core/auth/exchange",
            headers={"X-Module-Id": "appeals_portal", "X-Module-Key": self.mod_key},
            json={"ticket": ticket, "event_id": str(self.event_id)},
        )
        self.assertEqual(r_ex2.status_code, 200)
        self.assertFalse(r_ex2.json()["active"])


if __name__ == "__main__":
    unittest.main()
