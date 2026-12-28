"""Wave 21 tests: Decoupled camp statuses, collapsed forms & validators, counselor perms,
closed social rating & remarks RBAC, encrypted notifier settings UI, and TG/VK interactive bot."""

from __future__ import annotations

import asyncio
import base64
import os
import re
import unittest
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.crypto import PiiCipher, hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter
from src.drivers.notifier_worker import (
    NotifierConfig,
    handle_bot_command,
    process_due_tickets_once,
)


class Wave21Tests(unittest.TestCase):
    """End-to-end verification of all Wave 21 requirements."""

    def setUp(self) -> None:
        """Create an isolated in-memory app with AEAD PiiCipher, admin, curator, counselor, teacher, and student."""
        os.environ.setdefault("PII_MASTER_KEY_V1", base64.b64encode(b"w" * 32).decode("ascii"))
        self.cipher = PiiCipher(base64.b64decode(os.environ["PII_MASTER_KEY_V1"]))
        self.store = InMemoryCoreStore()
        self.app = create_app(
            store=self.store,
            log_port=LogPortEmitter(),
            cookie_secure=False,
            pii_cipher=self.cipher,
        )
        self.client = TestClient(self.app)
        self.admin_uid = self._seed_staff("admin", "admin123", "ADMIN", {"SYSTEM_ADMIN"})
        self.curator_uid = self._seed_staff("curator_w21", "cur123", "CURATOR", {"CAMP_CURATOR"})
        self.counselor_uid = self._seed_staff("vozh_w21", "voz123", "TEAM_LEADER", {"TEAM_LEADER"})
        self.teacher_uid = self._seed_staff("prep_w21", "prp123", "TEACHER", {"TEACHER"})
        self._login("admin", "admin123")
        self.client.post("/admin/settings/sync-builtin-modules", follow_redirects=False)

    def _seed_staff(self, login: str, password: str, role: str, global_roles: set[str]) -> UUID:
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

    def _seed_student(
        self,
        login: str,
        password: str,
        fio: str,
        grade: int = 10,
        phone: str = "+79990001122",
        email: str = "kid@example.ru",
    ) -> tuple[UUID, UUID]:
        gid = uuid4()
        uid = uuid4()
        pii = {"full_name": fio, "phone": phone, "email": email, "school": "Лицей 42"}
        self.store.subjects[gid] = {
            "gid": gid,
            "grade": grade,
            "region": "Москва",
            "status": "ACTIVE",
            "full_name": fio,
            "pii": dict(pii),
        }
        self.store.users[login] = {
            "user_id": uid,
            "login": login,
            "password_hash": hash_password(password),
            "role": "STUDENT",
            "global_roles": {"STUDENT"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": gid,
        }
        return gid, uid

    def _login(self, login: str, password: str) -> None:
        r = self.client.post("/login", data={"login": login, "password": password}, follow_redirects=False)
        self.assertEqual(r.status_code, 303)

    def _create_camp(self, title: str = "Весенние сборы 2027") -> tuple[UUID, UUID, str]:
        self._login("admin", "admin123")
        r = self.client.post(
            "/admin/events/create",
            data={"module_ref": "camp|1.0.0", "title": title, "start_date": "2027-03-10", "end_date": "2027-03-20"},
            follow_redirects=False,
        )
        self.assertEqual(r.status_code, 303)
        ev_id = list(self.store.events.keys())[-1]
        gid, _ = self._seed_student("stud_w21", "stud123", "Петрова Анна Сергеевна")
        asyncio.run(self.store.add_camp_application(ev_id, gid, source="manual"))
        lid = self.store.rev_id_map[(ev_id, gid)]
        # Assign curator, counselor, and teacher to camp
        asyncio.run(self.store.assign_event_role(ev_id, self.curator_uid, "CAMP_CURATOR", {}, self.admin_uid))
        asyncio.run(self.store.assign_event_role(ev_id, self.counselor_uid, "TEAM_LEADER", {}, self.admin_uid))
        asyncio.run(self.store.assign_event_role(ev_id, self.teacher_uid, "TEACHER", {}, self.admin_uid))
        return ev_id, gid, lid

    def test_01_decoupled_statuses_collapsed_me_form_validators_and_counselor_perms(self) -> None:
        """Verify decoupled statuses, dossier questionnaire, collapsed student form, validators, surveys, and counselor perms."""
        ev_id, gid, lid = self._create_camp()

        # 1. Check counselor default permissions
        perms = asyncio.run(self.store.get_camp_permissions(ev_id))
        self.assertEqual(perms["docs_scans"]["COUNSELOR"], "none")
        self.assertEqual(perms["plusnik"]["COUNSELOR"], "view")
        self.assertEqual(perms["summary"]["COUNSELOR"], "view")
        self.assertEqual(perms["schedule"]["COUNSELOR"], "view")
        self.assertEqual(perms["headcount"]["COUNSELOR"], "edit")
        self.assertEqual(perms["forms"]["COUNSELOR"], "edit")

        # 2. Settings tab layout: full-width location input & multi-line notes textarea
        r_set = self.client.get(f"/admin/camps/{ev_id}?tab=settings")
        self.assertEqual(r_set.status_code, 200)
        self.assertIn('name="location"', r_set.text)
        self.assertIn('<textarea name="memo"', r_set.text)

        # 3. Form builder tab: renamed 'Анкеты и опросы', collapsed by default, titled 'Регистрационная анкета'
        r_form = self.client.get(f"/admin/camps/{ev_id}?tab=form")
        self.assertEqual(r_form.status_code, 200)
        self.assertIn("Анкеты и опросы", r_form.text)
        self.assertIn("Регистрационная анкета", r_form.text)
        self.assertNotIn("<details open>", r_form.text)

        # Add a custom question with email validator + a profile-linked question (phone)
        r_add_val = self.client.post(
            f"/admin/camps/{ev_id}/form-config/add-question",
            data={"label": "Почта родителя", "field_type": "text", "validator": "email", "required": "1"},
            headers={"HX-Request": "true"},
        )
        self.assertEqual(r_add_val.status_code, 200)
        self.assertIn("<details open>", r_add_val.text)

        r_add_pf = self.client.post(
            f"/admin/camps/{ev_id}/form-config/add-question",
            data={"profile_key": "phone", "label": "Телефон участника", "required": "1"},
        )
        self.assertEqual(r_add_pf.status_code, 200)

        # Create an additional survey
        r_surv = self.client.post(
            f"/admin/camps/{ev_id}/surveys/create",
            data={"title": "Выбор факультатива", "audience": "all"},
            follow_redirects=False,
        )
        self.assertEqual(r_surv.status_code, 303)
        r_form2 = self.client.get(f"/admin/camps/{ev_id}?tab=form")
        self.assertIn("Выбор факультатива", r_form2.text)
        self.assertIn("Таблица результатов", r_form2.text)

        # 4. Student submits invalid email -> rejected with validation error
        self._login("stud_w21", "stud123")
        r_me = self.client.get(f"/me/camps/{ev_id}")
        self.assertEqual(r_me.status_code, 200)
        self.assertIn("✎", r_me.text)
        email_q = [x for x in re.findall(r'name="(q_[^"]+)"', r_me.text) if "pochta" in x][0]

        r_bad = self.client.post(
            f"/me/camps/{ev_id}/submit",
            data={
                "action": "submit",
                "q_tshirt_size": "M",
                "q_dietary_notes": "без орехов",
                "q_emergency_contact": "+79991234567",
                email_q: "not-an-email",
                "q_phone": "+79998887766",
            },
        )
        self.assertEqual(r_bad.status_code, 200)
        self.assertIn("email", r_bad.text.lower())

        # Valid submission -> updates PII card phone, collapses form with 'Редактировать' button
        r_ok = self.client.post(
            f"/me/camps/{ev_id}/submit",
            data={
                "action": "submit",
                "q_tshirt_size": "M",
                "q_dietary_notes": "без орехов",
                "q_emergency_contact": "+79991234567",
                email_q: "mom@yandex.ru",
                "q_phone": "+79998887766",
            },
        )
        self.assertEqual(r_ok.status_code, 200)
        self.assertIn("Редактировать", r_ok.text)
        self.assertIn('id="me-camp-form-wrap" style="display:none;', r_ok.text)
        prof = asyncio.run(self.store.get_subject_profile_fields(gid, pii_cipher=self.cipher))
        self.assertEqual(prof.get("phone"), "+79998887766")

        # 5. Admin Docs tab: decoupled platform status, NO questionnaire answers, NO CHECKED_IN buttons
        self._login("admin", "admin123")
        r_docs = self.client.get(f"/admin/camps/{ev_id}?tab=docs")
        self.assertEqual(r_docs.status_code, 200)
        self.assertIn("Проверка документов", r_docs.text)
        self.assertNotIn("без орехов", r_docs.text)
        self.assertNotIn("Заехал на базу", r_docs.text)

        # Student dossier shows questionnaire answers
        r_dos = self.client.get(f"/admin/students/gid/{gid}")
        self.assertEqual(r_dos.status_code, 200)
        self.assertIn("Анкеты сборов", r_dos.text)
        self.assertIn("без орехов", r_dos.text)
        self.assertIn("mom@yandex.ru", r_dos.text)

    def test_02_social_rating_and_remarks_strict_rbac(self) -> None:
        """Curator sees numeric score (base 100) & edits +/-; Counselor adds/views remarks ONLY; Student/Teacher get 403."""
        ev_id, gid, lid = self._create_camp()

        # 1. Curator opens tab=social -> sees base score 100, adds -10 and +5
        self._login("curator_w21", "cur123")
        r_soc = self.client.get(f"/admin/camps/{ev_id}?tab=social")
        self.assertEqual(r_soc.status_code, 200)
        self.assertIn("Стартовый рейтинг", r_soc.text)
        self.assertIn("Петрова Анна Сергеевна", r_soc.text)

        r_add1 = self.client.post(
            f"/admin/camps/{ev_id}/social/add",
            data={"local_id": lid, "delta": "-10", "reason": "Опоздание на отбой"},
            follow_redirects=False,
        )
        self.assertEqual(r_add1.status_code, 303)
        r_add2 = self.client.post(
            f"/admin/camps/{ev_id}/social/add",
            data={"local_id": lid, "delta": "5", "reason": "Помощь с телескопом"},
            follow_redirects=False,
        )
        self.assertEqual(r_add2.status_code, 303)

        r_soc2 = self.client.get(f"/admin/camps/{ev_id}?tab=social")
        self.assertIn(">95<", r_soc2.text)
        self.assertIn("Опоздание на отбой", r_soc2.text)
        self.assertIn("Помощь с телескопом", r_soc2.text)

        # Cancel the -10 entry -> score becomes 105
        entries = asyncio.run(self.store.list_camp_social_entries(ev_id))
        neg_entry = [e for e in entries if e["delta"] == -10][0]
        r_can = self.client.post(
            f"/admin/camps/{ev_id}/social/cancel",
            data={"entry_id": neg_entry["entry_id"], "cancelled": "1"},
            follow_redirects=False,
        )
        self.assertEqual(r_can.status_code, 303)
        r_soc3 = self.client.get(f"/admin/camps/{ev_id}?tab=social")
        self.assertIn(">105<", r_soc3.text)

        # 2. Counselor (Вожатый) opens tab=social -> sees remarks ONLY, NO numeric score / База: 100
        self._login("vozh_w21", "voz123")
        r_v = self.client.get(f"/admin/camps/{ev_id}?tab=social")
        self.assertEqual(r_v.status_code, 200)
        self.assertIn("Замечания по участникам", r_v.text)
        self.assertNotIn("Стартовый рейтинг", r_v.text)
        self.assertNotIn("105", r_v.text)
        self.assertIn("Помощь с телескопом", r_v.text)

        # Counselor tries to pass delta=-20 -> forced to delta=0
        r_v_add = self.client.post(
            f"/admin/camps/{ev_id}/social/add",
            data={"local_id": lid, "delta": "-20", "reason": "Не убрала комнату"},
            follow_redirects=False,
        )
        self.assertEqual(r_v_add.status_code, 303)
        entries_after = asyncio.run(self.store.list_camp_social_entries(ev_id))
        vozh_entry = [e for e in entries_after if e["reason"] == "Не убрала комнату"][0]
        self.assertEqual(vozh_entry["delta"], 0)

        # Counselor gets 403 on cancel and set-delta
        r_v_can = self.client.post(
            f"/admin/camps/{ev_id}/social/cancel",
            data={"entry_id": vozh_entry["entry_id"], "cancelled": "1"},
        )
        self.assertEqual(r_v_can.status_code, 403)
        r_v_set = self.client.post(
            f"/admin/camps/{ev_id}/social/set-delta",
            data={"entry_id": vozh_entry["entry_id"], "delta": "-5"},
        )
        self.assertEqual(r_v_set.status_code, 403)

        # 3. Teacher gets 403 on tab=social
        self._login("prep_w21", "prp123")
        self.assertEqual(self.client.get(f"/admin/camps/{ev_id}?tab=social").status_code, 403)

        # 4. Student gets 403 on tab=social and NEVER sees social rating/remarks in /me/camps/{id}
        self._login("stud_w21", "stud123")
        self.assertEqual(self.client.get(f"/admin/camps/{ev_id}?tab=social").status_code, 403)
        r_me = self.client.get(f"/me/camps/{ev_id}")
        self.assertEqual(r_me.status_code, 200)
        self.assertNotIn("Соцрейтинг", r_me.text)
        self.assertNotIn("Опоздание на отбой", r_me.text)
        self.assertNotIn("Не убрала комнату", r_me.text)

    def test_03_notifier_settings_encryption_student_binding_bots_and_worker(self) -> None:
        """Verify AES-256-GCM secret storage in Settings UI, dry-run test, TG/VK binding & commands, and worker queue."""
        ev_id, gid, lid = self._create_camp()

        # 1. Admin saves Telegram, VK, and Yandex SMTP credentials in /admin/settings
        self._login("admin", "admin123")
        tg_secret = "777888999:AAH_super_secret_tg_token_1234"
        vk_secret = "vk1.a.super_secret_vk_community_token_9876"
        smtp_secret = "yandex_app_pass_secret_5555"

        r_save = self.client.post(
            "/admin/settings/notifier",
            data={
                "dry_run": "1",
                "channel_priority": "TG,VK,EMAIL",
                "portal_base_url": "https://cms.v.maxiark.ru",
                "tg_enabled": "1",
                "tg_bot_username": "@cmsastro_bot",
                "tg_bot_token": tg_secret,
                "vk_enabled": "1",
                "vk_group_id": "222333444",
                "vk_group_token": vk_secret,
                "smtp_enabled": "1",
                "smtp_host": "smtp.yandex.ru",
                "smtp_port": "465",
                "smtp_user": "robot@yandex.ru",
                "smtp_from": "robot@yandex.ru",
                "smtp_password": smtp_secret,
            },
            follow_redirects=False,
        )
        self.assertEqual(r_save.status_code, 303)

        # Verify secrets are encrypted in DB (never plaintext) and decrypt cleanly via NotifierConfig.from_db_settings
        site = asyncio.run(self.store.get_site_settings())
        ns = site["notifier_settings"]
        raw_dump = str(ns)
        self.assertNotIn(tg_secret, raw_dump)
        self.assertNotIn(vk_secret, raw_dump)
        self.assertNotIn(smtp_secret, raw_dump)
        self.assertTrue(ns["tg_bot_token_enc"].startswith("enc:v1:"))

        cfg = NotifierConfig.from_db_settings(ns, self.cipher, fallback_env=False)
        self.assertEqual(cfg.telegram_bot_token, tg_secret)
        self.assertEqual(cfg.vk_group_token, vk_secret)
        self.assertEqual(cfg.smtp_password, smtp_secret)
        self.assertEqual(cfg.channel_priority, ("TG", "VK", "EMAIL"))

        # Settings HTML never leaks raw secrets, shows masked hints
        r_page = self.client.get("/admin/settings?tab=notifier")
        self.assertEqual(r_page.status_code, 200)
        self.assertNotIn(tg_secret, r_page.text)
        self.assertNotIn(vk_secret, r_page.text)
        self.assertNotIn(smtp_secret, r_page.text)
        self.assertIn("1234", r_page.text)

        # Blank submission preserves existing secrets; clear_vk_token clears only VK
        self.client.post(
            "/admin/settings/notifier",
            data={
                "dry_run": "1",
                "channel_priority": "TG,VK,EMAIL",
                "tg_enabled": "1",
                "tg_bot_username": "cmsastro_bot",
                "tg_bot_token": "",
                "vk_enabled": "1",
                "vk_group_id": "222333444",
                "clear_vk_token": "1",
                "smtp_enabled": "1",
                "smtp_host": "smtp.yandex.ru",
                "smtp_port": "465",
                "smtp_user": "robot@yandex.ru",
            },
            follow_redirects=False,
        )
        ns2 = asyncio.run(self.store.get_site_settings())["notifier_settings"]
        cfg2 = NotifierConfig.from_db_settings(ns2, self.cipher, fallback_env=False)
        self.assertEqual(cfg2.telegram_bot_token, tg_secret)
        self.assertEqual(cfg2.vk_group_token, "")

        # Dry-run test send from Settings UI
        r_test = self.client.post(
            "/admin/settings/notifier/test",
            data={"channel": "TG", "target": "555111222"},
            follow_redirects=False,
        )
        self.assertEqual(r_test.status_code, 303)
        self.assertIn("Dry-Run", r_test.headers["location"])

        # 2. Student generates TG & VK bind tokens in /me
        self._login("stud_w21", "stud123")
        r_me = self.client.get("/me")
        self.assertEqual(r_me.status_code, 200)
        self.assertIn("Уведомления и боты", r_me.text)

        r_bt_tg = self.client.post("/me/messenger/bind-token", data={"channel": "TG"}, follow_redirects=False)
        self.assertEqual(r_bt_tg.status_code, 200)
        self.assertIn("t.me/cmsastro_bot?start=", r_bt_tg.text)
        r_bt_vk = self.client.post("/me/messenger/bind-token", data={"channel": "VK"}, follow_redirects=False)
        self.assertEqual(r_bt_vk.status_code, 200)
        self.assertIn("ПРИВЯЗАТЬ", r_bt_vk.text)

        bind_tokens = asyncio.run(self.store.get_site_settings())["messenger_bind_tokens"]
        tg_tok = [k for k, v in bind_tokens.items() if v["channel"] == "TG"][0]
        vk_tok = [k for k, v in bind_tokens.items() if v["channel"] == "VK"][0]

        # 3. Interactive TG bot: /start <token> binds chat_id, /status & /schedule respond
        reply_bind = asyncio.run(
            handle_bot_command(self.store, self.cipher, "TG", "90012345", f"/start {tg_tok}")
        )
        self.assertIn("привязан", reply_bind.lower())
        reply_status = asyncio.run(handle_bot_command(self.store, self.cipher, "TG", "90012345", "/status"))
        self.assertIn("Весенние сборы 2027", reply_status)
        reply_sched = asyncio.run(handle_bot_command(self.store, self.cipher, "TG", "90012345", "/schedule"))
        self.assertTrue(len(reply_sched) > 10)

        # Interactive VK bot: ПРИВЯЗАТЬ <CODE> binds vk_user_id
        reply_vk = asyncio.run(
            handle_bot_command(self.store, self.cipher, "VK", "77744411", f"ПРИВЯЗАТЬ {vk_tok}")
        )
        self.assertIn("привязан", reply_vk.lower())
        contacts = asyncio.run(self.store.get_subject_contacts(gid, self.cipher))
        self.assertEqual(contacts["TG"], "90012345")
        self.assertEqual(contacts["VK"], "77744411")

        # 4. Queue worker dispatches pending ticket (dry-run) and marks SENT
        asyncio.run(
            self.store.enqueue_delivery_ticket(
                gid=gid,
                event_id=ev_id,
                template_id="camp_invite",
                flat_vars={"event_title": "Весенние сборы 2027", "portal_url": "https://cms.v.maxiark.ru/me", "deadline_text": "до 1 марта"},
                idempotency_key=f"w21_test:{ev_id}:{gid}",
            )
        )
        sent_count = asyncio.run(process_due_tickets_once(self.store, self.cipher))
        self.assertEqual(sent_count, 1)
        stats = asyncio.run(self.store.get_delivery_ticket_stats())
        self.assertEqual(stats["SENT"], 1)
        self.assertEqual(stats["PENDING"], 0)


if __name__ == "__main__":
    unittest.main()
