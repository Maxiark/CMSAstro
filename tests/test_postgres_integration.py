"""Real PostgreSQL 16 integration tests for PostgresCoreStore and all SQL migrations.

Automatically runs in GitHub Actions CI when TEST_DATABASE_URL is set,
and skips cleanly during offline unit test runs without Postgres.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import unittest
from pathlib import Path
from uuid import uuid4

import yaml

from src.core.crypto import PiiCipher, hash_api_key
from src.core.db import PostgresCoreStore
from src.core.importer import parse_student_roster_rows, parse_tabular_bytes

TEST_DB_URL = os.environ.get("TEST_DATABASE_URL", "").strip()
REPO_ROOT = Path(__file__).resolve().parent.parent


@unittest.skipUnless(TEST_DB_URL, "TEST_DATABASE_URL is not set; skipping live PostgreSQL integration tests")
class TestPostgresIntegration(unittest.TestCase):
    """End-to-end verification of PostgresCoreStore against real PostgreSQL 16 schema."""

    def test_full_postgres_lifecycle_modules_invites_roster_and_camp_ops(self) -> None:
        asyncio.run(self._run_lifecycle())

    async def _run_lifecycle(self) -> None:
        store = PostgresCoreStore(TEST_DB_URL, session_ttl_hours=24)
        await store.connect()
        cipher = PiiCipher(os.urandom(32), key_version=1)
        try:
            # 1. Register built-in modules (probnik_autumn_2026 & camp)
            for mf in sorted((REPO_ROOT / "src" / "modules").glob("*/manifest.yaml")):
                manifest = yaml.safe_load(mf.read_text(encoding="utf-8"))
                await store.register_module(manifest, hash_api_key("mod_" + secrets.token_urlsafe(16)))
            mods = {m["module_id"] for m in await store.list_modules()}
            self.assertIn("camp", mods)
            self.assertIn("probnik_autumn_2026", mods)

            # 2. Invite-based registration (verifies core.users.role & core.user_global_roles CHECK)
            await store.update_site_settings({"registration_mode": "invite_only"})
            inv = await store.create_invite(
                label="CI Test Invite",
                preset_global_role="STUDENT",
                preset_event_id=None,
                preset_event_role=None,
                max_uses=2,
                requires_approval=False,
                expires_hours=24,
                created_by=None,
            )
            reg_login = f"ci_stu_{secrets.token_hex(4)}"
            reg_res = await store.register_user(
                login=reg_login,
                password="StrongPassword1!",
                grade=10,
                region="Москва",
                invite_code=inv["code"],
            )
            self.assertTrue(reg_res["ok"], f"register_user failed: {reg_res}")

            # 3. Bulk student roster import from examples/sample_students_roster.csv
            sample_csv = REPO_ROOT / "examples" / "sample_students_roster.csv"
            self.assertTrue(sample_csv.exists())
            _headers, rows = parse_tabular_bytes(sample_csv.name, sample_csv.read_bytes())
            specs, rej = parse_student_roster_rows(rows[:5])
            self.assertEqual(len(rej), 0)
            imported = await store.bulk_import_students(specs, default_role="STUDENT", pii_cipher=cipher)
            self.assertEqual(len(imported), 5)
            # Re-import updates cleanly without duplicate errors
            imported2 = await store.bulk_import_students(specs, default_role="STUDENT", pii_cipher=cipher)
            self.assertTrue(all(r["status"] == "UPDATED" for r in imported2))

            # 4. Create probnik & camp events, write facts, auto-select by rating
            probnik_ev = await store.create_event("probnik_autumn_2026", "1.0.0", f"CI Probnik {uuid4().hex[:6]}", {})
            camp_ev = await store.create_event("camp", "1.0.0", f"CI Camp {uuid4().hex[:6]}", {})

            subjects = await store.list_subjects_for_import()
            first_sub = next(s for s in subjects if s["login"] == imported[0]["login"])
            wrote = await store.write_fact(
                gid=first_sub["gid"],
                event_id=probnik_ev["event_id"],
                field_key="mod.probnik_autumn_2026.score",
                value=72.5,
                idempotency_key=f"ci-fact-{uuid4().hex}",
                created_by="test:ci",
            )
            self.assertTrue(wrote)

            selected_cnt = await store.select_camp_by_rating(
                camp_ev["event_id"], "mod.probnik_autumn_2026.score", 50.0, None
            )
            self.assertGreaterEqual(selected_cnt, 1)

            apps = await store.list_camp_applications(camp_ev["event_id"])
            self.assertGreaterEqual(len(apps), 1)
            lid = apps[0]["local_id"]

            # 5. Camp operational statuses (CHECKED_IN, DEPARTED) & internal tour scores
            st_in = await store.set_camp_operational_status(camp_ev["event_id"], lid, "CHECKED_IN")
            self.assertIsNotNone(st_in)
            self.assertEqual(st_in["status"], "CHECKED_IN")

            rec1 = await store.record_camp_score(camp_ev["event_id"], lid, "tour_1", 21.5, actor_user_id=None)
            rec2 = await store.record_camp_score(camp_ev["event_id"], lid, "tour_2", 18.0, actor_user_id=None)
            self.assertIsNotNone(rec1)
            self.assertIsNotNone(rec2)

            scores = await store.list_camp_scores(camp_ev["event_id"])
            self.assertEqual(scores[lid]["total"], 39.5)

            st_dep = await store.set_camp_operational_status(
                camp_ev["event_id"], lid, "DEPARTED", "Уехал по заявлению родителей"
            )
            self.assertIsNotNone(st_dep)
            self.assertEqual(st_dep["status"], "DEPARTED")

            # 6. Event staff assignment & removal
            users = await store.list_users_admin()
            staff_uid = users[0]["user_id"]
            await store.assign_event_role(camp_ev["event_id"], staff_uid, "TEAM_LEADER", {}, staff_uid)
            staff_list = await store.list_event_staff(camp_ev["event_id"])
            self.assertTrue(any(s["user_id"] == staff_uid and s["role_code"] == "TEAM_LEADER" for s in staff_list))
            removed = await store.remove_event_role(camp_ev["event_id"], staff_uid, "TEAM_LEADER")
            self.assertTrue(removed)
        finally:
            await store.close()


if __name__ == "__main__":
    unittest.main()
