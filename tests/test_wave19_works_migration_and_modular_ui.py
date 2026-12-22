"""Wave 19 tests: works module rename, idempotent DB auto-migration, modular monolith UI routers, and Dockerfile mirror."""

from __future__ import annotations

import asyncio
from pathlib import Path
import unittest
from uuid import uuid4

from fastapi.testclient import TestClient

from src.core.app import create_app, sync_builtin_modules
from src.core.crypto import hash_api_key, hash_password
from src.core.db import FieldCatalogItem, InMemoryCoreStore

REPO_ROOT = Path(__file__).resolve().parents[1]


class Wave19WorksMigrationAndModularUiTests(unittest.TestCase):
    """Verify Wave 19 works rename, automatic DB migration, modular UI split, and Dockerfile mirror."""

    def test_01_auto_migration_probnik_autumn_2026_to_works_idempotent(self) -> None:
        """sync_builtin_modules automatically and idempotently migrates probnik_autumn_2026 -> works."""
        store = InMemoryCoreStore()

        # Seed legacy probnik_autumn_2026 state
        legacy_manifest = {
            "module_id": "probnik_autumn_2026",
            "version": "1.0.0",
            "display_name": "Осенний пробник 2026",
            "fields": [
                {
                    "field_key": "mod.probnik_autumn_2026.score",
                    "data_type": "NUMBER",
                    "visibility": "public_to_modules",
                    "description": "Legacy score",
                }
            ],
        }
        store.modules["probnik_autumn_2026"] = ("1.0.0", legacy_manifest, hash_api_key("legacy_k"))
        store.field_registry["mod.probnik_autumn_2026.score"] = FieldCatalogItem(
            field_key="mod.probnik_autumn_2026.score",
            namespace="MODULE",
            owner_module="probnik_autumn_2026",
            data_type="NUMBER",
            visibility="public_to_modules",
            description="Legacy score",
        )
        work_ev_id = uuid4()
        store.events[work_ev_id] = {
            "event_id": work_ev_id,
            "module_id": "probnik_autumn_2026",
            "module_version": "1.0.0",
            "title": "Пробник старый",
            "status": "ACTIVE",
            "frozen": False,
            "config_json": {"metric_key": "mod.probnik_autumn_2026.score"},
        }
        rating_ev_id = uuid4()
        store.events[rating_ev_id] = {
            "event_id": rating_ev_id,
            "module_id": "rating",
            "module_version": "1.0.0",
            "title": "Общий рейтинг",
            "status": "ACTIVE",
            "frozen": False,
            "config_json": {
                "formula": [{"field_key": "mod.probnik_autumn_2026.score", "weight": 1.0}]
            },
        }
        gid = uuid4()
        store.facts.append(
            {
                "fact_id": uuid4(),
                "gid": gid,
                "event_id": work_ev_id,
                "field_key": "mod.probnik_autumn_2026.score",
                "value": 85.0,
            }
        )
        store.site_settings["module_names"] = {"probnik_autumn_2026": "Мои работы"}

        asyncio.run(sync_builtin_modules(store))

        # Verify migration results
        self.assertNotIn("probnik_autumn_2026", store.modules)
        self.assertIn("works", store.modules)
        self.assertEqual(store.events[work_ev_id]["module_id"], "works")
        self.assertEqual(store.events[work_ev_id]["config_json"]["metric_key"], "mod.works.score")
        self.assertEqual(
            store.events[rating_ev_id]["config_json"]["formula"][0]["field_key"],
            "mod.works.score",
        )
        self.assertEqual(store.facts[0]["field_key"], "mod.works.score")
        self.assertNotIn("mod.probnik_autumn_2026.score", store.field_registry)
        self.assertIn("mod.works.score", store.field_registry)
        self.assertEqual(store.site_settings["module_names"].get("works"), "Мои работы")
        self.assertNotIn("probnik_autumn_2026", store.site_settings["module_names"])

        # Second call is a no-op (idempotent)
        stats_second = asyncio.run(store.migrate_module_id("probnik_autumn_2026", "works"))
        self.assertEqual(stats_second, {"events": 0, "fields": 0, "facts": 0, "configs": 0, "modules_removed": 0})

    def test_02_modular_monolith_ui_routers_and_works_directory(self) -> None:
        """Modular UI routers (works, camp, rating) and src/modules/works/ are wired and serve 200 OK."""
        self.assertTrue((REPO_ROOT / "src/modules/works/manifest.yaml").exists())
        self.assertFalse((REPO_ROOT / "src/modules/probnik").exists())
        self.assertTrue((REPO_ROOT / "src/ui/shared.py").exists())
        self.assertTrue((REPO_ROOT / "src/modules/works/router.py").exists())
        self.assertTrue((REPO_ROOT / "src/modules/camp/router.py").exists())
        self.assertTrue((REPO_ROOT / "src/modules/camp/schedule.py").exists())
        self.assertTrue((REPO_ROOT / "src/modules/rating/router.py").exists())

        from src.modules.camp.router import build_camp_router
        from src.modules.rating.router import build_rating_router
        from src.modules.works.router import build_works_router
        from src.ui.shared import UiPortalDeps

        self.assertTrue(callable(build_works_router))
        self.assertTrue(callable(build_camp_router))
        self.assertTrue(callable(build_rating_router))
        self.assertTrue(UiPortalDeps is not None)

        store = InMemoryCoreStore()
        store.users["admin_w19"] = {
            "user_id": uuid4(),
            "login": "admin_w19",
            "password_hash": hash_password("pw_w19"),
            "role": "SYSTEM_ADMIN",
            "global_roles": {"SYSTEM_ADMIN"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": None,
        }
        asyncio.run(sync_builtin_modules(store))
        app = create_app(store=store, start_tcp_log_port=False, cookie_secure=False)
        client = TestClient(app)

        r_login = client.post("/login", data={"login": "admin_w19", "password": "pw_w19"}, follow_redirects=False)
        self.assertEqual(r_login.status_code, 303)

        # Create works, camp, and rating events and verify each modular router serves 200 OK
        r_w = client.post("/admin/events/create", data={"module_ref": "works|1.0.0", "title": "Осенняя работа"}, follow_redirects=False)
        self.assertEqual(r_w.status_code, 303)
        r_c = client.post("/admin/events/create", data={"module_ref": "camp|1.0.0", "title": "Сборы W19"}, follow_redirects=False)
        self.assertEqual(r_c.status_code, 303)
        r_r = client.post("/admin/events/create", data={"module_ref": "rating|1.0.0", "title": "Рейтинг W19"}, follow_redirects=False)
        self.assertEqual(r_r.status_code, 303)

        evs = {ev["module_id"]: ev["event_id"] for ev in store.events.values()}
        self.assertIn("works", evs)
        self.assertEqual(client.get(f"/admin/events/{evs['works']}").status_code, 200)
        self.assertEqual(client.get(f"/admin/camps/{evs['camp']}").status_code, 200)
        self.assertEqual(client.get(f"/admin/ratings/{evs['rating']}").status_code, 200)

    def test_03_dockerfile_uses_gcr_mirror_and_caddy_net_preserved(self) -> None:
        """Dockerfile pulls python:3.12-slim from mirror.gcr.io and docker-compose keeps caddy_net."""
        dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM mirror.gcr.io/library/python:3.12-slim", dockerfile)
        compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("caddy_net", compose)


if __name__ == "__main__":
    unittest.main()
