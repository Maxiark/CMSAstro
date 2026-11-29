"""End-to-end tests for Wave 3: Probnik Module -> Core API (blind local_id) & Unified Form UI."""

from __future__ import annotations

import asyncio
import json
import unittest
from pathlib import Path
from uuid import uuid4

import httpx
import yaml

from src.core.app import create_app
from src.core.contracts import FieldCatalogItem
from src.core.crypto import hash_api_key
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter
from src.modules.probnik.client import CoreApiClient
from src.modules.probnik.service import ProbnikModuleService
from src.ui.form_renderer import render_form_html

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestWave3EndToEnd(unittest.TestCase):
    """Verify full 4-step Probnik module flow over HTTP/ASGI against Core and safe Form rendering."""

    def test_probnik_full_lifecycle_without_pii_or_gid(self) -> None:
        store = InMemoryCoreStore()
        log_port = LogPortEmitter()

        manifest = yaml.safe_load(
            (REPO_ROOT / "src/modules/probnik/manifest.yaml").read_text("utf-8")
        )
        mod_id = manifest["module_id"]
        mod_key = "wave3_probnik_secret_key"
        store.modules[mod_id] = (manifest["version"], manifest, hash_api_key(mod_key))
        for m in manifest["facts_write"]["metrics"]:
            store.field_registry[m["key"]] = FieldCatalogItem(
                field_key=m["key"],
                namespace=f"mod.{mod_id}",
                owner_module=mod_id,
                data_type=m["data_type"],
                visibility=m["visibility"],
                description=m["description"],
            )

        event_id = uuid4()
        store.events[event_id] = {"module_id": mod_id, "frozen_at": None}

        gid_alice = uuid4()
        gid_bob = uuid4()
        store.subjects[gid_alice] = {"grade": 9, "region": "Moscow"}
        store.subjects[gid_bob] = {"grade": 11, "region": "Moscow"}

        app = create_app(store=store, log_port=log_port, start_tcp_log_port=False, cookie_secure=False)
        transport = httpx.ASGITransport(app=app)
        client = CoreApiClient("http://core.internal", mod_id, mod_key, transport=transport)
        svc = ProbnikModuleService(client, module_id=mod_id)

        async def _run_flow() -> None:
            # 1. Invite 9th graders
            invited = await svc.invite_cohort(event_id, grade=9)
            self.assertEqual(len(invited), 1)
            lid = invited[0]
            self.assertNotEqual(lid, str(gid_alice))

            # 2. Register & Confirm RSVP
            svc.register_slot(lid, "10:00")
            part = svc.confirm_rsvp(lid, going=True)
            self.assertEqual(part.status, "CONFIRMED")

            # 3. Grade & Publish facts back to Core
            res = await svc.grade_and_publish(event_id, {lid: 84.5})
            self.assertEqual(res["recorded"], 2)  # score + attendance
            self.assertFalse(res["frozen_alert"])

        asyncio.run(_run_flow())

        # Verify Core saved facts under real gid_alice with grade_at_event=9
        score_facts = [f for f in store.facts if f["field_key"] == f"mod.{mod_id}.score"]
        self.assertEqual(len(score_facts), 1)
        self.assertEqual(score_facts[0]["gid"], gid_alice)
        self.assertEqual(score_facts[0]["value"], 84.5)
        self.assertEqual(score_facts[0]["grade_at_event"], 9)
        # Verify invite + result notifications queued
        self.assertEqual(len(store.tickets), 2)

    def test_universal_form_renderer_and_xss_escaping(self) -> None:
        schema = json.loads(
            (REPO_ROOT / "src/modules/probnik/forms/probnik_reg.json").read_text("utf-8")
        )
        html_page = render_form_html(schema, "/submit/probnik_reg")
        self.assertIn("Запись на осенний пробник 2026", html_page)
        self.assertIn('data-target="core_pii"', html_page)
        self.assertIn('data-target="file_vault_ttl"', html_page)

        # Verify XSS payloads in schema titles/labels are escaped
        evil_schema = {
            "form_id": "evil",
            "title": "<script>alert(1)</script>",
            "fields": [
                {"key": "x", "label": "<b>Bad</b>", "type": "text", "target": "module"}
            ],
        }
        safe_html = render_form_html(evil_schema, "/submit")
        self.assertNotIn("<script>", safe_html)
        self.assertIn("&lt;script&gt;", safe_html)
        self.assertIn("&lt;b&gt;Bad&lt;/b&gt;", safe_html)


if __name__ == "__main__":
    unittest.main()
