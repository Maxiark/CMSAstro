"""Automated tests for Wave 2 Shell Drivers (Log Collector, File Vault, Notifier, Blanks, CLI)."""

from __future__ import annotations

import asyncio
import secrets
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from src.core.cli import build_parser
from src.drivers.blanks import export_safe_csv, render_named_html_blanks, sanitize_csv_cell
from src.drivers.file_vault import FileExpiredError, FileVaultDriver
from src.drivers.log_collector import RotatingLogSink
from src.drivers.notifier import NotifierDriver, TemplateSecurityError, render_flat_template


class _FakeTransport:
    def __init__(self, should_fail: bool = False) -> None:
        self.should_fail = should_fail
        self.sent: list[tuple[str, str]] = []

    async def send(self, recipient_address: str, text: str) -> None:
        if self.should_fail:
            raise ConnectionError("network down")
        self.sent.append((recipient_address, text))


class TestWave2Drivers(unittest.TestCase):
    """Verify rotation, AEAD file vault, TTL purge, flat templates, and anti-injection exports."""

    def test_rotating_log_sink_caps_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sink = RotatingLogSink(Path(td), max_bytes=60, max_files=2)
            for i in range(10):
                sink.write_line(f'{{"event_id": "{i}", "action": "test.ping"}}')
            files = sorted(p.name for p in Path(td).iterdir())
            self.assertIn("core_events.jsonl", files)
            self.assertLessEqual(len(files), 3)  # active + .1 + .2

    def test_file_vault_encrypts_class1_and_purges_class2(self) -> None:
        key = secrets.token_bytes(32)
        with tempfile.TemporaryDirectory() as td:
            vault = FileVaultDriver(Path(td), key)
            secret_doc = b"PASSPORT_SERIES_1234_NUMBER_567890"
            p1 = vault.store_file("f_pii_1", "pii_vault", secret_doc)
            # Raw bytes on disk must NOT expose plaintext
            self.assertNotIn(b"PASSPORT_SERIES", p1.read_bytes())
            self.assertEqual(vault.read_file("f_pii_1", "pii_vault"), secret_doc)

            # Class 2 TTL file expires and gets purged, Class 1 stays intact
            past = datetime.now(timezone.utc) - timedelta(seconds=10)
            vault.store_file("f_ttl_1", "event_ttl", b"draft_scan", expires_at=past)
            with self.assertRaises(FileExpiredError):
                vault.read_file("f_ttl_1", "event_ttl")
            purged = vault.purge_expired()
            self.assertEqual(purged, 1)
            self.assertTrue(p1.exists())

    def test_notifier_flat_template_blocks_ssti_and_falls_back(self) -> None:
        self.assertEqual(render_flat_template("Привет, {{name}}! Тур в {{time}}.", {"name": "Анна", "time": "10:00"}), "Привет, Анна! Тур в 10:00.")
        with self.assertRaises(TemplateSecurityError):
            render_flat_template("Score: {{7*7}}", {})
        with self.assertRaises(TemplateSecurityError):
            render_flat_template("Hack: {{obj.__class__}}", {})

        tg = _FakeTransport(should_fail=True)
        mail = _FakeTransport(should_fail=False)
        drv = NotifierDriver({"TG": tg, "EMAIL": mail}, {"invite": "Приходите на {{event}}!"})

        res = asyncio.run(
            drv.dispatch_ticket(
                contact_map={"TG": "12345", "EMAIL": "kid@example.com"},
                channel_priority=["TG", "EMAIL"],
                template_id="invite",
                flat_vars={"event": "Пробник"},
            )
        )
        self.assertEqual(res.status, "SENT")
        self.assertEqual(res.channel_used, "EMAIL")
        self.assertEqual(len(mail.sent), 1)

        # Dead letter when max_attempts reached
        drv_fail = NotifierDriver({"TG": tg}, {"invite": "Hi {{x}}"}, max_attempts=3)
        res_dl = asyncio.run(drv_fail.dispatch_ticket({"TG": "1"}, ["TG"], "invite", {"x": 1}, attempt=3))
        self.assertEqual(res_dl.status, "DEAD_LETTER")

    def test_blanks_csv_formula_injection_and_html_xss(self) -> None:
        self.assertEqual(sanitize_csv_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0")
        self.assertEqual(sanitize_csv_cell("+1+1"), "'+1+1")
        self.assertEqual(sanitize_csv_cell("-2+3"), "'-2+3")
        self.assertEqual(sanitize_csv_cell("@SUM(A1)"), "'@SUM(A1)")
        self.assertEqual(sanitize_csv_cell("Иванов"), "Иванов")

        csv_bytes = export_safe_csv(["fio", "score"], [{"fio": "=HYPERLINK()", "score": 85}])
        csv_text = csv_bytes.decode("utf-8-sig")
        self.assertIn("'=HYPERLINK()", csv_text)

        html_out = render_named_html_blanks(
            "Пробник <script>alert(1)</script>",
            "Бланк",
            [{"full_name": "<b>Иванов</b>", "grade": 9, "local_id": "loc_1"}],
        )
        self.assertNotIn("<script>", html_out)
        self.assertIn("&lt;script&gt;", html_out)
        self.assertIn("&lt;b&gt;Иванов&lt;/b&gt;", html_out)

    def test_cli_parser_commands(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["create-admin", "--login", "root", "--password", "pw"])
        self.assertEqual(args.command, "create-admin")
        args2 = parser.parse_args(["export-full", "--out", "/tmp/x.json", "--decrypt"])
        self.assertTrue(args2.decrypt)


if __name__ == "__main__":
    unittest.main()
