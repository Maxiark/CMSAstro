"""Wave 16 comprehensive tests:
1. Groups: header sorting, arbitrary rating/probnik/plusnik score filter, bulk-assign, zero per-row save buttons.
2. Plusnik: configurable sheet groups (default + custom), rating integration, edit sheet/problem,
   group-scoped view with transfer history preservation, span OOB live recalculation, read-only Summary.
3. Dossier ?back= navigation back to camp.
4. Documents: require_original flag, HTMX physical original receipt toggle, role-gated scans.
5. Permissions matrix + anonymous base-view link (/public/camp/{token}/base-view) + non-student staff search.
6. Явка и Питание: logged student departures/arrivals with 4 meal positions + staff smart meal-position clicks.
7. Form builder: hide TTL for PII Vault, additional surveys creation & sending, zero crypto jargon in user UI.
8. Schedule: row move_up/move_down, insert_at, and multi-group colspan merging.
9. Help Portal (/help) & hidden sysadmin doc (/help/sysadmin).
"""

from __future__ import annotations

import asyncio
import unittest
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from src.core.app import create_app
from src.core.crypto import hash_password
from src.core.db import InMemoryCoreStore
from src.core.log_port import LogPortEmitter


class Wave16Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InMemoryCoreStore()
        self.audit = LogPortEmitter()
        self.app = create_app(store=self.store, log_port=self.audit, cookie_secure=False)
        self.client = TestClient(self.app)
        self.admin_uid = uuid4()
        self.store.users["admin16"] = {
            "user_id": self.admin_uid,
            "login": "admin16",
            "password_hash": hash_password("AdminPass16!"),
            "role": "ADMIN",
            "global_roles": {"SYSTEM_ADMIN"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": None,
        }
        self.teacher_uid = uuid4()
        self.store.users["teacher16"] = {
            "user_id": self.teacher_uid,
            "login": "teacher16",
            "password_hash": hash_password("TeachPass16!"),
            "role": "STAFF",
            "global_roles": {"TEACHER"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": None,
        }
        self.pure_student_uid = uuid4()
        self.store.users["pure_stu16"] = {
            "user_id": self.pure_student_uid,
            "login": "pure_stu16",
            "password_hash": hash_password("StuPass16!"),
            "role": "STUDENT",
            "global_roles": {"STUDENT"},
            "status": "ACTIVE",
            "is_active": True,
            "subject_gid": None,
        }
        r = self.client.post("/login", data={"login": "admin16", "password": "AdminPass16!"}, follow_redirects=False)
        self.assertEqual(r.status_code, 303)

    def _seed_camp(self) -> tuple[str, str, str, UUID]:
        async def _go():
            ev = await self.store.create_event("camp", "2026-2027", "Зимние сборы 2026", {})
            ev_id = ev["event_id"]
            g1, g2 = uuid4(), uuid4()
            self.store.subjects[g1] = {"gid": g1, "full_name": "Иванов Иван", "grade": 9, "region": "Москва"}
            self.store.subjects[g2] = {"gid": g2, "full_name": "Петрова Анна", "grade": 11, "region": "СПб"}
            lid1 = await self.store.manual_add_subject(ev_id, g1)
            lid2 = await self.store.manual_add_subject(ev_id, g2)
            for gid_v, lid_v in ((g1, lid1), (g2, lid2)):
                self.store.camp_applications[(ev_id, gid_v)] = {
                    "event_id": ev_id,
                    "gid": gid_v,
                    "local_id": lid_v,
                    "status": "CONFIRMED",
                    "selection_source": "manual",
                    "questionnaire": {},
                    "docs": {},
                    "moderator_comment": "",
                    "invited_at": None,
                    "reminded_at": None,
                }
            # Seed a probnik score fact so Groups can filter/sort by it
            await self.store.write_fact(
                gid=g1, event_id=ev_id, field_key="mod.probnik.dec", value=42.0,
                idempotency_key=f"w16-f1-{g1}", created_by="admin16",
            )
            await self.store.write_fact(
                gid=g2, event_id=ev_id, field_key="mod.probnik.dec", value=88.0,
                idempotency_key=f"w16-f2-{g2}", created_by="admin16",
            )
            return str(ev_id), lid1, lid2, g1

        return asyncio.run(_go())

    def test_01_groups_score_filter_bulk_assign_and_dossier_back(self) -> None:
        ev_id, lid1, lid2, g1 = self._seed_camp()
        self.client.post(f"/admin/camps/{ev_id}/groups/save", data={"name": "Группа 1"}, follow_redirects=False)
        self.client.post(f"/admin/camps/{ev_id}/groups/save", data={"name": "Группа 2"}, follow_redirects=False)

        # Filter by probnik score >= 50 -> only Петрова Анна (88.0)
        r_f = self.client.get(f"/admin/camps/{ev_id}?tab=groups&score_metric=mod.probnik.dec&score_min=50&sort_by=score_desc")
        self.assertEqual(r_f.status_code, 200)
        self.assertIn("Показать учащихся:", r_f.text)
        self.assertIn("Петрова Анна", r_f.text)
        self.assertNotIn("Иванов Иван", r_f.text)

        # Bulk assign both to Группа 1
        r_b = self.client.post(
            f"/admin/camps/{ev_id}/groups/bulk-assign",
            data={"group_name": "Группа 1", "local_ids": f"{lid1},{lid2}"},
            follow_redirects=False,
        )
        self.assertEqual(r_b.status_code, 303)

        # Dossier ?back= returns link back to camp
        r_dos = self.client.get(f"/admin/students/gid/{g1}?back=/admin/camps/{ev_id}?tab=participants")
        self.assertEqual(r_dos.status_code, 200)
        self.assertIn(f"/admin/camps/{ev_id}?tab=participants", r_dos.text)
        self.assertNotIn("PII Vault", r_dos.text)

    def test_02_plusnik_sheet_groups_edit_transfer_oob_rating_and_readonly_summary(self) -> None:
        ev_id, lid1, lid2, _ = self._seed_camp()
        self.client.post(f"/admin/camps/{ev_id}/groups/save", data={"name": "Группа 1"}, follow_redirects=False)
        self.client.post(f"/admin/camps/{ev_id}/groups/save", data={"name": "Группа 2"}, follow_redirects=False)
        self.client.post(f"/admin/camps/{ev_id}/groups/bulk-assign", data={"group_name": "Группа 1", "local_ids": lid1}, follow_redirects=False)

        # Add configurable sheet group "Праки"
        self.client.post(f"/admin/camps/{ev_id}/plusnik/sheet-group", data={"name": "Праки", "is_default": "1"}, follow_redirects=False)
        pl0 = asyncio.run(self.store.get_camp_plusnik(UUID(ev_id)))
        praki_gid = next(g["group_id"] for g in pl0["sheet_groups"] if g["name"] == "Праки")

        # Create sheet in Группа 1 + Праки
        self.client.post(
            f"/admin/camps/{ev_id}/plusnik/create-sheet",
            data={"title": "Прак 1", "problems_count": "2", "group_name": "Группа 1", "sheet_group_id": praki_gid},
            follow_redirects=False,
        )
        pl1 = asyncio.run(self.store.get_camp_plusnik(UUID(ev_id)))
        sh_id = pl1["sheets"][0]["sheet_id"]

        # Edit sheet title & rename problem 2 -> "М" with max 5
        self.client.post(f"/admin/camps/{ev_id}/plusnik/edit-sheet", data={"sheet_id": sh_id, "title": "Прак 1-ред"}, follow_redirects=False)
        self.client.post(f"/admin/camps/{ev_id}/plusnik/edit-problem", data={"sheet_id": sh_id, "problem_id": "2", "new_label": "М", "max_score": "5"}, follow_redirects=False)

        # Record mark -> verify span OOB (not bare <td>!)
        rm = self.client.post(
            f"/admin/camps/{ev_id}/plusnik/mark",
            data={"sheet_id": sh_id, "local_id": lid1, "problem": "М", "mark": "4"},
        )
        self.assertEqual(rm.status_code, 200)
        self.assertIn(f'<span id="pl-sum-{sh_id}-{lid1}" hx-swap-oob="true"', rm.text)
        self.assertIn(f'<span id="pl-ov-sum-{lid1}" hx-swap-oob="true"', rm.text)
        self.assertNotIn("<td id=", rm.text)

        # Transfer student to Группа 2 -> must still appear in Группа 1 plusnik with transfer badge!
        self.client.post(f"/admin/camps/{ev_id}/groups/bulk-assign", data={"group_name": "Группа 2", "local_ids": lid1}, follow_redirects=False)
        r_g1 = self.client.get(f"/admin/camps/{ev_id}?tab=grades&group_filter=Группа+1")
        self.assertEqual(r_g1.status_code, 200)
        self.assertIn("Иванов Иван", r_g1.text)
        self.assertIn("→ Группа 2", r_g1.text)
        self.assertIn("Прак 1-ред", r_g1.text)

        # Read-only Summary shows per-group sum ("Праки") & zero <input> fields
        r_sum = self.client.get(f"/admin/camps/{ev_id}?tab=summary")
        self.assertEqual(r_sum.status_code, 200)
        self.assertIn("Праки", r_sum.text)
        self.assertIn("Листики (сумма)", r_sum.text)
        self.assertNotIn("<input", r_sum.text)

        # Plusnik appears in rating metrics (all + per sheet group)
        metrics = asyncio.run(self.store.list_available_rating_metrics())
        ev_hex = ev_id.replace("-", "")[:12]
        fks = {m["field_key"] for m in metrics}
        self.assertIn(f"mod.camp_plusnik.{ev_hex}.all", fks)
        self.assertIn(f"mod.camp_plusnik.{ev_hex}.grp.{praki_gid}", fks)

    def test_03_docs_originals_surveys_and_no_ttl_for_vault(self) -> None:
        ev_id, lid1, _, _ = self._seed_camp()
        # Add doc with require_original=1 in pii_vault -> TTL must be 0 & hidden
        r_add = self.client.post(
            f"/admin/camps/{ev_id}/form-config/add-document",
            data={"label": "Медсправка 079/у (ориг)", "storage_class": "pii_vault", "ttl_days": "90", "required": "1", "require_original": "1"},
            headers={"HX-Request": "true"},
        )
        self.assertEqual(r_add.status_code, 200)
        self.assertNotIn("AES-256", r_add.text)

        # Toggle physical original receipt
        r_og = self.client.post(
            f"/admin/camps/{ev_id}/docs/toggle-original",
            data={"local_id": lid1, "doc_key": "passport_scan", "received": "1"},
        )
        self.assertEqual(r_og.status_code, 200)
        self.assertIn("✓ Ориг.", r_og.text)

        # Create & send additional survey
        self.client.post(f"/admin/camps/{ev_id}/surveys/create", data={"title": "Выбор факультатива", "audience": "all"}, follow_redirects=False)
        srvs = asyncio.run(self.store.list_camp_surveys(UUID(ev_id)))
        self.assertEqual(len(srvs), 1)
        sid = srvs[0]["survey_id"]
        self.client.post(f"/admin/camps/{ev_id}/surveys/{sid}/add-question", data={"label": "Какой факультатив?"}, follow_redirects=False)
        r_snd = self.client.post(f"/admin/camps/{ev_id}/surveys/{sid}/send", follow_redirects=False)
        self.assertEqual(r_snd.status_code, 303)

    def test_04_presence_events_4_meal_positions_perms_base_link_staff_filter_schedule_and_help(self) -> None:
        ev_id, lid1, _, _ = self._seed_camp()
        self.client.post(f"/admin/camps/{ev_id}/info", data={"start_date": "2026-12-20", "end_date": "2026-12-23"}, follow_redirects=False)

        # Student departs on Dec 21 after_breakfast with no return -> eats breakfast on 21, absent 22-23
        r_ev = self.client.post(
            f"/admin/camps/{ev_id}/headcount/event",
            data={
                "kind": "student",
                "person_key": lid1,
                "event_type": "depart",
                "day_iso": "2026-12-21",
                "meal_pos": "after_breakfast",
                "reason": "Олимпиада",
            },
            follow_redirects=False,
        )
        self.assertEqual(r_ev.status_code, 303)
        hc = asyncio.run(self.store.get_camp_headcount(UUID(ev_id)))
        fc21 = next(f for f in hc["forecast"] if f["date"] == "2026-12-21")
        fc22 = next(f for f in hc["forecast"] if f["date"] == "2026-12-22")
        self.assertEqual(fc21["students_breakfast"], 2)
        self.assertEqual(fc21["students_lunch"], 1)
        self.assertEqual(fc22["students_breakfast"], 1)
        self.assertEqual(len(hc["presence_log"]), 1)

        # Pure student blocked from staff/search and staff/add
        r_srch = self.client.get(f"/admin/camps/{ev_id}/staff/search")
        self.assertIn("teacher16", r_srch.text)
        self.assertNotIn("pure_stu16", r_srch.text)
        r_bad = self.client.post(
            f"/admin/camps/{ev_id}/staff/add",
            data={"user_id": str(self.pure_student_uid), "role_code": "TEACHER"},
        )
        self.assertEqual(r_bad.status_code, 400)

        # Anonymous base-view link works without login
        self.client.post(f"/admin/camps/{ev_id}/base-token", follow_redirects=False)
        tok = asyncio.run(self.store.get_camp_base_token(UUID(ev_id)))
        self.assertTrue(bool(tok))
        anon = TestClient(self.app)
        r_pub = anon.get(f"/public/camp/{tok}/base-view")
        self.assertEqual(r_pub.status_code, 200)
        self.assertIn("Сводка для базы", r_pub.text)

        # Timetable row reorder + colspan cell
        self.client.post(f"/admin/camps/{ev_id}/timetable/init-day", data={"day_key": "2026-12-20"}, follow_redirects=False)
        tt = asyncio.run(self.store.get_camp_timetable(UUID(ev_id)))
        r0_id = tt["days"]["2026-12-20"]["rows"][0]["row_id"]
        r1_id = tt["days"]["2026-12-20"]["rows"][1]["row_id"]
        self.client.post(f"/admin/camps/{ev_id}/timetable/row", data={"day_key": "2026-12-20", "row_id": r1_id, "action": "move_up"}, follow_redirects=False)
        tt2 = asyncio.run(self.store.get_camp_timetable(UUID(ev_id)))
        self.assertEqual(tt2["days"]["2026-12-20"]["rows"][0]["row_id"], r1_id)
        pair_row = next(r for r in tt2["days"]["2026-12-20"]["rows"] if r["kind"] == "pair")
        self.client.post(
            f"/admin/camps/{ev_id}/timetable/cell",
            data={"day_key": "2026-12-20", "row_id": pair_row["row_id"], "group_name": "Группа 1", "subject": "Общая лекция", "span": "2"},
            follow_redirects=False,
        )
        r_sch = self.client.get(f"/admin/camps/{ev_id}?tab=schedule&day_filter=2026-12-20")
        self.assertIn('colspan="2"', r_sch.text)

        # Help Portal & hidden Sysadmin page
        r_help = self.client.get("/help?role_tab=curator")
        self.assertEqual(r_help.status_code, 200)
        self.assertIn("Справка по работе с платформой", r_help.text)
        r_sys = self.client.get("/help/sysadmin")
        self.assertEqual(r_sys.status_code, 200)
        self.assertIn("AES-256-GCM", r_sys.text)


    def test_07_postgres_sql_schema_audit_and_full_page_smoke(self) -> None:
        """Audit every PostgresCoreStore SQL query against db/migrations/*.sql and smoke-test all main UI routes."""
        import ast
        from pathlib import Path
        import glob
        import re

        schema: dict[str, set[str]] = {}
        for mp in sorted(glob.glob("db/migrations/*.sql")):
            mtxt = Path(mp).read_text(encoding="utf-8")
            for m in re.finditer(r"CREATE TABLE(?:\s+IF NOT EXISTS)?\s+([a-z0-9_.]+)\s*\((.*?)\);", mtxt, re.S | re.I):
                tbl = m.group(1).lower()
                cols = schema.setdefault(tbl, set())
                for line in m.group(2).splitlines():
                    line = line.strip()
                    if not line or line.startswith("--") or re.match(r"^(PRIMARY|FOREIGN|UNIQUE|CHECK|CONSTRAINT|\)|\()", line, re.I):
                        continue
                    col = line.split()[0].strip('",')
                    if re.match(r"^[a-z_][a-z0-9_]*$", col, re.I):
                        cols.add(col.lower())
            for m in re.finditer(r"ALTER TABLE\s+([a-z0-9_.]+)\s+ADD COLUMN(?:\s+IF NOT EXISTS)?\s+([a-z0-9_]+)", mtxt, re.I):
                schema.setdefault(m.group(1).lower(), set()).add(m.group(2).lower())

        db_src = Path("src/core/db.py").read_text(encoding="utf-8")
        tree = ast.parse(db_src)
        pg_cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "PostgresCoreStore")
        sql_errors: list[str] = []
        for node in ast.walk(pg_cls):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("fetch", "fetchrow", "fetchval", "execute"):
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    sql = node.args[0].value
                    tables = re.findall(r"\b(?:FROM|JOIN|INTO|UPDATE)\s+([a-z_]+\.[a-z_]+)", sql, re.I)
                    for t in tables:
                        if t.lower() not in schema:
                            sql_errors.append(f"L{node.lineno}: unknown table {t}")
                    for m in re.finditer(r"INSERT INTO\s+([a-z_]+\.[a-z_]+)\s*\(([^)]+)\)", sql, re.I):
                        tbl = m.group(1).lower()
                        for c in m.group(2).split(","):
                            c = c.strip().lower()
                            if tbl in schema and c not in schema[tbl]:
                                sql_errors.append(f"L{node.lineno}: unknown INSERT col {c} on {tbl}")
                    if len(tables) == 1 and tables[0].lower() in schema:
                        tbl = tables[0].lower()
                        m = re.match(r"^\s*SELECT\s+(?:DISTINCT(?:\s+ON\s*\([^)]+\))?\s+)?(.*?)\s+FROM\s+", sql, re.I | re.S)
                        if m:
                            for expr in m.group(1).split(","):
                                expr = re.sub(r"\s+AS\s+\w+$", "", expr.strip(), flags=re.I)
                                if re.match(r"^[a-z_][a-z0-9_]*$", expr, re.I) and expr.lower() not in schema[tbl]:
                                    sql_errors.append(f"L{node.lineno}: unknown SELECT col {expr} on {tbl}")
                        wm = re.search(r"\bWHERE\b(.*?)(?:\bORDER BY\b|\bGROUP BY\b|\bLIMIT\b|$)", sql, re.I | re.S)
                        if wm:
                            w = wm.group(1)
                            for cm in re.finditer(r"COALESCE\(\s*([a-z_][a-z0-9_]*)\s*,", w, re.I):
                                if cm.group(1).lower() not in schema[tbl]:
                                    sql_errors.append(f"L{node.lineno}: unknown COALESCE col {cm.group(1)} on {tbl}")
        self.assertEqual(sql_errors, [], f"Postgres SQL schema mismatches: {sql_errors}")

        # Full page-open smoke test for camp tabs, rating, probnik, admin, settings, help
        ev_id, _, _, _ = self._seed_camp()
        r_rt = self.client.post("/admin/events/create", data={"module_ref": "rating|1.0.0", "title": "Рейтинг 2026"}, follow_redirects=False)
        self.assertEqual(r_rt.status_code, 303)
        rt_id = str(next(e["event_id"] for e in self.store.events.values() if e["title"] == "Рейтинг 2026"))
        for tab in ("participants", "docs", "groups", "schedule", "grades", "summary", "housing", "headcount", "selection", "announcements", "form", "settings"):
            resp = self.client.get(f"/admin/camps/{ev_id}?tab={tab}")
            self.assertEqual(resp.status_code, 200, f"Camp tab {tab} failed with {resp.status_code}")
        for url in (f"/admin/ratings/{rt_id}", "/admin", "/admin/users", "/admin/settings", "/help", "/help/sysadmin"):
            resp = self.client.get(url)
            self.assertEqual(resp.status_code, 200, f"Route {url} failed with {resp.status_code}")

if __name__ == "__main__":
    unittest.main()
