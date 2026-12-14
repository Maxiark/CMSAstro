"""Idempotent demo-stand seeder for CMSAstro (20 students, 3 staff, probnik scores, winter camp).

Usage inside container:
    docker compose exec core python3 scripts/seed_demo_cohort.py
"""

from __future__ import annotations

import asyncio
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import yaml

from src.core.config import CoreSettings
from src.core.crypto import PiiCipher, hash_api_key
from src.core.db import PostgresCoreStore
from src.core.importer import parse_student_roster_rows, parse_tabular_bytes

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_CSV = REPO_ROOT / "examples" / "sample_students_roster.csv"


async def main() -> None:
    """Seed built-in modules, 20 demo students, 3 staff users, autumn probnik scores, and winter camp."""
    settings = CoreSettings.from_env()
    cipher = PiiCipher(settings.pii_master_key, settings.pii_key_version)
    store = PostgresCoreStore(settings.database_url, session_ttl_hours=settings.session_ttl_hours)
    await store.connect()
    try:
        # 1. Register built-in modules (probnik + camp)
        existing_mods = {(m["module_id"], m["version"]) for m in await store.list_modules()}
        for mf in sorted((REPO_ROOT / "src" / "modules").glob("*/manifest.yaml")):
            manifest = yaml.safe_load(mf.read_text(encoding="utf-8"))
            key = (str(manifest["module_id"]), str(manifest.get("version", "1.0.0")))
            if key not in existing_mods:
                await store.register_module(manifest, hash_api_key("mod_" + secrets.token_urlsafe(24)))
                print(f"[+] Registered module: {key[0]} v{key[1]}")

        # 2. Import 20 fictional students with demo password
        _headers, rows = parse_tabular_bytes(SAMPLE_CSV.name, SAMPLE_CSV.read_bytes())
        specs, _rej = parse_student_roster_rows(rows)
        for sp in specs:
            sp["password"] = "DemoStudent123!"
        res_students = await store.bulk_import_students(specs, default_role="STUDENT", pii_cipher=cipher)
        created_s = sum(1 for r in res_students if r["status"] == "CREATED")
        print(f"[+] Students processed: {len(res_students)} (newly created: {created_s}, password: DemoStudent123!)")

        # 3. Create 3 staff accounts (teacher, jury, curator)
        staff_specs = [
            {"full_name": "Смирнов Алексей Викторович", "login": "teacher_astro", "password": "DemoStaff123!", "grade": None, "region": "Москва"},
            {"full_name": "Кузнецова Ольга Петровна", "login": "jury_astro", "password": "DemoStaff123!", "grade": None, "region": "Санкт-Петербург"},
            {"full_name": "Соколов Дмитрий Игоревич", "login": "curator_astro", "password": "DemoStaff123!", "grade": None, "region": "Москва"},
        ]
        for st_spec, role_code in zip(staff_specs, ["TEAM_LEADER", "JURY", "EVENT_ORGANIZER"], strict=True):
            await store.bulk_import_students([st_spec], default_role=role_code, pii_cipher=cipher)
        print("[+] Staff accounts ready: teacher_astro, jury_astro, curator_astro (password: DemoStaff123!)")

        # 4. Create autumn probnik event and populate realistic scores
        events = await store.list_events()
        probnik_ev = next((e for e in events if e["title"] == "Осенний отборочный пробник 2026"), None)
        if probnik_ev is None:
            probnik_ev = await store.create_event("probnik_autumn_2026", "1.0.0", "Осенний отборочный пробник 2026", {})
            print(f"[+] Created event: {probnik_ev['title']}")

        subjects = await store.list_subjects_for_import()
        demo_scores = [76, 71, 68, 65, 62, 59, 57, 54, 52, 49, 47, 45, 43, 41, 39, 36, 34, 32, 30, 28]
        by_login = {s["login"]: s for s in subjects}
        scored = 0
        for idx, r in enumerate(res_students):
            cand = by_login.get(r["login"])
            if not cand:
                continue
            sc = demo_scores[idx % len(demo_scores)]
            await store.write_fact(
                gid=cand["gid"],
                event_id=probnik_ev["event_id"],
                field_key="mod.probnik_autumn_2026.score",
                value=sc,
                idempotency_key=f"demo-probnik-{probnik_ev['event_id']}-{cand['gid']}",
                created_by="script:seed_demo_cohort",
            )
            scored += 1
        print(f"[+] Recorded autumn probnik scores for {scored} students (range 28–76)")

        # 5. Create Winter Camp event and assign demo staff
        camp_ev = next((e for e in events if e["title"] == "Зимние учебно-тренировочные сборы 2026"), None)
        if camp_ev is None:
            camp_ev = await store.create_event("camp", "1.0.0", "Зимние учебно-тренировочные сборы 2026", {})
            print(f"[+] Created event: {camp_ev['title']}")

        all_users = await store.list_users_admin()
        login_to_uid = {u["login"]: u["user_id"] for u in all_users}
        admin_uid = next((u["user_id"] for u in all_users if "SYSTEM_ADMIN" in u["global_roles"] or u["role"] == "ADMIN"), None)
        if "teacher_astro" in login_to_uid:
            await store.assign_event_role(camp_ev["event_id"], login_to_uid["teacher_astro"], "TEAM_LEADER", {}, admin_uid)
        if "curator_astro" in login_to_uid:
            await store.assign_event_role(camp_ev["event_id"], login_to_uid["curator_astro"], "CAMP_CURATOR", {}, admin_uid)
        print("[+] Demo stand is ready! Open /admin -> Зимние учебно-тренировочные сборы 2026.")
    finally:
        await store.close()


if __name__ == "__main__":
    asyncio.run(main())
