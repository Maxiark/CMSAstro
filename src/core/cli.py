"""SSH-only Admin CLI for bootstrapping ADMIN user, registering modules, and offline DB export."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import secrets
import sys
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

from src.core.config import CoreSettings
from src.core.crypto import PiiCipher, hash_api_key, hash_password

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
MANIFEST_SCHEMA = json.loads((REPO_ROOT / "contracts/manifest.schema.json").read_text("utf-8"))


async def _create_admin(login: str, password: str) -> None:
    import asyncpg

    settings = CoreSettings.from_env()
    conn = await asyncpg.connect(dsn=settings.database_url)
    try:
        pw_hash = hash_password(password)
        uid = await conn.fetchval(
            "INSERT INTO core.users (login, password_hash, role) VALUES ($1, $2, 'ADMIN') "
            "ON CONFLICT (login) DO UPDATE SET password_hash = EXCLUDED.password_hash "
            "RETURNING user_id",
            login,
            pw_hash,
        )
        print(f"OK: ADMIN '{login}' ready (user_id={uid})")
    finally:
        await conn.close()


async def _register_module(manifest_path: Path) -> None:
    import asyncpg

    raw_yaml = manifest_path.read_text("utf-8")
    manifest = yaml.safe_load(raw_yaml)
    errors = list(Draft202012Validator(MANIFEST_SCHEMA).iter_errors(manifest))
    if errors:
        raise ValueError(f"Invalid manifest: {errors[0].message}")

    settings = CoreSettings.from_env()
    raw_api_key = "mod_" + secrets.token_urlsafe(32)
    api_key_hash = hash_api_key(raw_api_key)
    sha = hashlib.sha256(raw_yaml.encode("utf-8")).hexdigest()

    conn = await asyncpg.connect(dsn=settings.database_url)
    try:
        async with conn.transaction():
            await conn.execute(
                "INSERT INTO core.module_registry "
                "(module_id, version, display_name, manifest_json, manifest_sha256, api_key_hash) "
                "VALUES ($1, $2, $3, $4::jsonb, $5, $6) "
                "ON CONFLICT (module_id, version) DO UPDATE SET "
                "manifest_json = EXCLUDED.manifest_json, api_key_hash = EXCLUDED.api_key_hash, is_active = TRUE",
                manifest["module_id"],
                manifest["version"],
                manifest["display_name"],
                json.dumps(manifest, ensure_ascii=False),
                sha,
                api_key_hash,
            )
            for m in manifest["facts_write"]["metrics"]:
                await conn.execute(
                    "INSERT INTO core.field_registry "
                    "(field_key, namespace, owner_module, data_type, visibility, description) "
                    "VALUES ($1, $2, $3, $4, $5::core.field_visibility, $6) "
                    "ON CONFLICT (field_key) DO NOTHING",
                    m["key"],
                    f"mod.{manifest['module_id']}",
                    manifest["module_id"],
                    m["data_type"],
                    m["visibility"],
                    m["description"],
                )
        print(f"OK: registered module '{manifest['module_id']}' v{manifest['version']}")
        print(f"X-Module-Key (save once, never shown again): {raw_api_key}")
    finally:
        await conn.close()


async def _export_full(out_path: Path, decrypt: bool) -> None:
    import asyncpg

    settings = CoreSettings.from_env()
    cipher = PiiCipher(settings.pii_master_key, settings.pii_key_version)
    conn = await asyncpg.connect(dsn=settings.database_url)
    try:
        subjects = [dict(r) for r in await conn.fetch("SELECT gid::text, grade, region, status FROM core.subjects")]
        pii_rows: dict[str, Any] = {}
        if decrypt:
            for r in await conn.fetch("SELECT gid::text, ciphertext, nonce FROM pii_vault.subject_pii"):
                pii_rows[r["gid"]] = cipher.decrypt_pii(r["ciphertext"], r["nonce"], aad_gid=r["gid"])
        facts = [
            dict(r)
            for r in await conn.fetch(
                "SELECT fact_id::text, gid::text, event_id::text, field_key, value_json::text, grade_at_event, created_at::text "
                "FROM core.facts ORDER BY created_at"
            )
        ]
        bundle = {"subjects": subjects, "pii_decrypted": pii_rows if decrypt else {}, "facts": facts}
        out_path.write_text(json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"OK: exported {len(subjects)} subjects and {len(facts)} facts to {out_path}")
    finally:
        await conn.close()


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser for Core Admin CLI commands."""
    parser = argparse.ArgumentParser(prog="python3 -m src.core.cli", description="Olympiad Core Admin CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_adm = sub.add_parser("create-admin", help="Create or update an ADMIN account")
    p_adm.add_argument("--login", required=True)
    p_adm.add_argument("--password", required=True)

    p_mod = sub.add_parser("register-module", help="Register module manifest and print API key")
    p_mod.add_argument("--manifest", required=True, type=Path)

    p_exp = sub.add_parser("export-full", help="Offline full DB export for migration")
    p_exp.add_argument("--out", required=True, type=Path)
    p_exp.add_argument("--decrypt", action="store_true", help="Decrypt pii_vault using PII_MASTER_KEY_V1")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute requested Admin CLI subcommand."""
    args = build_parser().parse_args(argv)
    if args.command == "create-admin":
        asyncio.run(_create_admin(args.login, args.password))
    elif args.command == "register-module":
        asyncio.run(_register_module(args.manifest))
    elif args.command == "export-full":
        asyncio.run(_export_full(args.out, args.decrypt))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
