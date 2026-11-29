#!/usr/bin/env python3
"""Validate all module manifest.yaml and forms/*.json against Wave 0 JSON Schemas."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST_SCHEMA = json.loads((REPO_ROOT / "contracts/manifest.schema.json").read_text("utf-8"))
FORM_SCHEMA = json.loads((REPO_ROOT / "contracts/form.schema.json").read_text("utf-8"))


def validate_module_dir(module_dir: Path) -> list[str]:
    """Validate one module directory (manifest.yaml, namespaces, and declared form schemas)."""
    errors: list[str] = []
    manifest_path = module_dir / "manifest.yaml"
    if not manifest_path.exists():
        return [f"{module_dir}: missing manifest.yaml"]

    manifest = yaml.safe_load(manifest_path.read_text("utf-8"))
    for err in Draft202012Validator(MANIFEST_SCHEMA).iter_errors(manifest):
        errors.append(f"{manifest_path}: {err.message}")
    if errors:
        return errors

    module_id = manifest["module_id"]
    expected_prefix = f"mod.{module_id}."
    for metric in manifest["facts_write"]["metrics"]:
        if not metric["key"].startswith(expected_prefix):
            errors.append(
                f"{manifest_path}: metric '{metric['key']}' must start with '{expected_prefix}'"
            )

    for form_ref in manifest.get("forms", []):
        form_path = module_dir / form_ref["schema_file"]
        if not form_path.exists():
            errors.append(f"{manifest_path}: missing form file '{form_ref['schema_file']}'")
            continue
        form_data = json.loads(form_path.read_text("utf-8"))
        for err in Draft202012Validator(FORM_SCHEMA).iter_errors(form_data):
            errors.append(f"{form_path}: {err.message}")
        if form_data.get("form_id") != form_ref["form_id"]:
            errors.append(f"{form_path}: form_id mismatch with manifest.yaml")

    return errors


def main() -> int:
    """Scan examples/ and src/modules/ and exit non-zero on any manifest or form violation."""
    all_errors: list[str] = []
    search_roots = [REPO_ROOT / "examples", REPO_ROOT / "src/modules"]
    checked = 0
    for root in search_roots:
        if not root.exists():
            continue
        for manifest_file in sorted(root.rglob("manifest.yaml")):
            checked += 1
            all_errors.extend(validate_module_dir(manifest_file.parent))

    if all_errors:
        for e in all_errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1
    print(f"OK: validated {checked} module manifest(s) and form schema(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
