"""Deny-by-default manifest authorization gate for every module API call."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from src.core.log_port import LogPortEmitter


class ManifestDeniedError(PermissionError):
    """Raised whenever a module attempts an action not explicitly permitted by its manifest."""


@dataclass(frozen=True)
class ModulePrincipal:
    """Authenticated module identity with its immutable registered manifest."""

    module_id: str
    version: str
    manifest: dict[str, Any]


class ManifestGate:
    """Enforces deny-by-default rules from manifest.yaml and logs every decision to Log Port."""

    def __init__(self, log_port: LogPortEmitter) -> None:
        """Bind the gate to the Core Log Port emitter."""
        self._log = log_port

    def _deny(self, principal: ModulePrincipal, action: str, target: str, reason: str) -> None:
        self._log.emit(
            actor=f"module:{principal.module_id}",
            action=action,
            target=target,
            status="DENY",
            meta={"reason": reason},
        )
        raise ManifestDeniedError(reason)

    def assert_cohort_query(
        self, principal: ModulePrincipal, filters: dict[str, Any], fields: list[str]
    ) -> None:
        """Verify that every filter key and requested field is explicitly allowed and non-PII."""
        cohort_cfg = principal.manifest.get("cohort_read", {})
        allowed_filters = set(cohort_cfg.get("allowed_filters", []))
        allowed_fields = set(cohort_cfg.get("returned_fields", []))

        for key in filters:
            if key.startswith("pii.") or key not in allowed_filters:
                self._deny(principal, "cohort.query", key, f"Filter '{key}' is not permitted.")

        for field in fields:
            if field.startswith("pii.") or field not in allowed_fields:
                self._deny(principal, "cohort.query", field, f"Field '{field}' is not permitted.")

    def assert_fact_write(self, principal: ModulePrincipal, field_key: str) -> None:
        """Verify that field_key belongs to mod.<module_id>.* and is declared in manifest."""
        expected_prefix = f"mod.{principal.module_id}."
        if not field_key.startswith(expected_prefix):
            self._deny(
                principal,
                "facts.write",
                field_key,
                f"Metric '{field_key}' is outside namespace '{expected_prefix}'.",
            )
        declared = {
            m["key"] for m in principal.manifest.get("facts_write", {}).get("metrics", [])
        }
        if field_key not in declared:
            self._deny(
                principal,
                "facts.write",
                field_key,
                f"Metric '{field_key}' is not declared in manifest facts_write.metrics.",
            )

    def assert_notify_template(self, principal: ModulePrincipal, template_id: str) -> None:
        """Verify that template_id is in drivers.notifications.allowed_templates."""
        allowed = set(
            principal.manifest.get("drivers", {})
            .get("notifications", {})
            .get("allowed_templates", [])
        )
        if template_id not in allowed:
            self._deny(
                principal,
                "notify.enqueue",
                template_id,
                f"Template '{template_id}' is not permitted.",
            )

    def assert_file_class(self, principal: ModulePrincipal, file_class: str) -> None:
        """Verify that file_class (pii_vault or event_ttl) is allowed in manifest."""
        allowed = set(
            principal.manifest.get("drivers", {}).get("files", {}).get("allow_classes", [])
        )
        if file_class not in allowed:
            self._deny(
                principal,
                "files.slot",
                file_class,
                f"File class '{file_class}' is not permitted.",
            )

    def assert_blanks_render(self, principal: ModulePrincipal) -> None:
        """Verify that module is allowed to request blank rendering via Blanks Driver."""
        allowed = bool(
            principal.manifest.get("drivers", {}).get("blanks", {}).get("allow_render", False)
        )
        if not allowed:
            self._deny(
                principal,
                "blanks.render",
                principal.module_id,
                "Blank rendering is not permitted by manifest.",
            )
