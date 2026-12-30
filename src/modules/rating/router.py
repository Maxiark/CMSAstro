"""Rating module UI router (weighted multi-source formulas, computation, CSV export)."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta, timezone
from html import escape as html_escape
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from src.core.db import HumanPrincipal, _parse_plusnik_mark_value, _sheet_problem_max
from src.core.importer import build_rejected_csv, match_rows_to_subjects, parse_tabular_bytes
from src.drivers.file_vault import FileExpiredError
from src.ui.shared import (
    ALLOWED_SCAN_EXTS,
    CAMP_DOC_SLOTS,
    CAMP_STATUS_LABELS,
    EVENT_STAFF_ROLES,
    MAX_SCAN_BYTES,
    MIME_TO_EXT,
    MODULE_LABELS,
    ROLE_LABELS,
    STAFF_MANAGE_ROLES,
    UiPortalDeps,
    _build_plusnik_matrix,
    _event_manage_url,
    _flash_redirect,
    _is_admin,
    _is_support,
    _module_display_name,
    _plusnik_pct_bg,
    _slugify_key,
    _slugify_metric,
)


def build_rating_router(deps: UiPortalDeps) -> APIRouter:
    """Create Rating module sub-router mounted into the unified portal."""
    router = APIRouter(include_in_schema=False)
    store = deps.store
    log_port = deps.log_port
    pii_cipher = deps.pii_cipher
    vault = deps.vault
    current_human_optional = deps.current_human_optional
    require_ui_human = deps.require_ui_human
    _render = deps.render
    _can_manage_event = deps.can_manage_event
    _ctx = deps.ctx

    @router.get("/admin/ratings/{event_id}", response_class=HTMLResponse)
    async def admin_rating_page(
        request: Request,
        event_id: UUID,
        msg: str = "",
        error: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Interactive weighted rating builder and ranked leaderboard."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not await _can_manage_event(human, event_id):
            log_port.emit(f"user:{human.user_id}", "rating.view", str(event_id), "DENY")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        rcfg = await store.get_rating_config(event_id)
        all_metrics = await store.list_available_rating_metrics()
        avail = [m for m in all_metrics if m["field_key"] != rcfg["output_field_key"]]
        metric_by_key = {m["field_key"]: m for m in avail}
        selected_components = []
        for c in rcfg["components"]:
            m_info = metric_by_key.get(c["field_key"])
            selected_components.append({
                "field_key": c["field_key"],
                "label": (m_info["label"] if m_info else c.get("label") or c["field_key"]),
                "weight": c["weight"],
                "participants_count": (m_info["participants_count"] if m_info else 0),
            })
        weights_map = {c["field_key"]: c["weight"] for c in rcfg["components"]}
        calc = await store.compute_weighted_rating(event_id, pii_cipher=pii_cipher, persist=False)
        leaderboard = calc["leaderboard"] if calc else []
        active_components = calc["components"] if calc else []
        return _render(
            "admin_rating.html",
            await _ctx(
                request,
                human,
                active_nav="admin" if _is_admin(human) else "staff_events",
                ev=ev,
                rating_cfg=rcfg,
                available_metrics=avail,
                selected_components=selected_components,
                weights_map=weights_map,
                active_components=active_components,
                leaderboard=leaderboard,
                msg=msg,
                error=error,
            ),
        )

    @router.post("/admin/ratings/{event_id}/compute")
    async def admin_rating_compute(
        request: Request,
        event_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Save interactive weights, recompute weighted sums, and persist into core.facts."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        form = await request.form()
        metric_keys = [str(k).strip() for k in form.getlist("metric_keys") if str(k).strip()]
        all_metrics = await store.list_available_rating_metrics()
        label_by_key = {m["field_key"]: m["label"] for m in all_metrics}
        rcfg = await store.get_rating_config(event_id)
        components: list[dict[str, Any]] = []
        for fk in metric_keys:
            if fk == rcfg["output_field_key"]:
                continue
            raw_w = str(form.get(f"weight_{fk}", "0") or "0").strip().replace(",", ".")
            try:
                w = float(raw_w)
            except ValueError:
                w = 0.0
            if abs(w) > 1e-12:
                components.append({"field_key": fk, "weight": w, "label": label_by_key.get(fk, fk)})
        filters = {
            "grades": str(form.get("filter_grades", "") or "").strip(),
            "region": str(form.get("filter_region", "") or "").strip(),
            "school": str(form.get("filter_school", "") or "").strip(),
        }
        await store.update_rating_config(
            event_id,
            {"output_field_key": rcfg["output_field_key"], "components": components, "filters": filters},
        )
        res = await store.compute_weighted_rating(event_id, actor_user_id=human.user_id, pii_cipher=pii_cipher, persist=True)
        cnt = len(res["leaderboard"]) if res else 0
        log_port.emit(
            f"user:{human.user_id}",
            "rating.compute",
            str(event_id),
            "ALLOW",
            {"components": len(components), "participants": cnt},
        )
        return _flash_redirect(f"/admin/ratings/{event_id}", f"Рейтинг пересчитан и сохранён ({cnt} участников)")

    @router.get("/admin/ratings/{event_id}/export.csv")
    async def admin_rating_export_csv(
        event_id: UUID, human: HumanPrincipal = Depends(require_ui_human)
    ) -> Response:
        """Export computed weighted rating leaderboard to CSV with formula-injection protection."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        calc = await store.compute_weighted_rating(event_id, pii_cipher=pii_cipher, persist=False)
        if calc is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Rating event not found")
        comps = calc["components"]
        cols = ["rank", "local_id", "participant", "grade", "region"] + [c["field_key"] for c in comps] + ["total"]
        rows: list[dict[str, Any]] = []
        for item in calc["leaderboard"]:
            row = {
                "rank": item["rank"],
                "local_id": item["local_id"],
                "participant": item["display_label"],
                "grade": item["grade"] or "",
                "region": item["region"] or "",
                "error_reason": item["total"],
            }
            for c in comps:
                row[c["field_key"]] = item["components"].get(c["field_key"], "")
            rows.append(row)
        csv_bytes = build_rejected_csv(cols[:-1], rows).replace(b";error_reason", b";total", 1)
        log_port.emit(f"user:{human.user_id}", "rating.export_csv", str(event_id), "ALLOW", {"rows": len(rows)})
        return Response(
            content=csv_bytes,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="rating_{str(event_id)[:8]}.csv"'},
        )

    return router
