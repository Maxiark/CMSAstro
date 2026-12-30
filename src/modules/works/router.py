"""Works module UI router (events, task matrices, score recording/import, staff, freeze, audit)."""

from __future__ import annotations

import csv
import html
import re
import secrets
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
from src.core.importer import match_rows_to_subjects, parse_tabular_bytes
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


def build_works_router(deps: UiPortalDeps) -> APIRouter:
    """Create Works module sub-router mounted into the unified portal."""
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

    @router.get("/admin/events/{event_id}", response_class=HTMLResponse)
    async def admin_event_detail_page(
        request: Request,
        event_id: UUID,
        tab: str = "scores",
        msg: str = "",
        error: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Works (Работы) management workbench with task-based grading, Excel export/import, and left tab rotation."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not await _can_manage_event(human, event_id):
            log_port.emit(f"user:{human.user_id}", "events.view", str(event_id), "DENY")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        active_tab = tab if tab in {"scores", "participants", "staff", "settings"} else "scores"
        participants = await store.list_event_participants(event_id, pii_cipher=pii_cipher)
        staff = await store.list_event_staff(event_id)
        all_users = await store.list_users_admin() if _is_admin(human) else []
        work_data = await store.get_work_tasks_and_scores(event_id)
        slug = _slugify_metric(str(ev.get("title", "")), "score")
        default_fk = work_data["metric_key"] or f"mod.{ev['module_id']}.{slug}"
        tasks = work_data["tasks"]
        task_scores = work_data["scores"]
        max_total = round(sum(float(t.get("max_score") or 0) for t in tasks), 2)
        work_totals: dict[str, float] = {}
        for p_row in participants:
            lid = p_row["local_id"]
            st_sc = task_scores.get(lid, {})
            if tasks and st_sc:
                work_totals[lid] = round(sum(float(v) for v in st_sc.values()), 2)
            elif p_row.get("primary_score") is not None:
                work_totals[lid] = round(float(p_row["primary_score"]), 2)
            else:
                work_totals[lid] = 0.0
        return _render(
            "admin_event.html",
            await _ctx(
                request,
                human,
                active_nav="admin" if _is_admin(human) else "staff_events",
                active_tab=active_tab,
                ev=ev,
                participants=participants,
                staff=staff,
                all_users=all_users,
                tasks=tasks,
                task_scores=task_scores,
                work_totals=work_totals,
                max_total=max_total,
                default_field_key=default_fk,
                event_staff_roles=EVENT_STAFF_ROLES,
                msg=msg,
                error=error,
            ),
        )

    @router.post("/admin/events/{event_id}/tasks")
    async def admin_event_save_tasks(
        request: Request,
        event_id: UUID,
        tasks_count: int = Form(default=0),
        default_max: float = Form(default=10.0),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Configure tasks (labels & max scores) for a Work event."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        form = await request.form()
        labels = [str(v).strip() for v in form.getlist("task_label")]
        maxes = [str(v).strip() for v in form.getlist("task_max")]
        tasks: list[dict[str, Any]] = []
        if labels:
            for idx, lbl in enumerate(labels):
                if not lbl:
                    continue
                try:
                    ms = float(maxes[idx].replace(",", ".")) if idx < len(maxes) and maxes[idx] else default_max
                except ValueError:
                    ms = default_max
                tasks.append({"task_id": f"t{idx + 1}", "label": lbl, "max_score": ms})
        elif tasks_count > 0:
            n = max(1, min(25, int(tasks_count)))
            for i in range(1, n + 1):
                tasks.append({"task_id": f"t{i}", "label": f"Задача {i}", "max_score": float(default_max)})
        await store.save_work_tasks(event_id, tasks)
        log_port.emit(f"user:{human.user_id}", "events.tasks.save", str(event_id), "ALLOW", {"count": len(tasks)})
        return RedirectResponse(f"/admin/events/{event_id}?tab=scores&msg=Задания+сохранены", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/events/{event_id}/tasks/add")
    async def admin_event_add_task(
        event_id: UUID,
        label: str = Form(default=""),
        max_score: float = Form(default=10.0),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Append a single new task column to a Work event."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        task = await store.add_work_task(event_id, label=label, max_score=max_score)
        log_port.emit(f"user:{human.user_id}", "events.tasks.add", str(event_id), "ALLOW", {"label": task["label"]})
        return RedirectResponse(f"/admin/events/{event_id}?tab=scores&msg=Задача+добавлена", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/events/{event_id}/task-score", response_class=HTMLResponse)
    async def admin_event_set_task_score(
        event_id: UUID,
        local_id: str = Form(...),
        task_id: str = Form(...),
        score: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX endpoint: save one task score, auto-sum total, sync to core.facts, and update total cell."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        val: float | None = None
        if score.strip():
            try:
                val = float(score.strip().replace(",", "."))
            except ValueError:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Некорректный балл") from None
        res = await store.set_work_task_score(
            event_id, local_id=local_id, task_id=task_id, score=val, actor=f"user:{human.user_id}"
        )
        safe_lid = html.escape(str(local_id), quote=True)
        return HTMLResponse(
            f'<span id="work-total-{safe_lid}" hx-swap-oob="true" style="font-weight:700;">{res["total"]}</span>'
            f'<span style="color:var(--green);font-size:11px;">✓</span>'
        )

    @router.get("/admin/events/{event_id}/template.xlsx")
    async def admin_event_download_template_xlsx(
        event_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Download a pre-filled Excel (.xlsx) grading sheet for this Work with task columns."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        import io as _io
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill

        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        participants = await store.list_event_participants(event_id, pii_cipher=pii_cipher)
        work_data = await store.get_work_tasks_and_scores(event_id)
        tasks = work_data["tasks"]
        task_scores = work_data["scores"]

        wb = Workbook()
        ws = wb.active
        ws.title = "Ведомость"
        headers = ["ФИО", "Логин", "Класс"]
        if tasks:
            headers.extend([f"{t['label']} (макс. {t['max_score']})" for t in tasks])
            headers.append("Сумма")
        else:
            headers.append("Балл")
        ws.append(headers)
        fill = PatternFill(start_color="E0E7FF", end_color="E0E7FF", fill_type="solid")
        bold = Font(bold=True)
        for ci in range(1, len(headers) + 1):
            c = ws.cell(row=1, column=ci)
            c.font = bold
            c.fill = fill

        for p_row in participants:
            lid = p_row["local_id"]
            label = str(p_row.get("display_label") or "")
            fio = label.split(" (")[0] if " (" in label else label
            login_val = label.split(" (")[1].rstrip(")") if " (" in label else ""
            row_vals: list[Any] = [fio, login_val, p_row.get("grade") or ""]
            if tasks:
                st = task_scores.get(lid, {})
                for t in tasks:
                    row_vals.append(st.get(t["task_id"], ""))
                row_vals.append(round(sum(float(v) for v in st.values()), 2) if st else "")
            else:
                row_vals.append(p_row.get("primary_score") if p_row.get("primary_score") is not None else "")
            ws.append(row_vals)

        ws.column_dimensions["A"].width = 30
        ws.column_dimensions["B"].width = 18
        ws.column_dimensions["C"].width = 10
        for ci in range(4, len(headers) + 1):
            ws.column_dimensions[chr(64 + ci)].width = 16

        buf = _io.BytesIO()
        wb.save(buf)
        return Response(
            content=buf.getvalue(),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": f'attachment; filename="work_{str(event_id)[:8]}.xlsx"'},
        )

    @router.post("/admin/events/{event_id}/settings")
    async def admin_event_save_settings(
        event_id: UUID,
        title: str = Form(default=""),
        start_date: str = Form(default=""),
        end_date: str = Form(default=""),
        dates: str = Form(default=""),
        metric_key: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Save Work settings: title, dates, and optional custom metric_key override."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.update_event_settings(
            event_id,
            start_date=start_date,
            end_date=end_date,
            dates_label=dates,
            metric_key=metric_key,
            title=title,
        )
        log_port.emit(f"user:{human.user_id}", "events.settings.save", str(event_id), "ALLOW")
        return RedirectResponse(f"/admin/events/{event_id}?tab=settings&msg=Настройки+сохранены", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/events/{event_id}/record-score")
    async def admin_event_record_score(
        event_id: UUID,
        local_id: str = Form(...),
        field_key: str = Form(default="score"),
        score: float = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Record or update a participant's numeric score on a non-camp event."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        res = await store.record_event_score(
            event_id,
            local_id.strip(),
            field_key.strip() or "score",
            score,
            actor_user_id=human.user_id,
            description=f"{ev['title']} (балл)",
        )
        if res is None:
            return _flash_redirect(f"/admin/events/{event_id}", "Не удалось сохранить балл (мероприятие заморожено или участник не найден)")
        log_port.emit(
            f"user:{human.user_id}",
            "events.record_score",
            str(event_id),
            "ALLOW",
            {"local_id": local_id, "field_key": res["field_key"], "score": score},
        )
        return _flash_redirect(f"/admin/events/{event_id}", f"Балл сохранён: {score}")

    @router.post("/admin/events/{event_id}/import-scores")
    async def admin_event_import_scores(
        event_id: UUID,
        metric_suffix: str = Form(default="score"),
        file: UploadFile = File(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Directly upload CSV/XLSX scores pre-bound to this event."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        if ev.get("frozen"):
            return _flash_redirect(f"/admin/events/{event_id}", "Мероприятие заморожено — импорт невозможен")
        raw = await file.read()
        if not raw:
            return _flash_redirect(f"/admin/events/{event_id}", "Загруженный файл пуст")
        filename = (file.filename or "scores.csv").strip()
        try:
            _headers, rows = parse_tabular_bytes(filename, raw)
        except Exception as exc:
            return _flash_redirect(f"/admin/events/{event_id}", f"Ошибка чтения файла: {exc}")

        clean_suffix = _slugify_key(metric_suffix, "score")
        ev_slug = _slugify_key(str(ev["title"]), "event")
        fk = metric_suffix.strip() if metric_suffix.strip().startswith("mod.") else f"mod.{ev['module_id']}.{ev_slug}_{clean_suffix}"

        candidates = await store.list_subjects_for_import()
        match_res = match_rows_to_subjects(rows, candidates)
        saved_cnt = 0
        for item in match_res.matched:
            lid = await store.manual_add_subject(event_id, item["gid"])
            val = item["value"]
            try:
                num_val = float(val)
            except (TypeError, ValueError):
                continue
            await store.record_event_score(
                event_id,
                lid,
                fk,
                num_val,
                actor_user_id=human.user_id,
                description=f"{ev['title']} ({clean_suffix})",
            )
            saved_cnt += 1
        await store.record_import_batch(
            event_id=event_id,
            field_key=fk,
            filename=filename,
            total_rows=match_res.total_rows,
            matched_rows=saved_cnt,
            rejected_rows=len(match_res.rejected),
            created_by=human.user_id,
        )
        log_port.emit(
            f"user:{human.user_id}",
            "events.import_scores",
            str(event_id),
            "ALLOW",
            {"field_key": fk, "matched": saved_cnt, "rejected": len(match_res.rejected)},
        )
        return _flash_redirect(
            f"/admin/events/{event_id}",
            f"Импортировано баллов: {saved_cnt} (отклонено строк: {len(match_res.rejected)})",
        )

    @router.post("/admin/events/{event_id}/staff/add")
    async def admin_event_staff_add(
        event_id: UUID,
        user_id: UUID = Form(...),
        role_code: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Assign staff member to any event (ADMIN only)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        if role_code not in EVENT_STAFF_ROLES:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid event staff role")
        await store.assign_event_role(event_id, user_id, role_code.strip(), {}, human.user_id)
        log_port.emit(f"user:{human.user_id}", "events.staff_add", str(event_id), "ALLOW", {"target_user": str(user_id), "role": role_code})
        return _flash_redirect(f"/admin/events/{event_id}", "Сотрудник назначен на мероприятие")

    @router.post("/admin/events/{event_id}/staff/remove")
    async def admin_event_staff_remove(
        event_id: UUID,
        user_id: UUID = Form(...),
        role_code: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Revoke staff role on any event (ADMIN only)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        await store.revoke_event_role(event_id, user_id, role_code)
        log_port.emit(f"user:{human.user_id}", "events.staff_remove", str(event_id), "ALLOW", {"target_user": str(user_id), "role": role_code})
        return _flash_redirect(f"/admin/events/{event_id}", "Назначение снято")

    @router.post("/admin/events/{event_id}/freeze", response_class=HTMLResponse)
    async def admin_freeze_event(
        request: Request, event_id: UUID, human: HumanPrincipal = Depends(require_ui_human)
    ) -> HTMLResponse:
        """HTMX endpoint: freeze event and return updated table row (ADMIN only)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        ev = await store.freeze_event(event_id)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        log_port.emit(f"user:{human.user_id}", "events.freeze", str(event_id), "ALLOW", {"via": "ui"})
        full_events = [e for e in await store.list_events() if e["event_id"] == event_id]
        row_ev = full_events[0] if full_events else ev
        return _render("partials/event_row.html", await _ctx(request, human, ev=row_ev))

    @router.post("/admin/events/{event_id}/audit-level", response_class=HTMLResponse)
    async def admin_audit_level(
        request: Request,
        event_id: UUID,
        audit_level: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX endpoint: toggle STANDARD/PROTOCOL audit level and return updated row (ADMIN only)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        if audit_level not in {"STANDARD", "PROTOCOL"}:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid audit_level")
        ev = await store.set_event_audit_level(event_id, audit_level)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        log_port.emit(
            f"user:{human.user_id}", "events.audit_level", str(event_id), "ALLOW", {"audit_level": audit_level}
        )
        full_events = [e for e in await store.list_events() if e["event_id"] == event_id]
        row_ev = full_events[0] if full_events else ev
        return _render("partials/event_row.html", await _ctx(request, human, ev=row_ev))

    return router
