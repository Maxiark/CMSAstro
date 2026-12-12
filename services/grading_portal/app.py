"""Standalone Layer-3 Blind Jury Grading Service (SSO via Core /core/auth/introspect, writes via /core/facts/write)."""

from __future__ import annotations

import html
import os
from dataclasses import dataclass, field
from typing import Any, Callable
from uuid import UUID

import httpx
from fastapi import Cookie, FastAPI, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse

JURY_ROLES = frozenset({"JURY", "JURY_MEMBER", "JURY_CHAIR", "SYSTEM_ADMIN"})
CHAIR_ROLES = frozenset({"JURY_CHAIR", "SYSTEM_ADMIN"})


@dataclass
class SubmissionItem:
    """Blind exam submission tracked strictly by event_id + local_id (zero PII/gid)."""

    event_id: str
    local_id: str
    scan_url: str
    task_scores: dict[str, float] = field(default_factory=dict)
    total_score: float = 0.0
    status: str = "UNASSIGNED"  # UNASSIGNED | GRADED | DISPUTED | FINALIZED
    comment: str = ""
    graded_by: str = ""


class CoreApiBridge:
    """Thin HTTP client connecting Layer-3 Grading Portal to Minimal Core API."""

    def __init__(
        self,
        core_url: str,
        module_id: str,
        module_key: str,
        http_client_factory: Callable[[], httpx.AsyncClient] | None = None,
    ) -> None:
        self._core_url = core_url.rstrip("/")
        self._headers = {"X-Module-Id": module_id, "X-Module-Key": module_key}
        self._factory = http_client_factory or (lambda: httpx.AsyncClient(timeout=5.0))

    async def introspect(self, session_cookie: str, event_id: str | None = None) -> dict[str, Any]:
        """Verify human browser session via Core POST /core/auth/introspect."""
        payload: dict[str, Any] = {"session_cookie": session_cookie}
        if event_id:
            payload["event_id"] = event_id
        async with self._factory() as client:
            resp = await client.post(
                f"{self._core_url}/core/auth/introspect",
                headers=self._headers,
                json=payload,
            )
            if resp.status_code != 200:
                return {"active": False, "global_roles": [], "event_roles": [], "local_id": None}
            return dict(resp.json())

    async def write_grade(
        self, event_id: str, local_id: str, total_score: float, review_status: str, acted_by: str
    ) -> tuple[bool, str]:
        """Submit blind grade and review status to Core POST /core/facts/write with jury acted_by."""
        payload = {
            "event_id": event_id,
            "acted_by": acted_by,
            "items": [
                {
                    "local_id": local_id,
                    "field_key": "mod.grading_portal.total_score",
                    "value": total_score,
                    "idempotency_key": f"grade-{event_id}-{local_id}-{review_status}-{total_score}",
                },
                {
                    "local_id": local_id,
                    "field_key": "mod.grading_portal.review_status",
                    "value": review_status,
                    "idempotency_key": f"rstatus-{event_id}-{local_id}-{review_status}-{total_score}",
                },
            ],
        }
        async with self._factory() as client:
            resp = await client.post(
                f"{self._core_url}/core/facts/write",
                headers=self._headers,
                json=payload,
            )
            if resp.status_code == 409 or (resp.status_code == 200 and resp.json().get("frozen_alert")):
                return False, "Мероприятие заморожено (FROZEN) — изменение оценок заблокировано Ядром."
            if resp.status_code != 200:
                return False, f"Ошибка Ядра ({resp.status_code})"
            return True, "Оценка записана в Ядро (протокольный аудит)."


def create_grading_app(
    bridge: CoreApiBridge,
    portal_login_url: str = "/login",
    initial_submissions: list[SubmissionItem] | None = None,
) -> FastAPI:
    """Create standalone Layer-3 Blind Jury Grading FastAPI application."""
    app = FastAPI(title="CMSAstro Blind Jury Grading Portal (Layer 3)", version="1.0.0")
    submissions: dict[tuple[str, str], SubmissionItem] = {
        (s.event_id, s.local_id): s for s in (initial_submissions or [])
    }

    async def _require_jury(
        olympiad_session: str | None = Cookie(default=None),
        event_id: str | None = None,
    ) -> dict[str, Any]:
        if not olympiad_session:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session cookie required")
        info = await bridge.introspect(olympiad_session, event_id=event_id)
        if not info.get("active"):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired or inactive")
        roles = set(info.get("global_roles") or []) | set(info.get("event_roles") or [])
        if not roles.intersection(JURY_ROLES):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="JURY or JURY_CHAIR role required")
        info["all_roles"] = roles
        info["is_chair"] = bool(roles.intersection(CHAIR_ROLES))
        return info

    @app.get("/health")
    async def health() -> dict[str, str]:
        """Liveness probe for Grading Portal container."""
        return {"status": "ok"}

    @app.post("/api/submissions/register")
    async def register_blind_submission(
        event_id: UUID = Form(...),
        local_id: str = Form(...),
        scan_url: str = Form(...),
        olympiad_session: str | None = Cookie(default=None),
    ) -> dict[str, str]:
        """Register a blind scan into the grading queue (JURY_CHAIR or SYSTEM_ADMIN only)."""
        info = await _require_jury(olympiad_session, event_id=str(event_id))
        if not info["is_chair"]:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="JURY_CHAIR required")
        item = SubmissionItem(event_id=str(event_id), local_id=local_id.strip(), scan_url=scan_url.strip())
        submissions[(item.event_id, item.local_id)] = item
        return {"status": "queued", "local_id": item.local_id}

    @app.get("/grading", response_class=HTMLResponse)
    async def grading_queue_page(
        event_id: str = "",
        olympiad_session: str | None = Cookie(default=None),
    ) -> HTMLResponse:
        """Render blind jury work queue (strictly local_id, zero PII/gid)."""
        info = await _require_jury(olympiad_session, event_id=event_id or None)
        rows_html: list[str] = []
        for item in submissions.values():
            if event_id and item.event_id != event_id:
                continue
            badge_cls = "b-ok" if item.status == "FINALIZED" else ("b-red" if item.status == "DISPUTED" else "b-warn")
            safe_lid = html.escape(item.local_id)
            safe_scan = html.escape(item.scan_url)
            safe_comment = html.escape(item.comment)
            chair_btn = (
                f'<form method="post" action="/grading/finalize" style="display:inline">'
                f'<input type="hidden" name="event_id" value="{html.escape(item.event_id)}">'
                f'<input type="hidden" name="local_id" value="{safe_lid}">'
                f'<input type="number" step="0.5" name="final_score" value="{item.total_score}" style="width:72px">'
                f'<button type="submit" class="btn btn--sm btn--primary">Утвердить (Председатель)</button></form>'
                if info["is_chair"]
                else ""
            )
            rows_html.append(
                f"<tr>"
                f"<td><code>{safe_lid}</code><br><a href=\"{safe_scan}\" target=\"_blank\" rel=\"noopener\">Открыть скан ↗</a></td>"
                f"<td><span class=\"badge {badge_cls}\">{html.escape(item.status)}</span><br><small>{safe_comment}</small></td>"
                f"<td><strong>{item.total_score}</strong></td>"
                f"<td>"
                f'<form method="post" action="/grading/score" style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">'
                f'<input type="hidden" name="event_id" value="{html.escape(item.event_id)}">'
                f'<input type="hidden" name="local_id" value="{safe_lid}">'
                f'<input type="number" step="0.5" name="task_1" placeholder="З1" style="width:58px">'
                f'<input type="number" step="0.5" name="task_2" placeholder="З2" style="width:58px">'
                f'<input type="number" step="0.5" name="task_3" placeholder="З3" style="width:58px">'
                f'<input type="text" name="comment" value="{safe_comment}" placeholder="Комментарий">'
                f'<button type="submit" name="action" value="grade" class="btn btn--sm btn--primary">Оценить</button>'
                f'<button type="submit" name="action" value="dispute" class="btn btn--sm btn--danger">Спорная</button>'
                f"</form>{chair_btn}</td></tr>"
            )
        body = "".join(rows_html) or '<tr><td colspan="4">Очередь сканов пуста.</td></tr>'
        role_label = "Председатель жюри" if info["is_chair"] else "Член жюри"
        page = (
            "<!DOCTYPE html><html lang=\"ru\"><head><meta charset=\"utf-8\">"
            "<title>Слепая проверка работ — CMSAstro</title>"
            "<style>body{font-family:sans-serif;background:#f4f6fa;margin:0;padding:20px;color:#0f172a}"
            ".card{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:18px;max-width:1100px;margin:0 auto}"
            "table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:8px;border-bottom:1px solid #e2e8f0;text-align:left}"
            ".badge{padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}"
            ".b-ok{background:#f0fdf4;color:#15803d}.b-warn{background:#fffbeb;color:#b45309}.b-red{background:#fef2f2;color:#b91c1c}"
            ".btn{padding:5px 10px;border-radius:7px;border:1px solid #cbd5e1;background:#fff;cursor:pointer;font-weight:600}"
            ".btn--primary{background:#2563eb;color:#fff;border-color:#2563eb}.btn--danger{background:#fef2f2;color:#b91c1c;border-color:#fecaca}"
            "</style></head><body><div class=\"card\">"
            f"<h2>Слепая проверка сканов ({role_label})</h2>"
            f"<p style=\"font-size:13px;color:#475569\">Работа ведётся строго по <code>local_id</code> (без ФИО и gid). "
            f"<a href=\"{html.escape(portal_login_url)}\">← Вернуться в портал</a></p>"
            f"<table><thead><tr><th>Код / Скан</th><th>Статус</th><th>Итог</th><th>Оценка по задачам</th></tr></thead>"
            f"<tbody>{body}</tbody></table></div></body></html>"
        )
        return HTMLResponse(page)

    @app.post("/grading/score")
    async def submit_jury_score(
        request: Request,
        event_id: str = Form(...),
        local_id: str = Form(...),
        task_1: float = Form(default=0.0),
        task_2: float = Form(default=0.0),
        task_3: float = Form(default=0.0),
        comment: str = Form(default=""),
        action: str = Form(default="grade"),
        olympiad_session: str | None = Cookie(default=None),
    ) -> RedirectResponse:
        """Record blind jury task scores or escalate submission to DISPUTED."""
        info = await _require_jury(olympiad_session, event_id=event_id)
        item = submissions.get((event_id, local_id))
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Submission not found")
        total = round(task_1 + task_2 + task_3, 2)
        new_status = "DISPUTED" if action == "dispute" else "GRADED"
        acted_by = f"jury:{info.get('local_id') or 'staff'}"
        ok, err_msg = await bridge.write_grade(event_id, local_id, total, new_status, acted_by)
        if not ok:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=err_msg)
        item.task_scores = {"task_1": task_1, "task_2": task_2, "task_3": task_3}
        item.total_score = total
        item.status = new_status
        item.comment = comment.strip()
        item.graded_by = acted_by
        return RedirectResponse(f"/grading?event_id={event_id}", status_code=status.HTTP_303_SEE_OTHER)

    @app.post("/grading/finalize")
    async def chair_finalize_score(
        event_id: str = Form(...),
        local_id: str = Form(...),
        final_score: float = Form(...),
        olympiad_session: str | None = Cookie(default=None),
    ) -> RedirectResponse:
        """Allow JURY_CHAIR or SYSTEM_ADMIN to finalize a disputed or graded score."""
        info = await _require_jury(olympiad_session, event_id=event_id)
        if not info["is_chair"]:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="JURY_CHAIR required")
        item = submissions.get((event_id, local_id))
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Submission not found")
        acted_by = f"chair:{info.get('local_id') or 'admin'}"
        ok, err_msg = await bridge.write_grade(event_id, local_id, round(final_score, 2), "FINALIZED", acted_by)
        if not ok:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=err_msg)
        item.total_score = round(final_score, 2)
        item.status = "FINALIZED"
        item.graded_by = acted_by
        return RedirectResponse(f"/grading?event_id={event_id}", status_code=status.HTTP_303_SEE_OTHER)

    return app


def _lazy_grading_app() -> FastAPI:
    """Create production Grading Portal app when launched by uvicorn."""
    bridge = CoreApiBridge(
        core_url=os.environ.get("CORE_API_URL", "http://cmsastro-core:8000"),
        module_id=os.environ.get("CORE_MODULE_ID", "grading_portal"),
        module_key=os.environ["CORE_MODULE_KEY"],
    )
    return create_grading_app(bridge=bridge, portal_login_url=os.environ.get("PORTAL_URL", "https://cms.v.maxiark.ru"))
