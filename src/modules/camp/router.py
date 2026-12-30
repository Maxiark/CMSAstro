"""Camp module UI router (selection, timetable, groups, plusnik, housing, headcount, forms, portal)."""

from __future__ import annotations

import csv
import html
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

from src.core.db import HumanPrincipal, PROFILE_LINKED_FIELDS, REUSABLE_DOC_KEYS, _normalize_reusable_doc_key, _parse_plusnik_mark_value, _sheet_problem_max, compute_camp_social_scores
from src.core.importer import build_rejected_csv, match_rows_to_subjects, parse_tabular_bytes
from src.drivers.file_vault import FileExpiredError
from src.ui.shared import (
    ALLOWED_SCAN_EXTS,
    CAMP_DOC_SLOTS,
    CAMP_ADMIN_STATUS_LABELS,
    CAMP_STATUS_LABELS,
    validate_question_value,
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
    get_meal_cutoffs,
    get_site_now,
    validate_profile_fields,
)
from src.modules.camp import schedule as camp_schedule


def build_camp_router(deps: UiPortalDeps) -> APIRouter:
    """Create Camp module sub-router mounted into the unified portal."""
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

    async def _camp_mapped_roles(human: HumanPrincipal, event_id: UUID) -> set[str]:
        """Resolve mapped camp role set (ADMIN, CURATOR, COUNSELOR, JURY, TEACHER) for human."""
        if _is_admin(human):
            return {"ADMIN"}
        staff_list = await store.list_event_staff(event_id)
        raw_roles = {str(s.get("role_code") or "").upper() for s in staff_list if str(s.get("user_id")) == str(human.user_id)}
        mapped_roles: set[str] = set()
        for r in raw_roles | set(human.global_roles):
            if r in {"ADMIN", "SYSTEM_ADMIN", "SITE_ADMIN", "EVENT_ORGANIZER", "VENUE_ADMIN"}:
                mapped_roles.add("ADMIN")
            elif r in {"CURATOR", "CAMP_CURATOR"}:
                mapped_roles.add("CURATOR")
            elif r in {"COUNSELOR", "VOZHATY", "TEAM_LEADER"}:
                mapped_roles.add("COUNSELOR")
            elif r in {"JURY", "JURY_CHAIR"}:
                mapped_roles.add("JURY")
            elif r in {"TEACHER", "STAFF"}:
                mapped_roles.add("TEACHER")
        if not mapped_roles:
            mapped_roles.add("TEACHER")
        return mapped_roles

    async def _camp_user_perms(human: HumanPrincipal, event_id: UUID) -> dict[str, str]:
        """Resolve effective section -> level ('none'|'view'|'edit') for human on a camp event."""
        matrix = await store.get_camp_permissions(event_id)
        if _is_admin(human):
            return {sec: "edit" for sec in matrix}
        mapped_roles = await _camp_mapped_roles(human, event_id)
        rank = {"none": 0, "view": 1, "edit": 2}
        eff: dict[str, str] = {}
        for sec, role_map in matrix.items():
            best = "none"
            for mr in mapped_roles:
                lvl = role_map.get(mr, "none")
                if rank.get(lvl, 0) > rank.get(best, 0):
                    best = lvl
            eff[sec] = best
        return eff

    async def _require_camp_perm(human: HumanPrincipal, event_id: UUID, section: str, mode: str = "edit") -> None:
        """Enforce granular camp section permissions on backend endpoints (prevents bypassing UI tab visibility)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        if _is_admin(human):
            return
        perms = await _camp_user_perms(human, event_id)
        lvl = perms.get(section, "none")
        if mode == "view" and lvl not in {"view", "edit"}:
            log_port.emit(f"user:{human.user_id}", f"camp.perm.{section}", str(event_id), "DENY", {"mode": mode, "level": lvl})
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Недостаточно прав для просмотра этого раздела сборов")
        if mode == "edit" and lvl != "edit":
            log_port.emit(f"user:{human.user_id}", f"camp.perm.{section}", str(event_id), "DENY", {"mode": mode, "level": lvl})
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Недостаточно прав для редактирования этого раздела сборов")

    def _validate_scan_magic_bytes(ext: str, content: bytes) -> bool:
        """Verify file header magic bytes match the declared extension (PDF, JPEG, PNG)."""
        if ext == ".pdf":
            return content.startswith(b"%PDF-")
        if ext in {".jpg", ".jpeg"}:
            return content.startswith(b"\xff\xd8\xff")
        if ext == ".png":
            return content.startswith(b"\x89PNG\r\n\x1a\n")
        return False

    @router.get("/admin/camps/{event_id}", response_class=HTMLResponse)
    async def admin_camp_page(
        request: Request,
        event_id: UUID,
        tab: str = "docs",
        sheet_id: str = "",
        group_filter: str = "",
        grade_filter: str = "",
        sort_by: str = "name",
        score_metric: str = "",
        score_min: str = "",
        score_max: str = "",
        day_filter: str = "",
        msg: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Render Training Camp unified left-sidebar control console."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not await _can_manage_event(human, event_id):
            log_port.emit(f"user:{human.user_id}", "camp.view", str(event_id), "DENY")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        mapped_roles = await _camp_mapped_roles(human, event_id)
        is_curator_or_admin = bool(mapped_roles & {"ADMIN", "CURATOR"})
        is_counselor_or_curator = bool(mapped_roles & {"ADMIN", "CURATOR", "COUNSELOR"})
        active_tab = tab if tab in {"participants", "docs", "schedule", "groups", "grades", "housing", "headcount", "summary", "selection", "mailings", "announcements", "form", "settings", "social"} else "docs"
        if active_tab == "social" and not is_counselor_or_curator:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Social rating and remarks are restricted to curators and counselors")
        apps = await store.list_camp_applications(event_id, pii_cipher=pii_cipher)
        scores_map = await store.list_camp_scores(event_id)
        camp_sheet = await store.get_camp_sheet(event_id, pii_cipher=pii_cipher)
        sheet_by_lid = {r["local_id"]: r.get("cells") or {} for r in camp_sheet.get("rows") or []}
        for a in apps:
            sc = scores_map.get(a["local_id"], {"tours": {}, "total": 0.0})
            a["scores"] = sc["tours"]
            a["total_score"] = sc["total"]
            cells = sheet_by_lid.get(a["local_id"], {})
            a["study_group"] = str(cells.get("study_group") or "").strip()
            a["room"] = str(cells.get("room") or "").strip()
        counts = {
            st: sum(1 for a in apps if a["status"] == st)
            for st in (
                "SELECTED",
                "INVITED",
                "REMINDED",
                "DOCS_UPLOADED",
                "DOCS_REJECTED",
                "CONFIRMED",
                "CHECKED_IN",
                "DEPARTED",
                "DECLINED",
            )
        }
        staff = await store.list_event_staff(event_id)
        all_users = await store.list_users_admin() if _is_admin(human) else []
        event_info = await store.get_event_info(event_id)
        rating_metrics = await store.list_available_rating_metrics()
        form_config = await store.get_camp_form_config(event_id)
        announcements = await store.list_camp_announcements(event_id)
        _site_hc = await store.get_site_settings()
        hc_report = await store.get_camp_headcount(
            event_id,
            pii_cipher=pii_cipher,
            now_local=get_site_now(_site_hc),
            meal_cutoffs=get_meal_cutoffs(_site_hc),
        )
        headcount_now = dict(hc_report["now"])
        _person_labels: dict[str, str] = {}
        for _st in hc_report.get("students") or []:
            _lk = str(_st.get("local_id") or "")
            if _lk:
                _person_labels[_lk] = str(_st.get("display_label") or _st.get("full_name") or _lk)
        _actor_labels: dict[str, str] = {}
        for _sf in hc_report.get("staff") or []:
            _uid_s = str(_sf.get("user_id") or "")
            _lbl = str(_sf.get("login") or _uid_s)
            if _uid_s:
                _person_labels[_uid_s] = _lbl
                _actor_labels[_uid_s] = _lbl
                _actor_labels[f"user:{_uid_s}"] = _lbl
        for _u in all_users:
            _uid_s = str(_u.get("user_id") or "")
            _lbl = str(_u.get("full_name") or _u.get("login") or _uid_s)
            if _u.get("full_name") and _u.get("login"):
                _lbl = f"{_u['full_name']} ({_u['login']})"
            if _uid_s:
                _actor_labels[_uid_s] = _lbl
                _actor_labels[f"user:{_uid_s}"] = _lbl
        for _stf in staff:
            _uid_s = str(_stf.get("user_id") or "")
            if _uid_s and _uid_s not in _actor_labels:
                _lbl = str(_stf.get("login") or _uid_s)
                _actor_labels[_uid_s] = _lbl
                _actor_labels[f"user:{_uid_s}"] = _lbl
        if human:
            _h_uid = str(human.user_id)
            _actor_labels.setdefault(_h_uid, human.login)
            _actor_labels.setdefault(f"user:{_h_uid}", human.login)
        for _lg in hc_report.get("presence_log") or []:
            _pk = str(_lg.get("person_key") or "")
            _lg["person_label"] = _person_labels.get(_pk, _pk or "—")
            _raw_act = str(_lg.get("actor") or "")
            _lg["actor_label"] = _actor_labels.get(
                _raw_act,
                _actor_labels.get(_raw_act.removeprefix("user:"), _raw_act or "—"),
            )
        schedule_slots = await store.get_camp_schedule(event_id)
        event_cfg = await store.get_event_config(event_id)
        timetable = dict(event_cfg.get("timetable") or {"days": {}})
        tt_days = timetable.get("days") or {}
        tt_day_keys = sorted(tt_days.keys())
        tt_meta = camp_schedule.build_camp_days_timeline(event_cfg, timetable)
        active_day_key = day_filter if (day_filter and day_filter in tt_days) else (tt_meta["default_open_key"] or (tt_day_keys[0] if tt_day_keys else ""))
        active_day = tt_days.get(active_day_key) if active_day_key else None
        study_groups = await store.list_camp_groups(event_id)
        plusnik = await store.get_camp_plusnik(event_id)

        group_names = [g["name"] for g in study_groups]
        for a in apps:
            if a["study_group"] and a["study_group"] not in group_names:
                group_names.append(a["study_group"])
        metric_scores_map: dict[UUID, float] = {}
        if score_metric.strip():
            metric_scores_map = await store.get_metric_scores_by_gid(score_metric.strip())
            for a in apps:
                agid = await store.resolve_local_id_to_gid(event_id, a["local_id"])
                a["metric_score"] = metric_scores_map.get(agid) if agid is not None else None
        else:
            for a in apps:
                a["metric_score"] = None

        def _parse_opt_f(v: str) -> float | None:
            s = v.strip().replace(",", ".")
            if not s:
                return None
            try:
                return float(s)
            except ValueError:
                return None

        s_min_val = _parse_opt_f(score_min)
        s_max_val = _parse_opt_f(score_max)

        def _filter_sort_apps(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
            out = list(items)
            if grade_filter.strip():
                out = [x for x in out if str(x.get("grade") or "") == grade_filter.strip()]
            if score_metric.strip():
                if s_min_val is not None:
                    out = [x for x in out if x.get("metric_score") is not None and float(x["metric_score"]) >= s_min_val]
                if s_max_val is not None:
                    out = [x for x in out if x.get("metric_score") is not None and float(x["metric_score"]) <= s_max_val]
            if sort_by == "name_desc":
                out.sort(key=lambda x: str(x.get("full_name") or x.get("display_label") or ""), reverse=True)
            elif sort_by == "grade":
                out.sort(key=lambda x: (int(x.get("grade") or 99), str(x.get("full_name") or x.get("display_label") or "")))
            elif sort_by == "grade_desc":
                out.sort(key=lambda x: (-int(x.get("grade") or 0), str(x.get("full_name") or x.get("display_label") or "")))
            elif sort_by == "region":
                out.sort(key=lambda x: (str(x.get("region") or ""), str(x.get("full_name") or "")))
            elif sort_by == "region_desc":
                out.sort(key=lambda x: (str(x.get("region") or ""), str(x.get("full_name") or "")), reverse=True)
            elif sort_by == "group":
                out.sort(key=lambda x: (str(x.get("study_group") or "яяя"), str(x.get("full_name") or "")))
            elif sort_by == "score_desc":
                out.sort(key=lambda x: (-(float(x["metric_score"]) if x.get("metric_score") is not None else -1e9), str(x.get("full_name") or "")))
            elif sort_by == "score_asc":
                out.sort(key=lambda x: ((float(x["metric_score"]) if x.get("metric_score") is not None else 1e9), str(x.get("full_name") or "")))
            else:
                out.sort(key=lambda x: str(x.get("full_name") or x.get("display_label") or ""))
            return out

        available_grades = sorted({int(a["grade"]) for a in apps if a.get("grade") is not None})
        filtered_apps_for_groups = _filter_sort_apps(apps)
        groups_roster: dict[str, list[dict[str, Any]]] = {gn: [] for gn in group_names}
        unassigned_group: list[dict[str, Any]] = []
        for a in filtered_apps_for_groups:
            if a["study_group"]:
                groups_roster.setdefault(a["study_group"], []).append(a)
            else:
                unassigned_group.append(a)

        rooms_map: dict[str, list[dict[str, Any]]] = {}
        unassigned_rooms: list[dict[str, Any]] = []
        for a in apps:
            if a["room"]:
                rooms_map.setdefault(a["room"], []).append(a)
            else:
                unassigned_rooms.append(a)
        sorted_rooms = sorted(rooms_map.items(), key=lambda kv: kv[0])

        schedule_days = sorted({str(s.get("day") or "") for s in schedule_slots if s.get("day")})
        filtered_slots = (
            [s for s in schedule_slots if s.get("day") == day_filter]
            if day_filter
            else schedule_slots
        )

        plusnik_sheets = plusnik.get("sheets") or []
        eff_pgroup = group_filter.strip()
        if eff_pgroup == "__all__":
            eff_pgroup = ""
        if not eff_pgroup and group_names:
            eff_pgroup = group_names[0]
        plusnik_needs_groups = (len(study_groups) == 0 and len(plusnik_sheets) == 0)
        # Include students currently in eff_pgroup OR transferred students who actually have >=1 non-empty mark in its sheets
        if eff_pgroup:
            group_history = await store.get_camp_group_history(event_id)
            grp_sheet_ids = {
                sh["sheet_id"] for sh in plusnik_sheets
                if str(sh.get("group_name") or "").strip() == eff_pgroup
            }
            shared_sheet_ids = {
                sh["sheet_id"] for sh in plusnik_sheets
                if not str(sh.get("group_name") or "").strip()
            }
            marks_all = plusnik.get("marks") or {}
            lids_with_grp_marks: set[str] = set()
            for gsid in grp_sheet_ids:
                for lid, pmap in (marks_all.get(gsid) or {}).items():
                    if any(str(v or "").strip() != "" for v in (pmap or {}).values()):
                        lids_with_grp_marks.add(lid)
            lids_with_shared_marks: set[str] = set()
            for ssid in shared_sheet_ids:
                for lid, pmap in (marks_all.get(ssid) or {}).items():
                    if any(str(v or "").strip() != "" for v in (pmap or {}).values()):
                        lids_with_shared_marks.add(lid)
            plusnik_apps = [
                a for a in apps
                if (a["study_group"] == eff_pgroup)
                or (a["local_id"] in lids_with_grp_marks)
                or (eff_pgroup in (group_history.get(a["local_id"]) or []) and a["local_id"] in lids_with_shared_marks)
            ]
        else:
            plusnik_apps = list(apps)
        plusnik_matrix = _build_plusnik_matrix(plusnik, plusnik_apps, study_group_filter=eff_pgroup)
        active_sheet = None
        if plusnik_matrix["sheets"]:
            active_sheet = next((s for s in plusnik_matrix["sheets"] if s["sheet_id"] == sheet_id), plusnik_matrix["sheets"][0])
        plusnik_marks = (plusnik.get("marks") or {}).get(active_sheet["sheet_id"], {}) if active_sheet else {}
        camp_perms = await _camp_user_perms(human, event_id)
        camp_perms_matrix = await store.get_camp_permissions(event_id)
        base_share_token = await store.get_camp_base_token(event_id)
        camp_surveys = await store.list_camp_surveys(event_id)
        doc_originals = await store.get_camp_doc_originals(event_id)
        staff_candidates = await store.search_staff_candidates("") if _is_admin(human) else []
        plusnik_totals: dict[str, float] = {}
        if active_sheet:
            asid = active_sheet["sheet_id"]
            for r in plusnik_matrix["rows"]:
                plusnik_totals[r["local_id"]] = r["sheets"].get(asid, {}).get("total", 0.0)

        raw_social = await store.list_camp_social_entries(event_id) if is_counselor_or_curator else []
        if is_curator_or_admin:
            social_entries_view = raw_social
            social_scores_view = compute_camp_social_scores(raw_social, base_score=100)
        elif is_counselor_or_curator:
            # Counselors see remarks only — strictly no numeric deltas or social rating scores
            social_entries_view = [
                {
                    "entry_id": e["entry_id"],
                    "local_id": e["local_id"],
                    "reason": e["reason"],
                    "author_login": e.get("author_login", ""),
                    "created_at": e.get("created_at", ""),
                    "cancelled_at": e.get("cancelled_at", ""),
                }
                for e in raw_social
                if not e.get("cancelled_at")
            ]
            social_scores_view = {}
        else:
            social_entries_view = []
            social_scores_view = {}

        delivery_tickets: list[dict[str, Any]] = []
        selected_recipients: list[dict[str, Any]] = []
        invited_recipients: list[dict[str, Any]] = []
        mailing_stats: dict[str, int] = {"PENDING": 0, "RETRY": 0, "SENT": 0, "DEAD_LETTER": 0, "CANCELLED": 0}
        if active_tab == "mailings":
            delivery_tickets = await store.list_event_delivery_tickets(event_id, pii_cipher=pii_cipher, limit=250)
            for dt in delivery_tickets:
                st_key = str(dt.get("status") or "PENDING")
                mailing_stats[st_key] = mailing_stats.get(st_key, 0) + 1
            for a in apps:
                st_a = str(a.get("status") or "")
                if st_a in {"SELECTED", "INVITED", "REMINDED"}:
                    agid = a.get("gid") or await store.resolve_local_id_to_gid(event_id, a["local_id"])
                    contacts = await store.get_subject_contacts(agid, pii_cipher=pii_cipher) if agid else {}
                    rec = {
                        "local_id": a["local_id"],
                        "display_label": a.get("full_name") or a.get("display_label") or a.get("login") or a["local_id"],
                        "grade": a.get("grade"),
                        "status": st_a,
                        "channels": [ch for ch in ("TG", "VK", "EMAIL", "MAX") if contacts.get(ch)],
                    }
                    if st_a == "SELECTED":
                        selected_recipients.append(rec)
                    else:
                        invited_recipients.append(rec)

        staff_roles = ["TEAM_LEADER", "CAMP_CURATOR", "JURY", "JURY_CHAIR", "VENUE_ADMIN", "EVENT_ORGANIZER"]
        return _render(
            "admin_camp.html",
            await _ctx(
                request,
                human,
                active_nav="admin" if _is_admin(human) else "staff_events",
                active_tab=active_tab,
                event=ev,
                event_info=event_info,
                rating_metrics=rating_metrics,
                form_config=form_config,
                announcements=announcements,
                headcount_now=headcount_now,
                apps=apps,
                counts=counts,
                staff=staff,
                all_users=all_users,
                staff_roles=staff_roles,
                schedule_slots=filtered_slots,
                all_schedule_slots_count=len(schedule_slots) + len(tt_days),
                schedule_days=schedule_days,
                day_filter=day_filter,
                tt_days=tt_days,
                tt_day_keys=tt_day_keys,
                tt_timeline=tt_meta["timeline"],
                tt_created_days=tt_meta["created_days"],
                tt_has_template=tt_meta["has_template"],
                active_day_key=active_day_key,
                active_day=active_day,
                tt_groups=group_names or ["Группа 1", "Группа 2", "Группа 3"],
                study_groups=study_groups,
                group_names=group_names,
                groups_roster=groups_roster,
                unassigned_group=unassigned_group,
                sorted_rooms=sorted_rooms,
                unassigned_rooms=unassigned_rooms,
                plusnik_sheets=plusnik_sheets,
                active_sheet=active_sheet,
                plusnik_marks=plusnik_marks,
                plusnik_apps=plusnik_apps,
                plusnik_totals=plusnik_totals,
                plusnik_matrix=plusnik_matrix,
                plusnik_needs_groups=plusnik_needs_groups,
                profile_linked_fields=PROFILE_LINKED_FIELDS,
                reusable_doc_keys=REUSABLE_DOC_KEYS,
                hc=hc_report,
                camp_sheet=camp_sheet,
                available_grades=available_grades,
                grade_filter=grade_filter,
                sort_by=sort_by,
                group_filter=eff_pgroup,
                score_metric=score_metric,
                score_min=score_min,
                score_max=score_max,
                filtered_apps_for_groups=filtered_apps_for_groups,
                camp_perms=camp_perms,
                camp_perms_matrix=camp_perms_matrix,
                base_share_token=base_share_token,
                camp_surveys=camp_surveys,
                doc_originals=doc_originals,
                staff_candidates=staff_candidates,
                camp_admin_status_labels=CAMP_ADMIN_STATUS_LABELS,
                is_curator_or_admin=is_curator_or_admin,
                is_counselor_or_curator=is_counselor_or_curator,
                name_by_local_id={str(a["local_id"]): (a.get("full_name") or a.get("display_label") or a.get("login") or str(a["local_id"])) for a in apps},
                social_entries=social_entries_view,
                social_scores=social_scores_view,
                delivery_tickets=delivery_tickets,
                selected_recipients=selected_recipients,
                invited_recipients=invited_recipients,
                mailing_stats=mailing_stats,
                msg=msg,
            ),
        )

    # --- Wave 13B: Camp Workspaces (Schedule, Groups, Plusnik, Housing) ---

    @router.post("/admin/camps/{event_id}/schedule/save")
    async def admin_camp_schedule_save(
        event_id: UUID,
        day: str = Form(...),
        time_range: str = Form(...),
        group_name: str = Form(default="Все группы"),
        subject: str = Form(...),
        teacher: str = Form(default=""),
        room: str = Form(default=""),
        note: str = Form(default=""),
        slot_id: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Create or update a camp schedule slot."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.upsert_camp_schedule_slot(
            event_id, day=day, time_range=time_range, group_name=group_name,
            subject=subject, teacher=teacher, room=room, note=note, slot_id=slot_id,
        )
        log_port.emit(f"user:{human.user_id}", "camp.schedule.save", str(event_id), "ALLOW", {"day": day, "group": group_name})
        return RedirectResponse(f"/admin/camps/{event_id}?tab=schedule&msg=Занятие+сохранено", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/schedule/delete")
    async def admin_camp_schedule_delete(
        event_id: UUID,
        slot_id: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Delete a camp schedule slot."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.delete_camp_schedule_slot(event_id, slot_id)
        log_port.emit(f"user:{human.user_id}", "camp.schedule.delete", str(event_id), "ALLOW", {"slot_id": slot_id})
        return RedirectResponse(f"/admin/camps/{event_id}?tab=schedule&msg=Занятие+удалено", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/timetable/init-day")
    async def admin_camp_timetable_init_day(
        request: Request,
        event_id: UUID,
        day_key: str = Form(...),
        day_label: str = Form(default=""),
        pairs_count: int = Form(default=5),
        source_day_key: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Create a camp day timetable from a copied day, saved camp template, or built-in template."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        if source_day_key.strip():
            await camp_schedule.init_day_from_template_or_copy(
                store, event_id, day_key=day_key, day_label=day_label, source_day_key=source_day_key
            )
        else:
            form = await request.form()
            pair_times = [str(form.get(f"pair_time_{i}") or "").strip() for i in range(1, 7)]
            if any(pair_times) or pairs_count != 5:
                await store.init_camp_timetable_day(
                    event_id, day_key=day_key, day_label=day_label, pairs_count=pairs_count, pair_times=pair_times
                )
            else:
                await camp_schedule.init_day_from_template_or_copy(
                    store, event_id, day_key=day_key, day_label=day_label
                )
        return RedirectResponse(f"/admin/camps/{event_id}?tab=schedule&day_filter={day_key}&msg=Расписание+дня+создано#day-{day_key}", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/timetable/save-day")
    async def admin_camp_timetable_save_day(
        request: Request,
        event_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> JSONResponse:
        """Bulk-save all rows and cells (including edited common rows and colspan) of a camp day."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        payload = await request.json()
        day_key = str(payload.get("day_key") or "").strip()
        rows_payload = payload.get("rows") if isinstance(payload.get("rows"), list) else []
        if not day_key:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="day_key required")
        study_groups = await store.list_camp_groups(event_id)
        gnames = [g["name"] for g in study_groups] or ["Группа 1", "Группа 2", "Группа 3"]
        await camp_schedule.save_day_bulk(store, event_id, day_key=day_key, rows_payload=rows_payload, group_names=gnames)
        log_port.emit(f"user:{human.user_id}", "camp.timetable.save_day", str(event_id), "ALLOW", {"day_key": day_key})
        return JSONResponse({"ok": True, "day_key": day_key})

    @router.post("/admin/camps/{event_id}/timetable/save-template")
    async def admin_camp_timetable_save_template(
        event_id: UUID,
        day_key: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Save a day's row structure (with empty subjects/teachers) as the reusable camp schedule template."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await camp_schedule.save_day_as_template(store, event_id, day_key=day_key)
        return RedirectResponse(f"/admin/camps/{event_id}?tab=schedule&day_filter={day_key}&msg=Шаблон+дня+сохранён+для+всех+дней#day-{day_key}", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/timetable/toggle-ready")
    async def admin_camp_timetable_toggle_ready(
        event_id: UUID,
        day_key: str = Form(...),
        is_ready: str = Form(default="1"),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Toggle whether a camp day's schedule is ready/published for students."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        ready_flag = str(is_ready).strip().lower() in ("1", "true", "yes", "on")
        await camp_schedule.toggle_day_ready(store, event_id, day_key=day_key, is_ready=ready_flag)
        log_port.emit(
            f"user:{human.user_id}",
            "camp.timetable.toggle_ready",
            str(event_id),
            "ALLOW",
            {"day_key": day_key, "is_ready": ready_flag},
        )
        msg_txt = "Расписание+опубликовано+для+участников" if ready_flag else "Расписание+переведено+в+черновик"
        return RedirectResponse(
            f"/admin/camps/{event_id}?tab=schedule&day_filter={day_key}&msg={msg_txt}#day-{day_key}",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    @router.post("/admin/camps/{event_id}/timetable/swap")
    async def admin_camp_timetable_swap(
        event_id: UUID,
        day_key: str = Form(...),
        row_id: str = Form(...),
        group_idx: int = Form(...),
        direction: str = Form(default=""),
        target_row_id: str = Form(default=""),
        target_group_idx: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> JSONResponse:
        """Swap a pair cell (or merged colspan block) vertically or horizontally via arrows or drag-and-drop."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        study_groups = await store.list_camp_groups(event_id)
        group_names = [g["name"] for g in study_groups] or ["Группа 1", "Группа 2", "Группа 3"]
        tgt_gidx = int(target_group_idx.strip()) if target_group_idx.strip().isdigit() else None
        ok = await camp_schedule.swap_pair_cells(
            store,
            event_id,
            day_key=day_key,
            row_id=row_id,
            group_idx=group_idx,
            group_names=group_names,
            direction=direction.strip(),
            target_row_id=target_row_id.strip(),
            target_group_idx=tgt_gidx,
        )
        return JSONResponse({"ok": ok})

    @router.post("/admin/camps/{event_id}/timetable/cell")
    async def admin_camp_timetable_cell(
        event_id: UUID,
        day_key: str = Form(...),
        row_id: str = Form(...),
        group_name: str = Form(...),
        subject: str = Form(default=""),
        teacher: str = Form(default=""),
        room: str = Form(default=""),
        span: int = Form(default=1),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Save one 3-line cell (subject, teacher, room, optional colspan) in the camp timetable matrix."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.update_camp_timetable_cell(
            event_id, day_key=day_key, row_id=row_id, group_name=group_name,
            subject=subject, teacher=teacher, room=room, span=span,
        )
        return RedirectResponse(f"/admin/camps/{event_id}?tab=schedule&day_filter={day_key}&msg=Ячейка+сохранена", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/timetable/row")
    async def admin_camp_timetable_row(
        event_id: UUID,
        day_key: str = Form(...),
        row_id: str = Form(default=""),
        kind: str = Form(default="pair"),
        label: str = Form(default=""),
        time_str: str = Form(default=""),
        title: str = Form(default=""),
        delete: str = Form(default=""),
        action: str = Form(default=""),
        insert_at: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Add, reorder, insert at position, update, or delete a row in the camp timetable."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        ins_idx = int(insert_at) if insert_at.strip().isdigit() else None
        await store.update_camp_timetable_row(
            event_id, day_key=day_key, row_id=row_id, kind=kind,
            label=label, time_str=time_str, title=title, delete=bool(delete),
            action=action.strip(), insert_at=ins_idx,
        )
        return RedirectResponse(f"/admin/camps/{event_id}?tab=schedule&day_filter={day_key}&msg=Расписание+обновлено", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/groups/save")
    async def admin_camp_group_save(
        event_id: UUID,
        name: str = Form(...),
        curator: str = Form(default=""),
        room: str = Form(default=""),
        note: str = Form(default=""),
        group_id: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Create or update a study group for a camp."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.save_camp_group(event_id, name=name, curator=curator, room=room, note=note, group_id=group_id)
        log_port.emit(f"user:{human.user_id}", "camp.group.save", str(event_id), "ALLOW", {"name": name})
        return RedirectResponse(f"/admin/camps/{event_id}?tab=groups&msg=Группа+сохранена", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/groups/delete")
    async def admin_camp_group_delete(
        event_id: UUID,
        group_id: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Delete a study group definition."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.delete_camp_group(event_id, group_id)
        return RedirectResponse(f"/admin/camps/{event_id}?tab=groups&msg=Группа+удалена", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/groups/assign")
    async def admin_camp_group_assign(
        request: Request,
        event_id: UUID,
        local_id: str = Form(...),
        group_name: str = Form(default=""),
        grade_filter: str = Form(default=""),
        sort_by: str = Form(default="name"),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Assign or move a camp participant to a study group (HTMX zero-jump or redirect)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.set_camp_sheet_cell(event_id, local_id, "study_group", group_name.strip())
        log_port.emit(f"user:{human.user_id}", "camp.group.assign", str(event_id), "ALLOW", {"local_id": local_id, "group": group_name})
        if request.headers.get("HX-Request", "").lower() == "true":
            events = await store.list_events()
            ev = next((e for e in events if e["event_id"] == event_id), {"event_id": event_id})
            apps = await store.list_camp_applications(event_id, pii_cipher=pii_cipher)
            camp_sheet = await store.get_camp_sheet(event_id, pii_cipher=pii_cipher)
            sheet_by_lid = {r["local_id"]: r.get("cells") or {} for r in camp_sheet.get("rows") or []}
            for a in apps:
                a["study_group"] = str(sheet_by_lid.get(a["local_id"], {}).get("study_group") or "").strip()
            study_groups = await store.list_camp_groups(event_id)
            group_names = [g["name"] for g in study_groups]
            for a in apps:
                if a["study_group"] and a["study_group"] not in group_names:
                    group_names.append(a["study_group"])
            available_grades = sorted({int(a["grade"]) for a in apps if a.get("grade") is not None})
            filtered = list(apps)
            if grade_filter.strip():
                filtered = [x for x in filtered if str(x.get("grade") or "") == grade_filter.strip()]
            if sort_by == "grade":
                filtered.sort(key=lambda x: (int(x.get("grade") or 99), str(x.get("full_name") or "")))
            elif sort_by == "grade_desc":
                filtered.sort(key=lambda x: (-int(x.get("grade") or 0), str(x.get("full_name") or "")))
            else:
                filtered.sort(key=lambda x: str(x.get("full_name") or ""))
            groups_roster: dict[str, list[dict[str, Any]]] = {gn: [] for gn in group_names}
            unassigned_group: list[dict[str, Any]] = []
            for a in filtered:
                if a["study_group"]:
                    groups_roster.setdefault(a["study_group"], []).append(a)
                else:
                    unassigned_group.append(a)
            camp_perms = await _camp_user_perms(human, event_id)
            rating_metrics = await store.list_available_rating_metrics()
            return _render(
                "partials/camp_tab_groups.html",
                {
                    "request": request,
                    "event": ev,
                    "study_groups": study_groups,
                    "group_names": group_names,
                    "groups_roster": groups_roster,
                    "unassigned_group": unassigned_group,
                    "filtered_apps_for_groups": filtered,
                    "available_grades": available_grades,
                    "grade_filter": grade_filter,
                    "sort_by": sort_by,
                    "score_metric": "",
                    "score_min": "",
                    "score_max": "",
                    "rating_metrics": rating_metrics,
                    "camp_perms": camp_perms,
                },
            )
        return RedirectResponse(f"/admin/camps/{event_id}?tab=groups&msg=Участник+переведён", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/plusnik/create-sheet")
    async def admin_camp_plusnik_create_sheet(
        event_id: UUID,
        title: str = Form(...),
        problems_count: int = Form(default=6),
        group_name: str = Form(default=""),
        sheet_group_id: str = Form(default=""),
        date_str: str = Form(default=""),
        default_max: float = Form(default=1.0),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Create a new problem sheet in the camp olympiad plusnik."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        sh = await store.create_camp_plusnik_sheet(
            event_id,
            title=title,
            problems_count=problems_count,
            group_name=group_name,
            sheet_group_id=sheet_group_id,
            date_str=date_str,
            default_max=default_max,
        )
        log_port.emit(f"user:{human.user_id}", "camp.plusnik.create", str(event_id), "ALLOW", {"sheet_id": sh["sheet_id"]})
        gf = f"&group_filter={group_name}" if group_name else ""
        return RedirectResponse(f"/admin/camps/{event_id}?tab=grades&sheet_id={sh['sheet_id']}{gf}&msg=Листик+создан", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/plusnik/add-problem")
    async def admin_camp_plusnik_add_problem(
        event_id: UUID,
        sheet_id: str = Form(...),
        label: str = Form(default=""),
        max_score: float = Form(default=1.0),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Append a new problem column to an existing plusnik sheet."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.add_camp_plusnik_problem(event_id, sheet_id=sheet_id, label=label, max_score=max_score)
        log_port.emit(f"user:{human.user_id}", "camp.plusnik.add_problem", str(event_id), "ALLOW", {"sheet_id": sheet_id, "label": label})
        return RedirectResponse(f"/admin/camps/{event_id}?tab=grades&sheet_id={sheet_id}&msg=Задача+добавлена", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/plusnik/mark", response_class=HTMLResponse)
    async def admin_camp_plusnik_mark(
        event_id: UUID,
        sheet_id: str = Form(...),
        local_id: str = Form(...),
        problem: str = Form(...),
        mark: str = Form(default=""),
        group_filter: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX endpoint: record a plusnik mark (symbol or numeric) and OOB-update sheet sum, %, and overall rating."""
        await _require_camp_perm(human, event_id, "plusnik", mode="edit")
        res = await store.set_camp_plusnik_mark(
            event_id, sheet_id=sheet_id, local_id=local_id, problem=problem, mark=mark, graded_by=str(human.user_id)
        )
        apps = await store.list_camp_applications(event_id, pii_cipher=pii_cipher)
        plusnik = await store.get_camp_plusnik(event_id)
        mat = _build_plusnik_matrix(plusnik, apps, study_group_filter=group_filter.strip())
        row_info = next((r for r in mat["rows"] if r["local_id"] == local_id), None)
        sh_info = row_info["sheets"].get(sheet_id, {"total": res["total"], "pct": res["pct"], "bg": _plusnik_pct_bg(res["pct"])}) if row_info else {"total": res["total"], "pct": res["pct"], "bg": _plusnik_pct_bg(res["pct"])}
        ov_total = row_info["overall_total"] if row_info else res["total"]
        ov_pct = row_info["overall_pct"] if row_info else res["pct"]
        ov_bg = row_info["overall_bg"] if row_info else _plusnik_pct_bg(ov_pct)
        sh_view = next((s for s in mat["sheets"] if s["sheet_id"] == sheet_id), None)
        sh_avg = sh_view["avg_pct"] if sh_view else 0.0
        s_sid = html.escape(str(sheet_id), quote=True)
        s_lid = html.escape(str(local_id), quote=True)
        return HTMLResponse(
            f'<span id="pl-pct-{s_sid}-{s_lid}" hx-swap-oob="true" style="display:block;padding:4px 6px;border-radius:4px;font-weight:700;background:{sh_info["bg"]};color:#0f172a;">{sh_info["pct"]}%</span>'
            f'<span id="pl-sum-{s_sid}-{s_lid}" hx-swap-oob="true" style="font-weight:700;">{sh_info["total"]:g}</span>'
            f'<span id="pl-shavg-{s_sid}" hx-swap-oob="true">{float(sh_avg):.1f}%</span>'
            f'<span id="pl-total-{s_lid}" hx-swap-oob="true" style="font-weight:700;">{sh_info["total"]:g}</span>'
            f'<span id="pl-ov-pct-{s_lid}" hx-swap-oob="true" style="display:block;padding:4px 6px;border-radius:4px;font-weight:700;background:{ov_bg};color:#0f172a;">{ov_pct}%</span>'
            f'<span id="pl-ov-sum-{s_lid}" hx-swap-oob="true" style="font-weight:700;">{ov_total:g}</span>'
        )

    @router.post("/admin/camps/{event_id}/plusnik/sheet-group")
    async def admin_camp_plusnik_sheet_group(
        event_id: UUID,
        name: str = Form(default=""),
        group_id: str = Form(default=""),
        is_default: str = Form(default=""),
        delete: str = Form(default=""),
        group_filter: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Create, rename, mark default, or delete a configurable plusnik sheet group."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.save_camp_plusnik_sheet_group(
            event_id, name=name, group_id=group_id, is_default=bool(is_default), delete=bool(delete)
        )
        qs = f"&group_filter={group_filter}" if group_filter else ""
        return RedirectResponse(f"/admin/camps/{event_id}?tab=grades{qs}&msg=Группы+листиков+обновлены", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/plusnik/edit-sheet")
    async def admin_camp_plusnik_edit_sheet(
        event_id: UUID,
        sheet_id: str = Form(...),
        title: str = Form(default=""),
        sheet_group_id: str = Form(default=""),
        group_name: str = Form(default=""),
        date_str: str = Form(default=""),
        default_max: str = Form(default=""),
        group_filter: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Edit an existing plusnik sheet's title, sheet group, study group, date, or default max."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        dmax = float(default_max.replace(",", ".")) if default_max.strip() else None
        await store.update_camp_plusnik_sheet(
            event_id,
            sheet_id=sheet_id,
            title=title or None,
            sheet_group_id=sheet_group_id or None,
            study_group=group_name,
            date_str=date_str or None,
            default_max=dmax,
        )
        qs = f"&group_filter={group_filter}" if group_filter else ""
        return RedirectResponse(f"/admin/camps/{event_id}?tab=grades{qs}&msg=Листик+обновлён", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/plusnik/edit-problem")
    async def admin_camp_plusnik_edit_problem(
        event_id: UUID,
        sheet_id: str = Form(...),
        problem_id: str = Form(...),
        new_label: str = Form(default=""),
        max_score: str = Form(default=""),
        group_filter: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Rename a problem column or update its max score inside a plusnik sheet."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        mx = float(max_score.replace(",", ".")) if max_score.strip() else None
        await store.update_camp_plusnik_problem(
            event_id, sheet_id=sheet_id, problem_id=problem_id, new_label=new_label, max_score=mx
        )
        qs = f"&group_filter={group_filter}" if group_filter else ""
        return RedirectResponse(f"/admin/camps/{event_id}?tab=grades{qs}&msg=Задача+обновлена", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/groups/bulk-assign")
    async def admin_camp_groups_bulk_assign(
        request: Request,
        event_id: UUID,
        group_name: str = Form(default=""),
        local_ids: str = Form(default=""),
        grade_filter: str = Form(default=""),
        sort_by: str = Form(default="name"),
        score_metric: str = Form(default=""),
        score_min: str = Form(default=""),
        score_max: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Assign all filtered camp participants to a single study group in one click."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        lids = [x.strip() for x in local_ids.split(",") if x.strip()]
        cnt = await store.bulk_assign_camp_group(event_id, lids, group_name)
        log_port.emit(f"user:{human.user_id}", "camp.groups.bulk_assign", str(event_id), "ALLOW", {"count": cnt, "group": group_name})
        return RedirectResponse(
            f"/admin/camps/{event_id}?tab=groups&grade_filter={grade_filter}&sort_by={sort_by}&score_metric={score_metric}&score_min={score_min}&score_max={score_max}&msg=Назначено+в+группу:+{cnt}",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    @router.post("/admin/camps/{event_id}/docs/toggle-original", response_class=HTMLResponse)
    async def admin_camp_docs_toggle_original(
        event_id: UUID,
        local_id: str = Form(...),
        doc_key: str = Form(...),
        received: str = Form(default="1"),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX endpoint: toggle physical original document receipt checkbox without page reload."""
        await _require_camp_perm(human, event_id, "docs_originals", mode="edit")
        rec = received in {"1", "true", "True", "on"}
        await store.toggle_camp_doc_original(event_id, local_id=local_id, doc_key=doc_key, received=rec)
        next_v = "0" if rec else "1"
        bg = "#16a34a" if rec else "#f1f5f9"
        fg = "#fff" if rec else "#64748b"
        lbl = "✓ Ориг." if rec else "○ Ориг."
        vals_j = html.escape(json.dumps({"local_id": local_id, "doc_key": doc_key, "received": next_v}), quote=True)
        return HTMLResponse(
            f'<button type="button" hx-post="/admin/camps/{event_id}/docs/toggle-original" '
            f'hx-vals="{vals_j}" hx-swap="outerHTML" ' 
            f'title="Нажмите, чтобы отметить/снять очную сдачу оригинала" '
            f'style="padding:2px 6px;font-size:11px;border:1px solid #cbd5e1;border-radius:6px;background:{bg};color:{fg};font-weight:700;cursor:pointer;">{lbl}</button>'
        )

    @router.post("/admin/camps/{event_id}/surveys/create")
    async def admin_camp_survey_create(
        event_id: UUID,
        title: str = Form(...),
        audience: str = Form(default="all"),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Create an additional camp survey/questionnaire."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.create_camp_survey(event_id, title=title, audience=audience)
        return RedirectResponse(f"/admin/camps/{event_id}?tab=form&msg=Опрос+создан", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/surveys/{survey_id}/add-question")
    async def admin_camp_survey_add_question(
        event_id: UUID,
        survey_id: str,
        label: str = Form(...),
        field_type: str = Form(default="text"),
        options_csv: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Append a question to an additional camp survey."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        surveys = await store.list_camp_surveys(event_id)
        target = next((s for s in surveys if s.get("survey_id") == survey_id), None)
        if target is not None and label.strip():
            qs = list(target.get("questions") or [])
            qs.append({
                "key": f"q_{len(qs)+1}_{secrets.token_hex(2)}",
                "label": label.strip(),
                "type": field_type if field_type in {"text", "textarea", "select"} else "text",
                "options": [o.strip() for o in options_csv.split(",") if o.strip()],
            })
            await store.update_camp_survey_questions(event_id, survey_id, qs)
        return RedirectResponse(f"/admin/camps/{event_id}?tab=form&msg=Вопрос+добавлен+в+опрос", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/surveys/{survey_id}/send")
    async def admin_camp_survey_send(
        event_id: UUID,
        survey_id: str,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Publish an additional camp survey to target participants."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        cnt = await store.send_camp_survey(event_id, survey_id)
        return RedirectResponse(f"/admin/camps/{event_id}?tab=form&msg=Опрос+разослан+({cnt}+чел.)", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/permissions")
    async def admin_camp_permissions_save(
        request: Request,
        event_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Save camp section-by-role permissions matrix."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        form_data = await request.form()
        current = await store.get_camp_permissions(event_id)
        updated: dict[str, dict[str, str]] = {}
        for sec, role_map in current.items():
            updated[sec] = {}
            for role in role_map:
                if role == "ADMIN":
                    updated[sec][role] = "edit"
                else:
                    updated[sec][role] = str(form_data.get(f"perm_{sec}_{role}") or role_map[role])
        await store.update_camp_permissions(event_id, updated)
        return RedirectResponse(f"/admin/camps/{event_id}?tab=settings&msg=Права+доступа+сохранены", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/social/add")
    async def admin_camp_social_add(
        event_id: UUID,
        local_id: str = Form(...),
        reason: str = Form(...),
        delta: int = Form(default=0),
        kind: str = Form(default="REMARK"),
        next_tab: str = Form(default="social"),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Add a remark (curator/counselor) or numeric social rating adjustment (curator/admin only)."""
        mapped = await _camp_mapped_roles(human, event_id)
        is_cur = bool(mapped & {"ADMIN", "CURATOR"})
        is_cns = bool(mapped & {"ADMIN", "CURATOR", "COUNSELOR"})
        if not is_cns:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Curator or counselor role required")
        clean_reason = reason.strip()
        if not clean_reason:
            return _flash_redirect(f"/admin/camps/{event_id}?tab={next_tab}", "Укажите причину замечания")
        eff_delta = max(-100, min(100, int(delta))) if is_cur else 0
        if not is_cur:
            eff_kind = "REMARK"
        elif eff_delta < 0:
            eff_kind = "PENALTY"
        elif eff_delta > 0:
            eff_kind = "BONUS"
        else:
            eff_kind = kind.strip().upper() if kind.strip().upper() in {"REMARK", "PENALTY", "BONUS"} else "REMARK"
        await store.add_camp_social_entry(
            event_id=event_id,
            local_id=local_id.strip(),
            kind=eff_kind,
            delta=eff_delta,
            reason=clean_reason,
            author_id=str(human.user_id),
            author_login=human.login,
        )
        log_port.emit(f"user:{human.user_id}", "camp.social_add", str(event_id), "ALLOW", {"local_id": local_id, "delta": eff_delta})
        msg_txt = "Запись соцрейтинга добавлена" if (is_cur and eff_delta != 0) else "Замечание добавлено"
        dest_tab = next_tab if next_tab in {"social", "participants"} else "social"
        return _flash_redirect(f"/admin/camps/{event_id}?tab={dest_tab}", msg_txt)

    @router.post("/admin/camps/{event_id}/social/cancel")
    async def admin_camp_social_cancel(
        event_id: UUID,
        entry_id: str = Form(...),
        restore: str = Form(default="0"),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Soft-cancel or restore a social rating entry (strictly curator/admin only)."""
        mapped = await _camp_mapped_roles(human, event_id)
        if not (mapped & {"ADMIN", "CURATOR"}):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Curator or ADMIN role required")
        is_restore = restore.strip() in {"1", "true", "yes"}
        await store.cancel_camp_social_entry(event_id, entry_id.strip(), human.login, restore=is_restore)
        log_port.emit(f"user:{human.user_id}", "camp.social_cancel", str(event_id), "ALLOW", {"entry_id": entry_id, "restore": is_restore})
        return _flash_redirect(f"/admin/camps/{event_id}?tab=social", "Запись восстановлена" if is_restore else "Запись аннулирована")

    @router.post("/admin/camps/{event_id}/social/set-delta")
    async def admin_camp_social_set_delta(
        event_id: UUID,
        entry_id: str = Form(...),
        delta: int = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Assign or update numeric social rating delta on an entry (strictly curator/admin only)."""
        mapped = await _camp_mapped_roles(human, event_id)
        if not (mapped & {"ADMIN", "CURATOR"}):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Curator or ADMIN role required")
        eff_delta = max(-100, min(100, int(delta)))
        await store.update_camp_social_delta(event_id, entry_id.strip(), eff_delta)
        log_port.emit(f"user:{human.user_id}", "camp.social_set_delta", str(event_id), "ALLOW", {"entry_id": entry_id, "delta": eff_delta})
        return _flash_redirect(f"/admin/camps/{event_id}?tab=social", f"Балл записи обновлён ({eff_delta:+d})")

    @router.post("/admin/camps/{event_id}/base-token")
    async def admin_camp_base_token_rotate(
        event_id: UUID,
        disable: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Generate, rotate, or disable anonymous base-view share link for meals & housing."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        await store.rotate_camp_base_token(event_id, disable=bool(disable))
        msg_txt = "Анонимная+ссылка+отключена" if disable else "Анонимная+ссылка+для+базы+создана"
        return RedirectResponse(f"/admin/camps/{event_id}?tab=settings&msg={msg_txt}", status_code=status.HTTP_303_SEE_OTHER)

    @router.get("/public/camp/{token}/base-view", response_class=HTMLResponse)
    async def public_camp_base_view(request: Request, token: str) -> HTMLResponse:
        """Read-only anonymous view of camp meal forecast and room housing counts for the venue/base."""
        ev = await store.resolve_camp_by_base_token(token)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Link expired or invalid")
        eid = ev["event_id"]
        hc = await store.get_camp_headcount(eid, pii_cipher=pii_cipher)
        sheet = await store.get_camp_sheet(eid, pii_cipher=pii_cipher)
        rooms_counts: dict[str, int] = {}
        for r in sheet["rows"]:
            rm = str((r.get("cells") or {}).get("room") or "").strip()
            if rm:
                rooms_counts[rm] = rooms_counts.get(rm, 0) + 1
        return _render(
            "public_camp_base.html",
            {
                "request": request,
                "event": ev,
                "hc": hc,
                "rooms_sorted": sorted(rooms_counts.items(), key=lambda kv: kv[0]),
            },
        )

    @router.get("/admin/camps/{event_id}/staff/search", response_class=HTMLResponse)
    async def admin_camp_staff_search(
        event_id: UUID,
        q: str = "",
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX live search for camp staff candidates (excludes pure STUDENT users)."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        cands = await store.search_staff_candidates(q)
        if not cands:
            return HTMLResponse('<div class="muted" style="font-size:12px;padding:6px;">Подходящие сотрудники не найдены (чистые ученики скрыты).</div>')
        rows_html = []
        for u in cands:
            roles_str = ", ".join(sorted(u.get("global_roles") or [u.get("role") or ""]))
            rows_html.append(
                f'<label style="display:flex;align-items:center;gap:8px;padding:5px 8px;border-bottom:1px solid #f1f5f9;cursor:pointer;font-size:13px;">'
                f'<input type="radio" name="user_id" value="{u["user_id"]}" required> '
                f'<strong>{html_escape(str(u["login"]))}</strong> '
                f'<span class="muted" style="font-size:11.5px;">({html_escape(roles_str)})</span>'
                f'</label>'
            )
        return HTMLResponse("".join(rows_html))

    @router.post("/admin/camps/{event_id}/headcount/event")
    async def admin_camp_headcount_event(
        event_id: UUID,
        kind: str = Form(default="student"),
        person_key: str = Form(...),
        event_type: str = Form(...),
        day_iso: str = Form(...),
        meal_pos: str = Form(default="before_breakfast"),
        reason: str = Form(default=""),
        return_date: str = Form(default=""),
        return_meal_pos: str = Form(default="before_breakfast"),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Record a logged departure/arrival/planned event with 4 meal positions and cascade daily presence."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.record_camp_presence_event(
            event_id,
            kind=kind,
            person_key=person_key,
            event_type=event_type,
            day_iso=day_iso,
            meal_pos=meal_pos,
            reason=reason,
            return_date=return_date,
            return_meal_pos=return_meal_pos,
            actor=str(human.user_id),
        )
        log_port.emit(f"user:{human.user_id}", "camp.headcount.event", str(event_id), "ALLOW", {"kind": kind, "event_type": event_type, "day": day_iso, "meal_pos": meal_pos})
        return RedirectResponse(f"/admin/camps/{event_id}?tab=headcount&msg=Событие+явки+зафиксировано", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/headcount/quick-checkin")
    async def admin_camp_headcount_quick_checkin(
        event_id: UUID,
        local_id: str = Form(...),
        present: str = Form(default="1"),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> JSONResponse:
        """Instant Day-1 bus arrival toggle without comments/modals; returns updated presence and meal forecast."""
        await _require_camp_perm(human, event_id, "headcount", mode="edit")
        is_pres = present.strip().lower() in {"1", "true", "yes", "on"}
        hc_cur = await store.get_camp_headcount(event_id, pii_cipher=pii_cipher)
        days = hc_cur.get("days") or []
        first_day = days[0] if days else datetime.now(timezone.utc).date().isoformat()
        await store.record_camp_presence_event(
            event_id,
            kind="student",
            person_key=local_id,
            event_type="arrive" if is_pres else "depart",
            day_iso=first_day,
            meal_pos="before_breakfast",
            reason="Заезд в 1-й день (автобус)" if is_pres else "Не заехал в 1-й день",
            actor=str(human.user_id),
        )
        log_port.emit(
            f"user:{human.user_id}",
            "camp.headcount.quick_checkin",
            str(event_id),
            "ALLOW",
            {"local_id": local_id, "present": is_pres, "day": first_day},
        )
        hc_new = await store.get_camp_headcount(event_id, pii_cipher=pii_cipher)
        st_row = next((s for s in (hc_new.get("students") or []) if s.get("local_id") == local_id), None)
        return JSONResponse(
            {
                "ok": True,
                "local_id": local_id,
                "present": is_pres,
                "day_presence": st_row.get("day_presence", {}) if st_row else {},
                "forecast": hc_new.get("forecast") or [],
            }
        )

    @router.post("/admin/camps/{event_id}/housing/assign")
    async def admin_camp_housing_assign(
        request: Request,
        event_id: UUID,
        local_id: str = Form(...),
        room: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Assign or move a camp participant to a room (HTMX zero-jump or redirect)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        await store.set_camp_sheet_cell(event_id, local_id, "room", room.strip())
        log_port.emit(f"user:{human.user_id}", "camp.housing.assign", str(event_id), "ALLOW", {"local_id": local_id, "room": room})
        if request.headers.get("HX-Request", "").lower() == "true":
            events = await store.list_events()
            ev = next((e for e in events if e["event_id"] == event_id), {"event_id": event_id})
            apps = await store.list_camp_applications(event_id, pii_cipher=pii_cipher)
            camp_sheet = await store.get_camp_sheet(event_id, pii_cipher=pii_cipher)
            sheet_by_lid = {r["local_id"]: r.get("cells") or {} for r in camp_sheet.get("rows") or []}
            rooms_map: dict[str, list[dict[str, Any]]] = {}
            unassigned_rooms: list[dict[str, Any]] = []
            for a in apps:
                cells = sheet_by_lid.get(a["local_id"], {})
                a["study_group"] = str(cells.get("study_group") or "").strip()
                a["room"] = str(cells.get("room") or "").strip()
                if a["room"]:
                    rooms_map.setdefault(a["room"], []).append(a)
                else:
                    unassigned_rooms.append(a)
            sorted_rooms = sorted(rooms_map.items(), key=lambda kv: kv[0])
            camp_perms = await _camp_user_perms(human, event_id)
            return _render(
                "partials/camp_tab_housing.html",
                {
                    "request": request,
                    "event": ev,
                    "apps": apps,
                    "sorted_rooms": sorted_rooms,
                    "unassigned_rooms": unassigned_rooms,
                    "camp_perms": camp_perms,
                },
            )
        return RedirectResponse(f"/admin/camps/{event_id}?tab=housing&msg=Расселение+обновлено", status_code=status.HTTP_303_SEE_OTHER)

    @router.get("/admin/camps/{event_id}/housing/template.xlsx")
    async def admin_camp_housing_template_xlsx(
        event_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Download an Excel (.xlsx) template pre-filled with camp participants for bulk room assignment."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        import openpyxl

        apps = await store.list_camp_applications(event_id, pii_cipher=pii_cipher)
        camp_sheet = await store.get_camp_sheet(event_id, pii_cipher=pii_cipher)
        sheet_by_lid = {r["local_id"]: r.get("cells") or {} for r in camp_sheet.get("rows") or []}
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Расселение"
        ws.append(["local_id", "ФИО", "Класс", "Учебная группа", "Комната"])
        for a in apps:
            cells = sheet_by_lid.get(a["local_id"], {})
            ws.append([
                a["local_id"],
                a.get("full_name") or a.get("display_label") or "",
                a.get("grade") or "",
                str(cells.get("study_group") or ""),
                str(cells.get("room") or ""),
            ])
        for col_idx, width in enumerate((16, 30, 10, 18, 16), start=1):
            ws.column_dimensions[openpyxl.utils.get_column_letter(col_idx)].width = width
        buf = io.BytesIO()
        wb.save(buf)
        return Response(
            content=buf.getvalue(),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": f'attachment; filename="housing_{str(event_id)[:8]}.xlsx"'},
        )

    @router.post("/admin/camps/{event_id}/housing/import")
    async def admin_camp_housing_import(
        event_id: UUID,
        file: UploadFile = File(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Import room assignments from an uploaded Excel (.xlsx) or CSV file."""
        await _require_camp_perm(human, event_id, "housing", mode="edit")
        raw = await file.read()
        if len(raw) > 10 * 1024 * 1024:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Файл расселения превышает лимит 10 МБ.")
        fname = (file.filename or "").lower()
        apps = await store.list_camp_applications(event_id, pii_cipher=pii_cipher)
        by_lid = {str(a["local_id"]): str(a["local_id"]) for a in apps}
        by_name = {str(a.get("full_name") or "").strip().lower(): str(a["local_id"]) for a in apps if a.get("full_name")}
        rows_data: list[dict[str, str]] = []
        if fname.endswith(".xlsx"):
            import openpyxl

            wb = openpyxl.load_workbook(io.BytesIO(raw), data_only=True)
            ws = wb.active
            it = ws.iter_rows(values_only=True)
            headers = [str(c or "").strip().lower() for c in next(it, ())]
            for r in it:
                if not any(r):
                    continue
                rows_data.append({headers[i]: str(r[i] if i < len(r) and r[i] is not None else "").strip() for i in range(len(headers))})
        else:
            text = raw.decode("utf-8-sig", errors="replace")
            lines = text.splitlines()
            delim = ";" if lines and ";" in lines[0] else ","
            for r in csv.DictReader(io.StringIO(text), delimiter=delim):
                rows_data.append({str(k or "").strip().lower(): str(v or "").strip() for k, v in r.items()})
        updated_cnt = 0
        for rd in rows_data:
            lid = rd.get("local_id") or ""
            if lid not in by_lid:
                nm = (rd.get("фио") or rd.get("full_name") or "").lower()
                lid = by_name.get(nm, "")
            if not lid:
                continue
            room_val = rd.get("комната") if "комната" in rd else rd.get("room", "")
            await store.set_camp_sheet_cell(event_id, lid, "room", room_val.strip())
            updated_cnt += 1
        log_port.emit(f"user:{human.user_id}", "camp.housing.import", str(event_id), "ALLOW", {"updated": updated_cnt})
        return RedirectResponse(f"/admin/camps/{event_id}?tab=housing&msg=Импортировано+комнат:+{updated_cnt}", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/admin/camps/{event_id}/info")
    async def admin_camp_update_info(
        event_id: UUID,
        start_date: str = Form(default=""),
        end_date: str = Form(default=""),
        dates: str = Form(default=""),
        location: str = Form(default=""),
        packing_list: str = Form(default=""),
        contacts: str = Form(default=""),
        notes: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Save camp calendar dates & participant memo into event config_json (synced with calendar and headcount)."""
        mapped_r = await _camp_mapped_roles(human, event_id)
        if not (mapped_r & {"ADMIN", "CURATOR"}):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Настройки сборов доступны только куратору или администратору")
        sd = start_date.strip()[:10]
        ed = end_date.strip()[:10]
        dates_label = dates.strip() or (f"{sd} — {ed}" if sd and ed else sd)
        updated = await store.update_event_info(
            event_id,
            {
                "start_date": sd,
                "end_date": ed,
                "dates": dates_label,
                "location": location,
                "packing_list": packing_list,
                "contacts": contacts,
                "notes": notes,
            },
        )
        if updated is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        if sd or ed:
            await store.update_event_settings(event_id, start_date=sd or None, end_date=ed or None)
        if sd and ed:
            await store.update_camp_headcount_dates(event_id, sd, ed)
        log_port.emit(f"user:{human.user_id}", "camp.info_update", str(event_id), "ALLOW", {"start_date": sd, "end_date": ed})
        return _flash_redirect(f"/admin/camps/{event_id}?tab=settings", "Настройки и памятка сборов сохранены")

    async def _form_builder_response(
        request: Request, event_id: UUID, form_msg: str
    ) -> Response:
        if request.headers.get("HX-Request", "").lower() == "true":
            events = await store.list_events()
            ev = next((e for e in events if e["event_id"] == event_id), None)
            form_config = await store.get_camp_form_config(event_id)
            camp_surveys = await store.list_camp_surveys(event_id)
            study_groups = await store.list_camp_groups(event_id)
            group_names = [g["name"] for g in study_groups]
            apps = await store.list_camp_applications(event_id, pii_cipher=pii_cipher)
            name_by_local_id = {str(a["local_id"]): (a.get("full_name") or a.get("display_label") or a.get("login") or str(a["local_id"])) for a in apps}
            return _render(
                "partials/camp_form_builder.html",
                {
                    "request": request,
                    "event": ev or {"event_id": event_id},
                    "form_config": form_config,
                    "profile_linked_fields": PROFILE_LINKED_FIELDS,
                    "reusable_doc_keys": REUSABLE_DOC_KEYS,
                    "camp_surveys": camp_surveys,
                    "group_names": group_names,
                    "name_by_local_id": name_by_local_id,
                    "form_builder_open": True,
                    "form_msg": form_msg,
                },
            )
        return _flash_redirect(f"/admin/camps/{event_id}?tab=form", form_msg)

    @router.post("/admin/camps/{event_id}/form-config/add-question")
    async def admin_camp_add_question(
        request: Request,
        event_id: UUID,
        label: str = Form(default=""),
        field_type: str = Form(default="text"),
        options_csv: str = Form(default=""),
        required: str = Form(default=""),
        profile_key: str = Form(default=""),
        validator: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Add a custom or profile-linked question field to this camp's questionnaire (HTMX-capable)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        pk = profile_key.strip()
        pk_spec = next((f for f in PROFILE_LINKED_FIELDS if f["profile_key"] == pk), None) if pk else None
        clean_label = label.strip() or (pk_spec["label"] if pk_spec else "")
        if not clean_label:
            return await _form_builder_response(request, event_id, "Укажите название поля анкеты")
        cfg = await store.get_camp_form_config(event_id)
        existing_keys = {q["key"] for q in cfg["questions"]}
        base_key = pk_spec["profile_key"] if pk_spec else _slugify_key(clean_label, "question")
        key = base_key
        idx = 2
        while key in existing_keys:
            key = f"{base_key}_{idx}"
            idx += 1
        ftype = field_type if field_type in {"text", "textarea", "select"} else "text"
        opts = [o.strip() for o in options_csv.split(",") if o.strip()] if ftype == "select" else []
        q_item: dict[str, Any] = {
            "key": key,
            "label": clean_label,
            "type": ftype,
            "options": opts,
            "required": bool(required),
        }
        val_clean = validator.strip().lower()
        if val_clean in {"email", "phone", "date"}:
            q_item["validator"] = val_clean
        if pk_spec:
            q_item["profile_key"] = pk_spec["profile_key"]
            q_item["type"] = "text"
            q_item["options"] = []
        cfg["questions"].append(q_item)
        await store.update_camp_form_config(event_id, cfg)
        log_port.emit(f"user:{human.user_id}", "camp.form_add_question", str(event_id), "ALLOW", {"key": key})
        return await _form_builder_response(request, event_id, f"Добавлен вопрос: {clean_label}")

    @router.post("/admin/camps/{event_id}/form-config/update-question")
    async def admin_camp_update_question(
        request: Request,
        event_id: UUID,
        field_key: str = Form(...),
        label: str = Form(...),
        field_type: str = Form(default="text"),
        options_csv: str = Form(default=""),
        required: str = Form(default=""),
        profile_key: str = Form(default=""),
        validator: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Update an existing question field in place (HTMX-capable)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        clean_label = label.strip()
        if not clean_label:
            return await _form_builder_response(request, event_id, "Название вопроса не может быть пустым")
        cfg = await store.get_camp_form_config(event_id)
        ftype = field_type if field_type in {"text", "textarea", "select"} else "text"
        opts = [o.strip() for o in options_csv.split(",") if o.strip()] if ftype == "select" else []
        val_clean = validator.strip().lower()
        pk_clean = profile_key.strip()
        pk_valid = any(f["profile_key"] == pk_clean for f in PROFILE_LINKED_FIELDS) if pk_clean else False
        for q in cfg["questions"]:
            if q["key"] == field_key:
                q["label"] = clean_label
                q["required"] = bool(required)
                if q.get("profile_key") or pk_valid:
                    if pk_valid:
                        q["profile_key"] = pk_clean
                    q["type"] = "text"
                    q["options"] = []
                else:
                    q["type"] = ftype
                    q["options"] = opts
                    if val_clean in {"email", "phone", "date"}:
                        q["validator"] = val_clean
                    else:
                        q.pop("validator", None)
                break
        await store.update_camp_form_config(event_id, cfg)
        log_port.emit(f"user:{human.user_id}", "camp.form_update_question", str(event_id), "ALLOW", {"key": field_key})
        return await _form_builder_response(request, event_id, f"Вопрос обновлён: {clean_label}")

    @router.post("/admin/camps/{event_id}/form-config/move-question")
    async def admin_camp_move_question(
        request: Request,
        event_id: UUID,
        field_key: str = Form(...),
        direction: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Reorder a question up or down (HTMX-capable)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        cfg = await store.get_camp_form_config(event_id)
        qs = cfg["questions"]
        idx = next((i for i, q in enumerate(qs) if q["key"] == field_key), None)
        if idx is not None:
            if direction == "up" and idx > 0:
                qs[idx - 1], qs[idx] = qs[idx], qs[idx - 1]
            elif direction == "down" and idx < len(qs) - 1:
                qs[idx + 1], qs[idx] = qs[idx], qs[idx + 1]
            await store.update_camp_form_config(event_id, cfg)
        return await _form_builder_response(request, event_id, "Порядок вопросов обновлён")

    @router.post("/admin/camps/{event_id}/form-config/remove-question")
    async def admin_camp_remove_question(
        request: Request,
        event_id: UUID,
        field_key: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Remove a question field from this camp's registration questionnaire (HTMX-capable)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        cfg = await store.get_camp_form_config(event_id)
        cfg["questions"] = [q for q in cfg["questions"] if q["key"] != field_key]
        await store.update_camp_form_config(event_id, cfg)
        log_port.emit(f"user:{human.user_id}", "camp.form_remove_question", str(event_id), "ALLOW", {"key": field_key})
        return await _form_builder_response(request, event_id, "Вопрос удалён из анкеты")

    @router.post("/admin/camps/{event_id}/form-config/add-document")
    async def admin_camp_add_document(
        request: Request,
        event_id: UUID,
        label: str = Form(...),
        storage_class: str = Form(default="pii_vault"),
        ttl_days: int = Form(default=90),
        required: str = Form(default=""),
        require_original: str = Form(default=""),
        reusable_key: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Add a required/optional document upload slot with storage class and optional reusable_key."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        clean_label = label.strip()
        if not clean_label:
            return await _form_builder_response(request, event_id, "Укажите название документа")
        sc = storage_class if storage_class in {"pii_vault", "event_ttl"} else "pii_vault"
        ttl = max(1, min(3650, int(ttl_days or 90))) if sc == "event_ttl" else 0
        rk = _normalize_reusable_doc_key(reusable_key)
        cfg = await store.get_camp_form_config(event_id)
        existing_keys = {d["key"] for d in cfg["documents"]}
        base_key = _slugify_key(clean_label, "doc")
        key = base_key
        idx = 2
        while key in existing_keys:
            key = f"{base_key}_{idx}"
            idx += 1
        cfg["documents"].append(
            {
                "key": key,
                "label": clean_label,
                "required": bool(required),
                "require_original": bool(require_original),
                "storage_class": sc,
                "ttl_days": ttl,
                "reusable_key": rk,
            }
        )
        await store.update_camp_form_config(event_id, cfg)
        log_port.emit(
            f"user:{human.user_id}",
            "camp.form_add_document",
            str(event_id),
            "ALLOW",
            {"key": key, "storage_class": sc, "ttl_days": ttl},
        )
        return await _form_builder_response(request, event_id, f"Добавлен документ: {clean_label}")

    @router.post("/admin/camps/{event_id}/form-config/update-document")
    async def admin_camp_update_document(
        request: Request,
        event_id: UUID,
        doc_key: str = Form(...),
        label: str = Form(...),
        storage_class: str = Form(default="pii_vault"),
        ttl_days: int = Form(default=90),
        required: str = Form(default=""),
        require_original: str = Form(default=""),
        reusable_key: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Update an existing document slot including storage class, TTL, and reusable_key (HTMX-capable)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        clean_label = label.strip()
        if not clean_label:
            return await _form_builder_response(request, event_id, "Название документа не может быть пустым")
        sc = storage_class if storage_class in {"pii_vault", "event_ttl"} else "pii_vault"
        ttl = max(1, min(3650, int(ttl_days or 90))) if sc == "event_ttl" else 0
        rk = _normalize_reusable_doc_key(reusable_key)
        cfg = await store.get_camp_form_config(event_id)
        for d in cfg["documents"]:
            if d["key"] == doc_key:
                d["label"] = clean_label
                d["required"] = bool(required)
                d["require_original"] = bool(require_original)
                d["storage_class"] = sc
                d["ttl_days"] = ttl
                d["reusable_key"] = rk
                break
        await store.update_camp_form_config(event_id, cfg)
        log_port.emit(
            f"user:{human.user_id}",
            "camp.form_update_document",
            str(event_id),
            "ALLOW",
            {"key": doc_key, "storage_class": sc, "ttl_days": ttl},
        )
        return await _form_builder_response(request, event_id, f"Документ обновлён: {clean_label}")

    @router.post("/admin/camps/{event_id}/form-config/move-document")
    async def admin_camp_move_document(
        request: Request,
        event_id: UUID,
        doc_key: str = Form(...),
        direction: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Reorder a document slot up or down (HTMX-capable)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        cfg = await store.get_camp_form_config(event_id)
        ds = cfg["documents"]
        idx = next((i for i, d in enumerate(ds) if d["key"] == doc_key), None)
        if idx is not None:
            if direction == "up" and idx > 0:
                ds[idx - 1], ds[idx] = ds[idx], ds[idx - 1]
            elif direction == "down" and idx < len(ds) - 1:
                ds[idx + 1], ds[idx] = ds[idx], ds[idx + 1]
            await store.update_camp_form_config(event_id, cfg)
        return await _form_builder_response(request, event_id, "Порядок документов обновлён")

    @router.post("/admin/camps/{event_id}/form-config/remove-document")
    async def admin_camp_remove_document(
        request: Request,
        event_id: UUID,
        doc_key: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Remove a document slot from this camp's registration form (HTMX-capable)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        cfg = await store.get_camp_form_config(event_id)
        cfg["documents"] = [d for d in cfg["documents"] if d["key"] != doc_key]
        await store.update_camp_form_config(event_id, cfg)
        log_port.emit(f"user:{human.user_id}", "camp.form_remove_document", str(event_id), "ALLOW", {"key": doc_key})
        return await _form_builder_response(request, event_id, "Слот документа удалён")

    async def _announcements_response(request: Request, event_id: UUID, ann_msg: str) -> Response:
        if request.headers.get("HX-Request", "").lower() == "true":
            events = await store.list_events()
            ev = next((e for e in events if e["event_id"] == event_id), None)
            anns = await store.list_camp_announcements(event_id)
            return _render(
                "partials/camp_announcements.html",
                {"request": request, "event": ev or {"event_id": event_id}, "announcements": anns, "ann_msg": ann_msg},
            )
        return _flash_redirect(f"/admin/camps/{event_id}", ann_msg)

    @router.post("/admin/camps/{event_id}/announcements/create")
    async def admin_camp_announcement_create(
        request: Request,
        event_id: UUID,
        title: str = Form(...),
        body: str = Form(...),
        audience: str = Form(default="confirmed_and_checked_in"),
        pinned: str = Form(default=""),
        notify: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Publish an announcement for a camp and optionally enqueue notifications."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        clean_title, clean_body = title.strip(), body.strip()
        if not clean_title or not clean_body:
            return await _announcements_response(request, event_id, "Укажите заголовок и текст объявления")
        portal_url = f"{str(request.base_url).rstrip('/')}/me/camps/{event_id}"
        all_users = await store.list_users_admin()
        author = next((u["login"] for u in all_users if u["user_id"] == human.user_id), "staff")
        item = await store.publish_camp_announcement(
            event_id=event_id,
            title=clean_title,
            body=clean_body,
            pinned=bool(pinned),
            audience=audience,
            author_login=author,
            notify=bool(notify),
            portal_url=portal_url,
        )
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        log_port.emit(
            f"user:{human.user_id}",
            "camp.announcement_publish",
            str(event_id),
            "ALLOW",
            {"notified_count": item["notified_count"], "audience": item["audience"]},
        )
        msg_txt = f"Объявление опубликовано (уведомлений в очереди: {item['notified_count']})" if notify else "Объявление опубликовано на сайте"
        return await _announcements_response(request, event_id, msg_txt)

    @router.post("/admin/camps/{event_id}/announcements/toggle-pin")
    async def admin_camp_announcement_toggle_pin(
        request: Request,
        event_id: UUID,
        ann_id: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        await store.toggle_pin_camp_announcement(event_id, ann_id)
        return await _announcements_response(request, event_id, "Статус закрепления обновлён")

    @router.post("/admin/camps/{event_id}/announcements/delete")
    async def admin_camp_announcement_delete(
        request: Request,
        event_id: UUID,
        ann_id: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        await store.delete_camp_announcement(event_id, ann_id)
        log_port.emit(f"user:{human.user_id}", "camp.announcement_delete", str(event_id), "ALLOW")
        return await _announcements_response(request, event_id, "Объявление удалено")

    @router.get("/admin/camps/{event_id}/sheet", response_class=HTMLResponse)
    async def admin_camp_sheet_page(
        request: Request,
        event_id: UUID,
        msg: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Render interactive spreadsheet-style camp roster & scores table."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        sheet = await store.get_camp_sheet(event_id, pii_cipher=pii_cipher)
        rating_metrics = await store.list_available_rating_metrics()
        return _render(
            "admin_camp_sheet.html",
            await _ctx(
                request,
                human,
                active_nav="admin" if _is_admin(human) else "staff_events",
                event=ev,
                sheet=sheet,
                rating_metrics=rating_metrics,
                msg=msg,
            ),
        )

    @router.post("/admin/camps/{event_id}/sheet/add-column")
    async def admin_camp_sheet_add_column(
        event_id: UUID,
        next_tab: str = "",
        label: str = Form(default=""),
        col_type: str = Form(default="text"),
        visible_to_student: str = Form(default=""),
        source_metric_key: str = Form(default=""),
        next_url: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Add a custom or past-trial linked column to the camp summary sheet."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        src_metric = source_metric_key.strip()
        clean_label = label.strip()
        eff_type = "number" if src_metric else col_type
        if src_metric and not clean_label:
            metrics = await store.list_available_rating_metrics()
            matched = next((m for m in metrics if m.get("field_key") == src_metric), None)
            clean_label = str(matched["label"]).split(" (")[0].strip() if matched else src_metric
        target_redir = (f"/admin/camps/{event_id}?tab={next_tab}" if next_tab == "summary" else (next_url if next_url.startswith(f"/admin/camps/{event_id}") else f"/admin/camps/{event_id}/sheet"))
        if not clean_label:
            return _flash_redirect(target_redir, "Укажите название столбца")
        col_key = _slugify_key(clean_label, "col")
        await store.add_camp_sheet_column(
            event_id,
            col_key,
            clean_label,
            eff_type,
            bool(visible_to_student),
            source_metric_key=src_metric,
        )
        log_port.emit(
            f"user:{human.user_id}",
            "camp.sheet_add_col",
            str(event_id),
            "ALLOW",
            {"col_key": col_key, "source_metric_key": src_metric},
        )
        return _flash_redirect(target_redir, f"Столбец добавлен: {clean_label}")

    @router.post("/admin/camps/{event_id}/sheet/remove-column")
    async def admin_camp_sheet_remove_column(
        event_id: UUID,
        col_key: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        await store.remove_camp_sheet_column(event_id, col_key)
        return _flash_redirect(f"/admin/camps/{event_id}/sheet", "Столбец удалён")

    @router.post("/admin/camps/{event_id}/sheet/cell")
    async def admin_camp_sheet_set_cell(
        event_id: UUID,
        local_id: str = Form(...),
        col_key: str = Form(...),
        value: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """HTMX inline cell update (no page reload)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        res = await store.set_camp_sheet_cell(event_id, local_id.strip(), col_key.strip(), value)
        if res is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Participant or column not found")
        log_port.emit(f"user:{human.user_id}", "camp.sheet_cell", str(event_id), "ALLOW", {"col_key": col_key})
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @router.post("/admin/camps/{event_id}/sheet/import")
    async def admin_camp_sheet_import(
        event_id: UUID,
        pasted_text: str = Form(default=""),
        file: UploadFile | None = File(default=None),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Import pasted TSV/CSV from Google Sheets / Excel or uploaded CSV/XLSX into camp sheet."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        rows: list[dict[str, str]] = []
        if file is not None and (file.filename or "").strip():
            raw = await file.read()
            if raw:
                _hdrs, parsed = parse_tabular_bytes(file.filename or "sheet.csv", raw)
                rows = [{str(k): str(v) for k, v in r.items()} for r in parsed]
        elif pasted_text.strip():
            clean_text = pasted_text.strip("\r\n")
            first_line = clean_text.splitlines()[0] if clean_text.splitlines() else ""
            delim = "\t" if "\t" in first_line else (";" if ";" in first_line else ",")
            reader = csv.DictReader(io.StringIO(clean_text), delimiter=delim)
            for row in reader:
                cleaned = {str(k or "").strip(): str(v or "").strip() for k, v in row.items() if k is not None}
                if any(cleaned.values()):
                    rows.append(cleaned)
        if not rows:
            return _flash_redirect(f"/admin/camps/{event_id}/sheet", "Не найдено строк для импорта (вставьте таблицу с заголовками или выберите файл)")
        res = await store.bulk_import_camp_sheet(event_id, rows, pii_cipher=pii_cipher)
        log_port.emit(
            f"user:{human.user_id}",
            "camp.sheet_import",
            str(event_id),
            "ALLOW",
            {"matched": res["matched"], "updated_cells": res["updated_cells"]},
        )
        parts = [f"Сопоставлено участников: {res['matched']}", f"обновлено ячеек: {res['updated_cells']}"]
        if res["created_columns"]:
            parts.append("созданы столбцы: " + ", ".join(res["created_columns"]))
        if res["unmatched"]:
            parts.append("не найдены: " + ", ".join(res["unmatched"][:5]))
        return _flash_redirect(f"/admin/camps/{event_id}/sheet", " · ".join(parts))

    @router.get("/admin/camps/{event_id}/sheet/export.csv")
    async def admin_camp_sheet_export(
        event_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        sheet = await store.get_camp_sheet(event_id, pii_cipher=pii_cipher)
        buf = io.StringIO()
        writer = csv.writer(buf)
        headers = ["ФИО", "Логин", "Класс", "Регион", "Статус"] + [c["label"] for c in sheet["columns"]]
        writer.writerow(headers)
        for r in sheet["rows"]:
            row_vals = [
                r["full_name"],
                r["login"],
                r["grade"] or "",
                r["region"],
                CAMP_STATUS_LABELS.get(r["status"], r["status"]),
            ] + [r["cells"].get(c["key"], "") for c in sheet["columns"]]
            safe_row = [f"'{v}" if isinstance(v, str) and v.startswith(("=", "+", "-", "@")) else v for v in row_vals]
            writer.writerow(safe_row)
        data = ("﻿" + buf.getvalue()).encode("utf-8")
        return Response(
            content=data,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="camp_sheet_{str(event_id)[:8]}.csv"'},
        )

    @router.get("/admin/camps/{event_id}/headcount", response_class=HTMLResponse)
    async def admin_camp_headcount_page(
        request: Request,
        event_id: UUID,
        msg: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Render on-site headcount & meal forecast page for students and staff."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        _site_hc = await store.get_site_settings()
        hc = await store.get_camp_headcount(
            event_id,
            pii_cipher=pii_cipher,
            now_local=get_site_now(_site_hc),
            meal_cutoffs=get_meal_cutoffs(_site_hc),
        )
        return _render(
            "admin_camp_headcount.html",
            await _ctx(
                request,
                human,
                active_nav="admin" if _is_admin(human) else "staff_events",
                event=ev,
                hc=hc,
                msg=msg,
            ),
        )

    @router.post("/admin/camps/{event_id}/headcount/dates")
    async def admin_camp_headcount_dates(
        event_id: UUID,
        start_date: str = Form(...),
        end_date: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        await store.update_camp_headcount_dates(event_id, start_date, end_date)
        return _flash_redirect(f"/admin/camps/{event_id}/headcount", "Период прогноза питания обновлён")

    @router.post("/admin/camps/{event_id}/headcount/person")
    async def admin_camp_headcount_person(
        event_id: UUID,
        kind: str = Form(...),
        person_key: str = Form(...),
        status_val: str = Form(default="", alias="status"),
        on_site: str = Form(default=""),
        arrival_date: str = Form(default=""),
        arrival_slot: str = Form(default="morning"),
        departure_date: str = Form(default=""),
        departure_slot: str = Form(default="evening"),
        dietary: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        payload: dict[str, Any] = {
            "arrival_date": arrival_date,
            "arrival_slot": arrival_slot,
            "departure_date": departure_date,
            "departure_slot": departure_slot,
            "dietary": dietary,
        }
        if kind == "student" and status_val:
            payload["status"] = status_val
        if kind == "staff":
            payload["on_site"] = bool(on_site)
        await store.update_camp_headcount_person(event_id, kind, person_key, payload)
        log_port.emit(f"user:{human.user_id}", "camp.headcount_update", str(event_id), "ALLOW", {"kind": kind})
        return _flash_redirect(f"/admin/camps/{event_id}/headcount", "График и статус сохранены")

    @router.post("/admin/camps/{event_id}/headcount/toggle-day", response_class=HTMLResponse)
    async def admin_camp_headcount_toggle_day(
        event_id: UUID,
        kind: str = Form(...),
        person_key: str = Form(...),
        day_iso: str = Form(...),
        next_present: str = Form(default=""),
        event_type: str = Form(default=""),
        meal_pos: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX endpoint: instant click auto-save for daily presence timeline (with optional meal position) + OOB meal totals."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        pres_arg: bool | None = None
        if next_present in {"1", "true", "True"}:
            pres_arg = True
        elif next_present in {"0", "false", "False"}:
            pres_arg = False
        res = await store.toggle_camp_presence_day(
            event_id,
            kind=kind,
            person_key=person_key,
            day_iso=day_iso,
            present=pres_arg,
            event_type=event_type.strip(),
            meal_pos=meal_pos.strip(),
        )
        hc = await store.get_camp_headcount(event_id, pii_cipher=pii_cipher)
        fc = next((f for f in hc["forecast"] if f["date"] == res["day"]), None)
        is_pres = bool(res["present"])
        next_val = "0" if is_pres else "1"
        bg = "#22c55e" if is_pres else "#fca5a5"
        fg = "#fff" if is_pres else "#7f1d1d"
        sym = "✓" if is_pres else "×"
        oob = ""
        if fc:
            oob = (
                f'<span id="hc-meal-b-{fc["date"]}" hx-swap-oob="true">{fc["total_breakfast"]}</span>'
                f'<span id="hc-meal-l-{fc["date"]}" hx-swap-oob="true">{fc["total_lunch"]}</span>'
                f'<span id="hc-meal-d-{fc["date"]}" hx-swap-oob="true">{fc["total_dinner"]}</span>'
            )
        vals_json = html.escape(json.dumps({"kind": kind, "person_key": person_key, "day_iso": res["day"], "next_present": next_val}), quote=True)
        return HTMLResponse(
            f'<button type="button" '
            f'hx-post="/admin/camps/{event_id}/headcount/toggle-day" '
            f'hx-vals="{vals_json}" ' 
            f'hx-swap="outerHTML" '
            f'title="{res["day"]}: {"на базе" if is_pres else "отсутствует"} (нажмите для переключения)" '
            f'style="width:30px;height:28px;border:none;border-radius:6px;background:{bg};color:{fg};font-weight:800;cursor:pointer;">{sym}</button>'
            + oob
        )

    @router.get("/admin/camps/{event_id}/headcount/export.csv")
    async def admin_camp_headcount_export(
        event_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        hc = await store.get_camp_headcount(event_id, pii_cipher=pii_cipher)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "Дата",
            "Завтрак (дети)", "Завтрак (штаб)", "Завтрак (ИТОГО)",
            "Обед (дети)", "Обед (штаб)", "Обед (ИТОГО)",
            "Ужин (дети)", "Ужин (штаб)", "Ужин (ИТОГО)",
        ])
        for d in hc["forecast"]:
            writer.writerow([
                d["date"],
                d["students_breakfast"], d["staff_breakfast"], d["total_breakfast"],
                d["students_lunch"], d["staff_lunch"], d["total_lunch"],
                d["students_dinner"], d["staff_dinner"], d["total_dinner"],
            ])
        data = ("﻿" + buf.getvalue()).encode("utf-8")
        return Response(
            content=data,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="camp_meals_{str(event_id)[:8]}.csv"'},
        )

    @router.post("/admin/camps/{event_id}/operational-status")
    async def admin_camp_operational_status(
        event_id: UUID,
        local_id: str = Form(...),
        status_val: str = Form(...),
        comment: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Update on-camp operational status (CHECKED_IN, DEPARTED, CONFIRMED, DECLINED)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        res = await store.set_camp_operational_status(event_id, local_id, status_val, comment)
        if res is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Camp application not found")
        log_port.emit(
            f"user:{human.user_id}",
            "camp.operational_status",
            str(event_id),
            "ALLOW",
            {"local_id": local_id, "status": res["status"]},
        )
        return _flash_redirect(f"/admin/camps/{event_id}", f"Статус участника: {res['status']}")

    @router.post("/admin/camps/{event_id}/record-score")
    async def admin_camp_record_score(
        event_id: UUID,
        local_id: str = Form(...),
        tour_key: str = Form(...),
        score: float = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Record an internal camp test score into core.facts."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        res = await store.record_camp_score(event_id, local_id, tour_key, score, actor_user_id=human.user_id)
        if res is None:
            return _flash_redirect(f"/admin/camps/{event_id}", "Не удалось записать балл (возможно, мероприятие заморожено)")
        log_port.emit(
            f"user:{human.user_id}",
            "camp.record_score",
            str(event_id),
            "ALLOW",
            {"local_id": local_id, "field_key": res["field_key"], "score": score},
        )
        return _flash_redirect(f"/admin/camps/{event_id}", f"Записан балл {score} в {res['field_key']}")

    @router.post("/admin/camps/{event_id}/staff/add")
    async def admin_camp_staff_add(
        event_id: UUID,
        user_id: UUID = Form(...),
        role_code: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Assign a teacher, curator, or jury member to an event."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        all_u = await store.list_users_admin()
        target_u = next((u for u in all_u if str(u.get("user_id")) == str(user_id)), None)
        if target_u is not None:
            u_roles = set(target_u.get("global_roles") or []) or {str(target_u.get("role") or "STUDENT").upper()}
            if u_roles == {"STUDENT"}:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Нельзя назначить пользователя с единственной ролью STUDENT в штаб сборов")
        await store.assign_event_role(event_id, user_id, role_code.strip(), {}, human.user_id)
        log_port.emit(f"user:{human.user_id}", "event.staff_add", str(event_id), "ALLOW", {"role_code": role_code})
        return _flash_redirect(f"/admin/camps/{event_id}?tab=settings", f"Сотрудник назначен ({role_code})")

    @router.post("/admin/camps/{event_id}/staff/remove")
    async def admin_camp_staff_remove(
        event_id: UUID,
        user_id: UUID = Form(...),
        role_code: str = Form(...),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Remove a teacher/jury event role assignment."""
        if not _is_admin(human):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="ADMIN required")
        await store.remove_event_role(event_id, user_id, role_code.strip())
        log_port.emit(f"user:{human.user_id}", "event.staff_remove", str(event_id), "ALLOW", {"role_code": role_code})
        return _flash_redirect(f"/admin/camps/{event_id}", "Роль сотрудника снята")

    @router.post("/admin/camps/{event_id}/select-rating")
    async def admin_camp_select_rating(
        event_id: UUID,
        metric_key: str = Form(...),
        min_score: float = Form(...),
        grade_filter: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Auto-select subjects meeting rating threshold into camp (SELECTED)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        grade_int = int(grade_filter.strip()) if grade_filter.strip() else None
        added = await store.select_camp_by_rating(event_id, metric_key.strip(), min_score, grade_int)
        log_port.emit(
            f"user:{human.user_id}",
            "camp.select_rating",
            str(event_id),
            "ALLOW",
            {"metric_key": metric_key, "min_score": min_score, "added": added},
        )
        return _flash_redirect(f"/admin/camps/{event_id}", f"Отобрано участников: {added}")

    @router.post("/admin/camps/{event_id}/select-rating/preview", response_class=HTMLResponse)
    async def admin_camp_select_rating_preview(
        request: Request,
        event_id: UUID,
        metric_key: str = Form(...),
        min_score: float = Form(...),
        grade_filter: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX step 1: preview candidates meeting threshold before committing selection."""
        if human.session_id is None or not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        grade_int = int(grade_filter.strip()) if grade_filter.strip() else None
        candidates = await store.preview_camp_by_rating(
            human.session_id, event_id, metric_key.strip(), min_score, grade_int, pii_cipher=pii_cipher
        )
        return _render(
            "partials/camp_selection_preview.html",
            await _ctx(
                request,
                human,
                event_id=event_id,
                metric_key=metric_key.strip(),
                min_score=min_score,
                candidates=candidates,
                camp_admin_status_labels=CAMP_ADMIN_STATUS_LABELS,
            ),
        )

    @router.post("/admin/camps/{event_id}/select-rating/confirm")
    async def admin_camp_select_rating_confirm(
        request: Request,
        event_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Step 2: add checked candidates to SELECTED and log admin-only exclusion reasons for unchecked ones."""
        if human.session_id is None or not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        form = await request.form()
        metric_key = str(form.get("metric_key", "") or "").strip()
        all_picks = [str(v) for v in form.getlist("candidate_pick_uids") if str(v)]
        selected_set = {str(v) for v in form.getlist("selected_pick_uids") if str(v)}
        added = 0
        excluded = 0
        for puid in all_picks:
            gid = await store.resolve_pick_uid(human.session_id, puid)
            if gid is None:
                continue
            if puid in selected_set:
                await store.add_camp_application(event_id, gid, source="rating")
                added += 1
            else:
                reason = str(form.get(f"exclude_reason_{puid}", "") or "").strip() or "Исключён администратором при предпросмотре"
                log_port.emit(
                    f"user:{human.user_id}",
                    "camp.selection_excluded",
                    str(event_id),
                    "ALLOW",
                    {"metric_key": metric_key, "pick_uid": puid, "reason": reason},
                )
                excluded += 1
        log_port.emit(
            f"user:{human.user_id}",
            "camp.select_rating_confirm",
            str(event_id),
            "ALLOW",
            {"metric_key": metric_key, "added": added, "excluded": excluded},
        )
        msg = f"Подтверждён набор: добавлено {added}" + (f", исключено {excluded} (причины в аудите)" if excluded else "")
        return _flash_redirect(f"/admin/camps/{event_id}?tab=selection", msg)

    @router.post("/admin/camps/{event_id}/select-single", response_class=HTMLResponse)
    async def admin_camp_select_single(
        event_id: UUID,
        pick_uid: str = Form(...),
        metric_key: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> HTMLResponse:
        """HTMX endpoint: add one previewed candidate to SELECTED immediately."""
        if human.session_id is None or not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        gid = await store.resolve_pick_uid(human.session_id, pick_uid.strip())
        if gid is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Candidate session handle expired")
        await store.add_camp_application(event_id, gid, source="rating")
        log_port.emit(
            f"user:{human.user_id}",
            "camp.select_single",
            str(event_id),
            "ALLOW",
            {"metric_key": metric_key, "pick_uid": pick_uid},
        )
        return HTMLResponse('<span class="badge b-ok">✓ Добавлен в сборы</span>')

    @router.post("/admin/camps/{event_id}/invite")
    async def admin_camp_send_invites(
        request: Request,
        event_id: UUID,
        deadline_text: str = Form(default="в течение 72 часов"),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Transition SELECTED -> INVITED and enqueue delivery tickets."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        portal_url = f"{str(request.base_url).rstrip('/')}/me/camps/{event_id}"
        count = await store.send_camp_invitations(event_id, portal_url, deadline_text.strip())
        log_port.emit(f"user:{human.user_id}", "camp.invite", str(event_id), "ALLOW", {"count": count})
        return _flash_redirect(f"/admin/camps/{event_id}?tab=mailings", f"Приглашений поставлено в очередь: {count}")

    @router.post("/admin/camps/{event_id}/remind")
    async def admin_camp_send_reminders(
        request: Request,
        event_id: UUID,
        stale_hours: int = Form(default=48),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Remind invited participants who did not respond within stale_hours."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        portal_url = f"{str(request.base_url).rstrip('/')}/me/camps/{event_id}"
        count = await store.send_camp_reminders(event_id, stale_hours, portal_url)
        log_port.emit(f"user:{human.user_id}", "camp.remind", str(event_id), "ALLOW", {"count": count, "stale_hours": stale_hours})
        return _flash_redirect(f"/admin/camps/{event_id}?tab=mailings", f"Напоминаний поставлено в очередь: {count}")

    @router.post("/admin/camps/{event_id}/mailings/custom")
    async def admin_camp_custom_mailing(
        request: Request,
        event_id: UUID,
        title: str = Form(...),
        body: str = Form(...),
        audience: str = Form(default="active"),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Enqueue a custom mailing to selected camp participants."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        if not title.strip() or not body.strip():
            return _flash_redirect(f"/admin/camps/{event_id}?tab=mailings", "Укажите тему и текст рассылки")
        portal_url = f"{str(request.base_url).rstrip('/')}/me/camps/{event_id}"
        count = await store.enqueue_camp_custom_mailing(
            event_id, title=title.strip(), body=body.strip(), audience=audience.strip(), portal_url=portal_url
        )
        log_port.emit(
            f"user:{human.user_id}",
            "camp.mailing.custom",
            str(event_id),
            "ALLOW",
            {"audience": audience, "count": count},
        )
        return _flash_redirect(
            f"/admin/camps/{event_id}?tab=mailings",
            f"Произвольная рассылка поставлена в очередь: {count} получателей",
        )

    @router.post("/admin/camps/{event_id}/mailings/{ticket_id}/cancel")
    async def admin_camp_cancel_mailing_ticket(
        event_id: UUID,
        ticket_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Cancel an unsent (PENDING/RETRY) delivery ticket for this camp."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        ok = await store.cancel_delivery_ticket(event_id, ticket_id)
        log_port.emit(f"user:{human.user_id}", "camp.mailing.cancel", str(ticket_id), "ALLOW" if ok else "DENY")
        msg_txt = "Отправка отменена" if ok else "Не удалось отменить (возможно, сообщение уже отправлено)"
        return _flash_redirect(f"/admin/camps/{event_id}?tab=mailings", msg_txt)

    @router.post("/admin/camps/{event_id}/mailings/{ticket_id}/retry")
    async def admin_camp_retry_mailing_ticket(
        event_id: UUID,
        ticket_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Re-enqueue a single delivery ticket for selective re-delivery."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        ok = await store.retry_delivery_ticket(event_id, ticket_id)
        log_port.emit(f"user:{human.user_id}", "camp.mailing.retry", str(ticket_id), "ALLOW" if ok else "DENY")
        msg_txt = "Сообщение повторно поставлено в очередь" if ok else "Запись рассылки не найдена"
        return _flash_redirect(f"/admin/camps/{event_id}?tab=mailings", msg_txt)

    @router.post("/admin/camps/{event_id}/moderate")
    async def admin_camp_moderate(
        request: Request,
        event_id: UUID,
        local_id: str = Form(...),
        decision: str = Form(...),
        comment: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Approve (CONFIRMED) or reject (DOCS_REJECTED) camp documents by local_id."""
        await _require_camp_perm(human, event_id, "docs_scans", mode="edit")
        portal_url = f"{str(request.base_url).rstrip('/')}/me/camps/{event_id}"
        res = await store.moderate_camp_application(event_id, local_id, decision, comment, portal_url)
        if res is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Camp application not found")
        log_port.emit(
            f"user:{human.user_id}",
            "camp.moderate",
            str(event_id),
            "ALLOW",
            {"local_id": local_id, "status": res["status"]},
        )
        return _flash_redirect(f"/admin/camps/{event_id}?tab=docs", f"Статус обновлён: {res['status']}")

    @router.post("/admin/camps/{event_id}/status-change/resolve")
    async def admin_camp_resolve_status_change(
        event_id: UUID,
        local_id: str = Form(...),
        decision: str = Form(...),
        comment: str = Form(default=""),
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Approve or reject a student's explicit participation status-change request."""
        await _require_camp_perm(human, event_id, "docs_scans", mode="edit")
        res = await store.resolve_camp_status_change(event_id, local_id=local_id, decision=decision, comment=comment)
        if res is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Camp application not found")
        log_port.emit(
            f"user:{human.user_id}",
            "camp.status_change_resolve",
            str(event_id),
            "ALLOW",
            {"local_id": local_id, "decision": decision, "status": res["status"]},
        )
        msg_txt = "Заявка на изменение статуса одобрена" if decision == "approve" else "Заявка на изменение статуса отклонена"
        return _flash_redirect(f"/admin/camps/{event_id}?tab=docs", msg_txt)

    @router.get("/admin/camps/{event_id}/export.csv")
    async def admin_camp_export_csv(
        event_id: UUID, human: HumanPrincipal = Depends(require_ui_human)
    ) -> Response:
        """Export camp roster CSV with anti-formula-injection protection."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        apps = await store.list_camp_applications(event_id, pii_cipher=pii_cipher)
        rows = [
            {
                "local_id": a["local_id"],
                "participant": a["display_label"],
                "grade": a["grade"] or "",
                "region": a["region"] or "",
                "status": a["status"],
                "source": a["selection_source"],
                "tshirt": a["questionnaire"].get("tshirt_size", ""),
                "dietary": a["questionnaire"].get("dietary_notes", ""),
                "docs_count": sum(1 for v in a["docs"].values() if v),
            }
            for a in apps
        ]
        cols = ["local_id", "participant", "grade", "region", "status", "source", "tshirt", "dietary", "docs_count"]
        csv_bytes = build_rejected_csv(cols[:-1], [{**row, "error_reason": row["docs_count"]} for row in rows]).replace(
            b";error_reason", b";docs_count", 1
        )
        log_port.emit(f"user:{human.user_id}", "camp.export_csv", str(event_id), "ALLOW", {"rows": len(rows)})
        return Response(
            content=csv_bytes,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="camp_{str(event_id)[:8]}.csv"'},
        )

    @router.get("/me/camps/{event_id}", response_class=HTMLResponse)
    async def me_camp_page(
        request: Request,
        event_id: UUID,
        msg: str = "",
        warn: str = "",
        err: str = "",
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> Any:
        """Render student's personal camp status, day-separated schedule, questionnaire, and documents checklist."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if human.subject_gid is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No subject profile")
        app_data = await store.get_my_camp_application(event_id, human.subject_gid)
        if app_data is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Вы не числитесь в списке этих сборов")
        announcements = await store.list_my_camp_announcements(human.subject_gid, event_id=event_id)
        my_sheet_items = await store.get_my_camp_sheet_visible(event_id, human.subject_gid)
        all_sched = await store.get_camp_schedule(event_id)
        my_group = next(
            (
                str(it.get("value") or "").strip()
                for it in my_sheet_items
                if it.get("key") == "study_group"
                or it.get("col_key") == "study_group"
                or "групп" in str(it.get("label") or "").lower()
            ),
            "",
        )
        my_schedule = [
            s for s in all_sched
            if (not s.get("group_name"))
            or s.get("group_name") in {"Все группы", "Все"}
            or (my_group and s.get("group_name") == my_group)
        ]
        study_groups = await store.list_camp_groups(event_id)
        gnames = [g["name"] for g in study_groups]
        tt = await store.get_camp_timetable(event_id)
        today_iso = camp_schedule.current_camp_today_iso()

        my_schedule_days: list[dict[str, Any]] = []
        my_schedule_past_days: list[dict[str, Any]] = []
        unready_future_days = 0

        for dk, d_obj in sorted((tt.get("days") or {}).items()):
            if not isinstance(d_obj, dict) or not d_obj.get("rows"):
                continue
            is_today = dk == today_iso
            is_ready = bool(d_obj.get("is_ready"))
            is_future = dk > today_iso
            if is_future and not is_ready:
                unready_future_days += 1
                continue
            d_lbl = d_obj.get("label") or camp_schedule.format_day_label(dk)
            day_rows: list[dict[str, Any]] = []
            for r in d_obj.get("rows") or []:
                if r.get("kind") == "common":
                    row_item = {
                        "day": d_lbl,
                        "time_range": r.get("time", ""),
                        "label": r.get("label", ""),
                        "subject": r.get("title", ""),
                        "teacher": "",
                        "room": "",
                        "is_common": True,
                    }
                    day_rows.append(row_item)
                    my_schedule.append(row_item)
                else:
                    cell = camp_schedule.resolve_group_cell(r, gnames, my_group)
                    if cell and cell.get("subject"):
                        row_item = {
                            "day": d_lbl,
                            "time_range": f"{r.get('label', '')} ({r.get('time', '')})".strip(),
                            "label": r.get("label", ""),
                            "subject": cell.get("subject", ""),
                            "teacher": cell.get("teacher", ""),
                            "room": cell.get("room", ""),
                            "is_common": False,
                        }
                        day_rows.append(row_item)
                        my_schedule.append(row_item)
            if day_rows:
                day_block = {
                    "day_key": dk,
                    "label": d_lbl,
                    "is_today": is_today,
                    "is_ready": is_ready,
                    "rows": day_rows,
                }
                if dk < today_iso:
                    my_schedule_past_days.append(day_block)
                else:
                    my_schedule_days.append(day_block)

        profile_fields = await store.get_subject_profile_fields(human.subject_gid, pii_cipher=pii_cipher)
        rkeys = [
            str(d.get("reusable_key") or "").strip()
            for d in (app_data.get("form_config") or {}).get("documents", [])
            if str(d.get("reusable_key") or "").strip()
        ]
        reusable_docs = (
            await store.find_reusable_student_docs(human.subject_gid, rkeys, exclude_event_id=event_id)
            if rkeys
            else {}
        )
        return _render(
            "me_camp.html",
            await _ctx(
                request,
                human,
                active_nav="me",
                app=app_data,
                profile_fields=profile_fields,
                reusable_docs=reusable_docs,
                announcements=announcements,
                my_sheet_items=my_sheet_items,
                my_schedule=my_schedule,
                my_schedule_days=my_schedule_days,
                my_schedule_past_days=my_schedule_past_days,
                unready_future_days=unready_future_days,
                my_group=my_group,
                msg=msg,
                warn=warn,
                err=err,
            ),
        )

    @router.get("/admin/camps/{event_id}/files/{file_id}")
    async def admin_camp_view_file(
        event_id: UUID,
        file_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> Response:
        """Decrypt and stream a student's Class 1 scan from FileVaultDriver for authorized camp staff."""
        await _require_camp_perm(human, event_id, "docs_scans", mode="view")
        rec = await store.get_file_record(file_id)
        linked_ok = False
        if rec is not None and rec.get("event_id") != event_id:
            linked_ok = await store.is_file_linked_to_camp(event_id, file_id, owner_gid=rec.get("owner_gid"))
        if rec is None or (rec.get("event_id") != event_id and not linked_ok):
            log_port.emit(f"user:{human.user_id}", "camp.file_view", str(file_id), "DENY", {"reason": "not_found_or_wrong_event"})
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found for this event")
        try:
            raw_bytes = vault.read_file(str(file_id), rec["file_class"])
        except FileNotFoundError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File missing from vault") from None
        except FileExpiredError:
            raise HTTPException(status_code=status.HTTP_410_GONE, detail="Срок хранения временного файла (TTL) истёк") from None
        log_port.emit(f"user:{human.user_id}", "camp.file_view", str(file_id), "ALLOW", {"event_id": str(event_id)})
        mime = str(rec.get("mime_type") or "application/octet-stream")
        ext = MIME_TO_EXT.get(mime, "")
        return Response(
            content=raw_bytes,
            media_type=mime,
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "sandbox",
                "Content-Disposition": f'inline; filename="doc_{str(file_id)[:8]}{ext}"',
            },
        )

    @router.post("/me/camps/{event_id}/submit")
    async def me_camp_submit(
        request: Request,
        event_id: UUID,
        human: HumanPrincipal = Depends(require_ui_human),
    ) -> RedirectResponse:
        """Submit student's dynamic camp questionnaire & encrypted scans (DOCS_UPLOADED) or decline (DECLINED)."""
        if human.subject_gid is None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No subject profile")
        existing = await store.get_my_camp_application(event_id, human.subject_gid)
        if existing is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Camp application not found")

        form = await request.form()
        action = str(form.get("action", "submit") or "submit").strip()
        cur_status = str(existing.get("status") or "")
        form_cfg = existing.get("form_config") or await store.get_camp_form_config(event_id)

        if action == "request_status_change":
            req_act = str(form.get("requested_action", "") or "").strip()
            reason = str(form.get("status_change_reason", "") or "").strip()
            if len(reason) < 5:
                return _flash_redirect(
                    f"/me/camps/{event_id}",
                    "Укажите причину обращения (не менее 5 символов).",
                    param="err",
                )
            if cur_status in {"CONFIRMED", "CHECKED_IN", "DEPARTED"}:
                req_act = "decline"
            elif cur_status == "DECLINED":
                req_act = "restore"
            else:
                return _flash_redirect(
                    f"/me/camps/{event_id}",
                    "Для текущего статуса отдельная заявка на смену статуса не требуется.",
                    param="err",
                )
            await store.request_camp_status_change(event_id, human.subject_gid, req_act, reason)
            log_port.emit(
                f"user:{human.user_id}",
                "camp.status_change_request",
                str(event_id),
                "ALLOW",
                {"requested_action": req_act},
            )
            return _flash_redirect(
                f"/me/camps/{event_id}",
                "Отправлена заявка на изменение статуса участия. Организаторы рассмотрят её в ближайшее время.",
                param="warn",
            )

        if cur_status in {"CONFIRMED", "CHECKED_IN", "DEPARTED"} and action == "decline":
            return _flash_redirect(
                f"/me/camps/{event_id}",
                "Ваше участие уже подтверждено. Простая отмена невозможна — отправьте заявку на изменение статуса участия.",
                param="err",
            )

        if cur_status == "DECLINED":
            return _flash_redirect(
                f"/me/camps/{event_id}",
                "Вы отказались от участия. Чтобы вернуть заявку, отправьте запрос на изменение статуса участия.",
                param="err",
            )

        questionnaire: dict[str, Any] = dict(existing.get("questionnaire") or {})
        inc_comment = str(form.get("incomplete_docs_comment", "") or "").strip()
        if inc_comment:
            questionnaire["_incomplete_docs_comment"] = inc_comment
        pii_sync_updates: dict[str, str] = {}
        custom_val_errs: list[str] = []
        for q in form_cfg.get("questions", []):
            qkey = q["key"]
            raw_val = form.get(f"q_{qkey}")
            if raw_val is None:
                raw_val = form.get(qkey)
            if raw_val is not None:
                clean_val = str(raw_val).strip()
                questionnaire[qkey] = clean_val
                pk = str(q.get("profile_key") or "").strip()
                if pk and clean_val and action != "decline":
                    pii_sync_updates[pk] = clean_val
                elif not pk and clean_val and action != "decline" and q.get("validator"):
                    verr = validate_question_value(clean_val, str(q.get("validator") or ""), str(q.get("label") or qkey))
                    if verr:
                        custom_val_errs.append(verr)
        if action != "decline":
            val_errs = (validate_profile_fields(pii_sync_updates) if pii_sync_updates else []) + custom_val_errs
            if val_errs:
                return RedirectResponse(
                    f"/me/camps/{event_id}?err={quote_plus('; '.join(val_errs))}",
                    status_code=status.HTTP_303_SEE_OTHER,
                )
            if pii_sync_updates:
                pii_sync_updates["_updated_at"] = datetime.now(timezone.utc).strftime("%d.%m.%Y %H:%M")
                await store.update_student_pii_card(human.subject_gid, pii_sync_updates, pii_cipher=pii_cipher)

        legacy_file_aliases = {
            "passport_scan": "file_passport",
            "school_cert": "file_school",
            "medical_cert": "file_medical",
            "parent_consent": "file_consent",
        }
        docs: dict[str, Any] = dict(existing.get("docs") or {})
        uploaded_count = 0
        reused_count = 0
        if action != "decline":
            req_rkeys = [
                str(d.get("reusable_key") or "").strip()
                for d in form_cfg.get("documents", [])
                if str(d.get("reusable_key") or "").strip()
            ]
            reusable_map = (
                await store.find_reusable_student_docs(human.subject_gid, req_rkeys, exclude_event_id=event_id)
                if req_rkeys
                else {}
            )
            for dspec in form_cfg.get("documents", []):
                slot_key = dspec["key"]
                rkey = str(dspec.get("reusable_key") or "").strip()
                upload = form.get(f"file_{slot_key}")
                if (upload is None or not hasattr(upload, "read")) and slot_key in legacy_file_aliases:
                    upload = form.get(legacy_file_aliases[slot_key])
                has_new_file = (
                    upload is not None
                    and hasattr(upload, "read")
                    and bool((getattr(upload, "filename", "") or "").strip())
                )
                if not has_new_file:
                    reuse_raw = str(form.get(f"reuse_doc_{slot_key}", "") or "").strip()
                    if reuse_raw and rkey:
                        try:
                            reuse_fid = UUID(reuse_raw)
                        except ValueError:
                            raise HTTPException(
                                status_code=status.HTTP_400_BAD_REQUEST,
                                detail="Некорректный идентификатор ранее загруженного файла.",
                            ) from None
                        frec = await store.get_file_record(reuse_fid)
                        if frec is None or frec.get("owner_gid") != human.subject_gid:
                            log_port.emit(
                                f"user:{human.user_id}",
                                "camp.doc_reuse",
                                str(reuse_fid),
                                "DENY",
                                {"reason": "ownership_mismatch", "event_id": str(event_id)},
                            )
                            raise HTTPException(
                                status_code=status.HTTP_403_FORBIDDEN,
                                detail="Нельзя использовать чужой или несуществующий файл.",
                            )
                        exp = frec.get("expires_at")
                        if exp is not None and exp <= datetime.now(timezone.utc):
                            return _flash_redirect(
                                f"/me/camps/{event_id}",
                                f"Срок хранения ранее загруженного файла для «{dspec.get('label', slot_key)}» истёк — загрузите свежий скан.",
                                param="err",
                            )
                        prev_meta = reusable_map.get(rkey) or {}
                        docs[slot_key] = {
                            "file_id": str(reuse_fid),
                            "filename": str(prev_meta.get("filename") or f"{rkey}{MIME_TO_EXT.get(str(frec.get('mime_type') or ''), '')}"),
                            "mime": str(frec.get("mime_type") or prev_meta.get("mime") or "application/octet-stream"),
                            "size_bytes": int(frec.get("size_bytes") or prev_meta.get("size_bytes") or 0),
                            "reusable_key": rkey,
                            "reused": True,
                        }
                        reused_count += 1
                    continue
                orig_name = Path(str(upload.filename)).name
                ext = Path(orig_name).suffix.lower()
                if ext not in ALLOWED_SCAN_EXTS:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"Неподдерживаемый формат файла '{orig_name}'. Разрешены: PDF, JPG, PNG.",
                    )
                content = await upload.read()
                if not content:
                    continue
                if len(content) > MAX_SCAN_BYTES:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"Файл '{orig_name}' превышает лимит 10 МБ.",
                    )
                if not _validate_scan_magic_bytes(ext, content):
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"Содержимое файла '{orig_name}' не соответствует формату {ext.upper()}.",
                    )
                fid = uuid4()
                mime = ALLOWED_SCAN_EXTS[ext]
                storage_cls = dspec.get("storage_class", "pii_vault")
                if storage_cls not in {"pii_vault", "event_ttl"}:
                    storage_cls = "pii_vault"
                if storage_cls == "event_ttl":
                    ttl_days = max(1, min(3650, int(dspec.get("ttl_days") or 90)))
                    expires_at = datetime.now(timezone.utc) + timedelta(days=ttl_days)
                    vault.store_file(str(fid), "event_ttl", content, expires_at=expires_at)
                    storage_key = f"ttl/{fid}.bin"
                    is_enc = False
                else:
                    vault.store_file(str(fid), "pii_vault", content)
                    storage_key = f"pii/{fid}.enc"
                    is_enc = True
                await store.register_file_record(
                    file_id=fid,
                    file_class=storage_cls,
                    owner_gid=human.subject_gid,
                    event_id=event_id,
                    storage_key=storage_key,
                    mime_type=mime,
                    size_bytes=len(content),
                    is_encrypted=is_enc,
                    key_version=1,
                )
                docs[slot_key] = {
                    "file_id": str(fid),
                    "filename": orig_name,
                    "mime": mime,
                    "size_bytes": len(content),
                    "reusable_key": rkey,
                }
                uploaded_count += 1

        res = await store.submit_camp_student_data(event_id, human.subject_gid, action, questionnaire, docs)
        if res is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Camp application not found")
        log_port.emit(
            f"user:{human.user_id}",
            "camp.student_submit",
            str(event_id),
            "ALLOW",
            {"status": res["status"], "uploaded_files": uploaded_count},
        )
        if res["status"] == "DECLINED":
            return _flash_redirect(f"/me/camps/{event_id}", "Вы отказались от участия в сборах.", param="warn")
        return _flash_redirect(f"/me/camps/{event_id}", "Анкета и документы отправлены на проверку.")

    @router.get("/admin/camps/{event_id}/attendance.html", response_class=HTMLResponse)
    async def admin_camp_attendance_sheet(
        event_id: UUID, human: HumanPrincipal = Depends(require_ui_human)
    ) -> HTMLResponse:
        """Render printable HTML attendance & accommodation sheet (escaped, zero raw gid)."""
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN role on this event required")
        events = await store.list_events()
        ev = next((e for e in events if e["event_id"] == event_id), None)
        if ev is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
        apps = await store.list_camp_applications(event_id, pii_cipher=pii_cipher)
        rows_html: list[str] = []
        for idx, a in enumerate(apps, start=1):
            rows_html.append(
                f"<tr>"
                f"<td>{idx}</td>"
                f"<td><code>{html.escape(str(a['local_id']))}</code></td>"
                f"<td><strong>{html.escape(str(a['display_label']))}</strong></td>"
                f"<td>{html.escape(str(a['grade'] or '—'))}</td>"
                f"<td>{html.escape(str(a['region'] or '—'))}</td>"
                f"<td>{html.escape(str(a['status']))}</td>"
                f"<td>{html.escape(str(a['questionnaire'].get('tshirt_size', '—')))}</td>"
                f"<td>{html.escape(str(a['questionnaire'].get('dietary_notes', '—')))}</td>"
                f"<td style='width:120px'></td>"
                f"</tr>"
            )
        safe_title = html.escape(str(ev["title"]))
        page = (
            "<!DOCTYPE html><html lang='ru'><head><meta charset='utf-8'>"
            f"<title>Ведомость явки — {safe_title}</title>"
            "<style>body{font-family:sans-serif;padding:20px;color:#111}table{width:100%;border-collapse:collapse;font-size:12.5px}"
            "th,td{border:1px solid #333;padding:6px 8px;text-align:left}th{background:#f1f5f9}"
            "@media print{.no-print{display:none}}</style></head><body>"
            f"<div class='no-print' style='margin-bottom:12px'><button onclick='window.print()'>Печать / Сохранить PDF</button> "
            f"<a href='/admin/camps/{event_id}'>← Назад к сборам</a></div>"
            f"<h2>Ведомость явки и расселения: {safe_title}</h2>"
            "<table><thead><tr><th>№</th><th>Код</th><th>Участник</th><th>Класс</th><th>Регион</th>"
            "<th>Статус</th><th>Футболка</th><th>Питание</th><th>Подпись / Явка</th></tr></thead>"
            f"<tbody>{''.join(rows_html) or '<tr><td colspan=9>Список пуст</td></tr>'}</tbody></table></body></html>"
        )
        log_port.emit(f"user:{human.user_id}", "camp.attendance_sheet", str(event_id), "ALLOW", {"rows": len(apps)})
        return HTMLResponse(page)

    @router.get("/admin/camps/{event_id}/student/{local_id}")
    async def admin_camp_student_redirect(
        event_id: UUID,
        local_id: str,
        human: HumanPrincipal | None = Depends(current_human_optional),
    ) -> RedirectResponse:
        """Resolve camp local_id to subject gid server-side and redirect to the Student Dossier."""
        if human is None:
            return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if not await _can_manage_event(human, event_id):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Staff or ADMIN required")
        gid = await store.resolve_local_id_to_gid(event_id, local_id)
        if gid is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Participant not found")
        return RedirectResponse(f"/admin/students/gid/{gid}", status_code=status.HTTP_303_SEE_OTHER)

    return router
