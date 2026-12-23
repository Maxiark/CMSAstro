"""Decoupled camp schedule module helpers operating strictly via CoreStore get/save_event_config."""

from __future__ import annotations

from copy import deepcopy
from datetime import date, datetime, timedelta, timezone
from typing import Any
from uuid import UUID, uuid4

from src.core.db import CoreStore, _build_default_timetable_rows

_RU_WEEKDAYS = ("пн", "вт", "ср", "чт", "пт", "сб", "вс")
_MSK_TZ = timezone(timedelta(hours=3))


def _parse_iso(val: Any) -> date | None:
    """Parse YYYY-MM-DD string into a date object or return None."""
    s = str(val or "").strip()[:10]
    if len(s) != 10:
        return None
    try:
        return date.fromisoformat(s)
    except ValueError:
        return None


def format_day_label(day_key: str) -> str:
    """Format an ISO date string as 'DD.MM.YYYY, пн' or return the raw key."""
    d = _parse_iso(day_key)
    if not d:
        return day_key
    return f"{d.strftime('%d.%m.%Y')}, {_RU_WEEKDAYS[d.weekday()]}"


def current_camp_today_iso() -> str:
    """Return current camp calendar date (Europe/Moscow UTC+3) in YYYY-MM-DD format."""
    return datetime.now(_MSK_TZ).date().isoformat()


def build_camp_days_timeline(
    event_cfg: dict[str, Any],
    timetable: dict[str, Any],
    today_iso: str = "",
) -> dict[str, Any]:
    """Build ordered list of all camp days (start_date..end_date + existing days) with default-open and ready state."""
    days_map: dict[str, Any] = dict((timetable or {}).get("days") or {})
    info = event_cfg.get("info") if isinstance(event_cfg.get("info"), dict) else {}
    hc = event_cfg.get("headcount") if isinstance(event_cfg.get("headcount"), dict) else {}
    d_start = _parse_iso(info.get("start_date")) or _parse_iso(hc.get("start_date"))
    d_end = _parse_iso(info.get("end_date")) or _parse_iso(hc.get("end_date"))

    all_keys: set[str] = set(days_map.keys())
    if d_start and d_end and d_end >= d_start and (d_end - d_start).days <= 45:
        cur = d_start
        while cur <= d_end:
            all_keys.add(cur.isoformat())
            cur += timedelta(days=1)

    sorted_keys = sorted(all_keys)
    today_s = today_iso or current_camp_today_iso()
    has_today = today_s in sorted_keys
    default_open_key = today_s if has_today else (sorted_keys[0] if sorted_keys else "")

    timeline: list[dict[str, Any]] = []
    for dk in sorted_keys:
        dobj = days_map.get(dk)
        timeline.append(
            {
                "day_key": dk,
                "label": (dobj.get("label") if isinstance(dobj, dict) and dobj.get("label") else format_day_label(dk)),
                "has_schedule": isinstance(dobj, dict) and bool(dobj.get("rows")),
                "is_ready": bool(dobj.get("is_ready")) if isinstance(dobj, dict) else False,
                "day_obj": dobj if isinstance(dobj, dict) else None,
                "is_today": dk == today_s,
                "is_default_open": dk == default_open_key,
            }
        )

    has_template = bool((timetable or {}).get("template_rows"))
    created_days = [
        {"day_key": t["day_key"], "label": t["label"]}
        for t in timeline
        if t["has_schedule"]
    ]
    return {
        "timeline": timeline,
        "created_days": created_days,
        "has_template": has_template,
        "default_open_key": default_open_key,
    }


def _strip_rows_for_template(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Strip subjects/teachers/rooms from pair rows while keeping structure, times, common rows, and spans."""
    out: list[dict[str, Any]] = []
    for r in rows:
        nr = {
            "row_id": f"r_{uuid4().hex[:8]}",
            "kind": r.get("kind", "pair"),
            "label": str(r.get("label") or ""),
            "time": str(r.get("time") or ""),
            "title": str(r.get("title") or ""),
            "cells": {},
        }
        if nr["kind"] == "pair" and isinstance(r.get("cells"), dict):
            for gn, c in r["cells"].items():
                sp = int(c.get("span", 1) or 1) if isinstance(c, dict) else 1
                if sp > 1:
                    nr["cells"][gn] = {"subject": "", "teacher": "", "room": "", "span": sp}
        out.append(nr)
    return out


async def save_day_as_template(store: CoreStore, event_id: UUID, day_key: str) -> bool:
    """Save a day's row structure (without subjects/teachers) as the default template for this camp."""
    cfg = await store.get_event_config(event_id)
    tt = dict(cfg.get("timetable") or {"days": {}})
    days = dict(tt.get("days") or {})
    day_obj = days.get(day_key)
    if not isinstance(day_obj, dict) or not day_obj.get("rows"):
        return False
    tt["template_rows"] = _strip_rows_for_template(day_obj["rows"])
    cfg["timetable"] = tt
    await store.save_event_config(event_id, cfg)
    return True


async def toggle_day_ready(store: CoreStore, event_id: UUID, day_key: str, is_ready: bool) -> bool:
    """Toggle whether a camp day's schedule is marked ready/published for students."""
    cfg = await store.get_event_config(event_id)
    tt = dict(cfg.get("timetable") or {"days": {}})
    days = dict(tt.get("days") or {})
    day_obj = days.get(day_key)
    if not isinstance(day_obj, dict):
        return False
    day_obj = dict(day_obj)
    day_obj["is_ready"] = bool(is_ready)
    days[day_key] = day_obj
    tt["days"] = days
    cfg["timetable"] = tt
    await store.save_event_config(event_id, cfg)
    return True


async def init_day_from_template_or_copy(
    store: CoreStore,
    event_id: UUID,
    day_key: str,
    day_label: str = "",
    source_day_key: str = "",
) -> dict[str, Any]:
    """Initialize a camp day from a copied day, saved camp template, or built-in default template."""
    dk = day_key.strip()
    if not dk:
        dk = current_camp_today_iso()
    cfg = await store.get_event_config(event_id)
    tt = dict(cfg.get("timetable") or {"days": {}})
    days = dict(tt.get("days") or {})

    src_key = source_day_key.strip()
    if src_key and isinstance(days.get(src_key), dict) and days[src_key].get("rows"):
        rows = deepcopy(days[src_key]["rows"])
        for r in rows:
            r["row_id"] = f"r_{uuid4().hex[:8]}"
    elif isinstance(tt.get("template_rows"), list) and tt["template_rows"]:
        rows = deepcopy(tt["template_rows"])
        for r in rows:
            r["row_id"] = f"r_{uuid4().hex[:8]}"
    else:
        rows = _build_default_timetable_rows()

    day_obj = {
        "label": day_label.strip() or format_day_label(dk),
        "is_ready": False,
        "rows": rows,
    }
    days[dk] = day_obj
    tt["days"] = days
    cfg["timetable"] = tt
    await store.save_event_config(event_id, cfg)
    return day_obj


async def save_day_bulk(
    store: CoreStore,
    event_id: UUID,
    day_key: str,
    rows_payload: list[dict[str, Any]],
    group_names: list[str] | None = None,
) -> dict[str, Any] | None:
    """Save all rows and cells of a camp timetable day in one atomic config update, stripping absorbed span cells."""
    cfg = await store.get_event_config(event_id)
    tt = dict(cfg.get("timetable") or {"days": {}})
    days = dict(tt.get("days") or {})
    day_obj = dict(days.get(day_key) or {"label": format_day_label(day_key), "is_ready": False, "rows": []})

    cleaned_rows: list[dict[str, Any]] = []
    for raw in rows_payload:
        if not isinstance(raw, dict):
            continue
        kind = "common" if str(raw.get("kind") or "pair") == "common" else "pair"
        row_id = str(raw.get("row_id") or "").strip() or f"r_{uuid4().hex[:8]}"
        label = str(raw.get("label") or "").strip()
        time_str = str(raw.get("time") or "").strip()
        title = str(raw.get("title") or "").strip()
        cells_in = raw.get("cells") if isinstance(raw.get("cells"), dict) else {}
        cleaned_cells: dict[str, dict[str, Any]] = {}
        if kind == "pair":
            if group_names:
                i = 0
                n = len(group_names)
                while i < n:
                    gn = group_names[i]
                    c = cells_in.get(gn)
                    if isinstance(c, dict):
                        subj = str(c.get("subject") or "").strip()
                        teach = str(c.get("teacher") or "").strip()
                        room = str(c.get("room") or "").strip()
                        try:
                            sp = max(1, min(n - i, int(c.get("span") or 1)))
                        except (TypeError, ValueError):
                            sp = 1
                        if subj or teach or room or sp > 1:
                            cleaned_cells[gn] = {
                                "subject": subj,
                                "teacher": teach,
                                "room": room,
                                "span": sp,
                            }
                        i += sp
                    else:
                        i += 1
            else:
                for gn, c in cells_in.items():
                    if not isinstance(c, dict):
                        continue
                    subj = str(c.get("subject") or "").strip()
                    teach = str(c.get("teacher") or "").strip()
                    room = str(c.get("room") or "").strip()
                    try:
                        sp = max(1, min(20, int(c.get("span") or 1)))
                    except (TypeError, ValueError):
                        sp = 1
                    if subj or teach or room or sp > 1:
                        cleaned_cells[str(gn)] = {
                            "subject": subj,
                            "teacher": teach,
                            "room": room,
                            "span": sp,
                        }
        cleaned_rows.append(
            {
                "row_id": row_id,
                "kind": kind,
                "label": label,
                "time": time_str,
                "title": title,
                "cells": cleaned_cells,
            }
        )

    day_obj["rows"] = cleaned_rows
    days[day_key] = day_obj
    tt["days"] = days
    cfg["timetable"] = tt
    await store.save_event_config(event_id, cfg)
    return day_obj


def _row_spans(row: dict[str, Any], group_names: list[str]) -> list[tuple[int, int]]:
    """Return list of (start_idx, end_idx_exclusive) merged cell segments for a pair row."""
    n = len(group_names)
    cells = row.get("cells") if isinstance(row.get("cells"), dict) else {}
    segs: list[tuple[int, int]] = []
    i = 0
    while i < n:
        c = cells.get(group_names[i]) or {}
        try:
            sp = max(1, min(n - i, int(c.get("span") or 1)))
        except (TypeError, ValueError):
            sp = 1
        segs.append((i, i + sp))
        i += sp
    return segs


def resolve_group_cell(row: dict[str, Any], group_names: list[str], target_group: str) -> dict[str, Any] | None:
    """Resolve the cell covering target_group in a pair row, respecting merged colspan blocks."""
    if not target_group:
        return None
    cells = row.get("cells") if isinstance(row.get("cells"), dict) else {}
    if target_group in cells:
        return cells[target_group]
    if target_group not in group_names:
        return None
    target_idx = group_names.index(target_group)
    for lo, hi in _row_spans(row, group_names):
        if lo <= target_idx < hi:
            return cells.get(group_names[lo])
    return None


def _expand_span_closure(
    row_a: dict[str, Any],
    row_b: dict[str, Any],
    group_names: list[str],
    col_idx: int,
) -> tuple[int, int]:
    """Compute minimal [lo, hi) column range covering all overlapping merged cells in both rows."""
    segs_a = _row_spans(row_a, group_names)
    segs_b = _row_spans(row_b, group_names)
    lo, hi = col_idx, col_idx + 1
    changed = True
    while changed:
        changed = False
        for s_lo, s_hi in segs_a + segs_b:
            if s_lo < hi and s_hi > lo:
                if s_lo < lo:
                    lo = s_lo
                    changed = True
                if s_hi > hi:
                    hi = s_hi
                    changed = True
    return lo, hi


def _swap_segments_in_row(row: dict[str, Any], group_names: list[str], seg_idx_a: int, seg_idx_b: int) -> bool:
    """Swap two segments horizontally within a single pair row and rebuild cells cleanly."""
    segs = _row_spans(row, group_names)
    if seg_idx_a < 0 or seg_idx_b < 0 or seg_idx_a >= len(segs) or seg_idx_b >= len(segs) or seg_idx_a == seg_idx_b:
        return False
    cells = row.get("cells") if isinstance(row.get("cells"), dict) else {}
    seg_objs: list[tuple[int, dict[str, Any] | None]] = []
    for lo, hi in segs:
        c = cells.get(group_names[lo])
        seg_objs.append((hi - lo, deepcopy(c) if c is not None else None))

    seg_objs[seg_idx_a], seg_objs[seg_idx_b] = seg_objs[seg_idx_b], seg_objs[seg_idx_a]

    new_cells: dict[str, dict[str, Any]] = {}
    pos = 0
    for width, obj in seg_objs:
        if pos >= len(group_names):
            break
        if obj is not None:
            obj["span"] = width
            new_cells[group_names[pos]] = obj
        elif width > 1:
            new_cells[group_names[pos]] = {"subject": "", "teacher": "", "room": "", "span": width}
        pos += width
    row["cells"] = new_cells
    return True


async def swap_pair_cells(
    store: CoreStore,
    event_id: UUID,
    day_key: str,
    row_id: str,
    group_idx: int,
    group_names: list[str],
    direction: str = "",
    target_row_id: str = "",
    target_group_idx: int | None = None,
) -> bool:
    """Swap a pair cell (or merged block) vertically (up/down/target_row) or horizontally (left/right/target_group)."""
    if not group_names or group_idx < 0 or group_idx >= len(group_names):
        return False
    cfg = await store.get_event_config(event_id)
    tt = dict(cfg.get("timetable") or {"days": {}})
    days = dict(tt.get("days") or {})
    day_obj = days.get(day_key)
    if not isinstance(day_obj, dict):
        return False
    rows: list[dict[str, Any]] = list(day_obj.get("rows") or [])
    pair_indices = [i for i, r in enumerate(rows) if r.get("kind") == "pair"]

    src_row_pos = next((i for i, r in enumerate(rows) if r.get("row_id") == row_id), -1)
    if src_row_pos not in pair_indices:
        return False

    # Horizontal swap within the same row (left/right arrows or same-row drag-and-drop)
    if direction in ("left", "right") or (
        target_group_idx is not None
        and (not target_row_id.strip() or target_row_id.strip() == row_id)
        and target_group_idx != group_idx
    ):
        row_a = rows[src_row_pos]
        segs = _row_spans(row_a, group_names)
        src_seg = next((idx for idx, (lo, hi) in enumerate(segs) if lo <= group_idx < hi), -1)
        if src_seg < 0:
            return False
        if direction == "left":
            tgt_seg = src_seg - 1
        elif direction == "right":
            tgt_seg = src_seg + 1
        else:
            tgt_seg = next((idx for idx, (lo, hi) in enumerate(segs) if lo <= int(target_group_idx) < hi), -1)
        if not _swap_segments_in_row(row_a, group_names, src_seg, tgt_seg):
            return False
        rows[src_row_pos] = row_a
        day_obj["rows"] = rows
        days[day_key] = day_obj
        tt["days"] = days
        cfg["timetable"] = tt
        await store.save_event_config(event_id, cfg)
        return True

    tgt_row_pos = -1
    if target_row_id.strip():
        cand = next((i for i, r in enumerate(rows) if r.get("row_id") == target_row_id.strip()), -1)
        if cand in pair_indices and cand != src_row_pos:
            tgt_row_pos = cand
    else:
        p_pos = pair_indices.index(src_row_pos)
        if direction == "up" and p_pos > 0:
            tgt_row_pos = pair_indices[p_pos - 1]
        elif direction == "down" and p_pos + 1 < len(pair_indices):
            tgt_row_pos = pair_indices[p_pos + 1]

    if tgt_row_pos < 0:
        return False

    row_a = rows[src_row_pos]
    row_b = rows[tgt_row_pos]
    cells_a = dict(row_a.get("cells") or {})
    cells_b = dict(row_b.get("cells") or {})

    # Cross-row & cross-column drag-and-drop (single cells)
    if target_group_idx is not None and 0 <= target_group_idx < len(group_names) and target_group_idx != group_idx:
        gn_a = group_names[group_idx]
        gn_b = group_names[target_group_idx]
        va = cells_a.get(gn_a)
        vb = cells_b.get(gn_b)
        sp_a = int((va or {}).get("span") or 1)
        sp_b = int((vb or {}).get("span") or 1)
        if sp_a == 1 and sp_b == 1:
            if vb is not None:
                cells_a[gn_a] = deepcopy(vb)
            else:
                cells_a.pop(gn_a, None)
            if va is not None:
                cells_b[gn_b] = deepcopy(va)
            else:
                cells_b.pop(gn_b, None)
            row_a["cells"] = cells_a
            row_b["cells"] = cells_b
            rows[src_row_pos] = row_a
            rows[tgt_row_pos] = row_b
            day_obj["rows"] = rows
            days[day_key] = day_obj
            tt["days"] = days
            cfg["timetable"] = tt
            await store.save_event_config(event_id, cfg)
            return True

    lo, hi = _expand_span_closure(row_a, row_b, group_names, group_idx)
    for idx in range(lo, hi):
        gn = group_names[idx]
        va = cells_a.get(gn)
        vb = cells_b.get(gn)
        if vb is not None:
            cells_a[gn] = deepcopy(vb)
        else:
            cells_a.pop(gn, None)
        if va is not None:
            cells_b[gn] = deepcopy(va)
        else:
            cells_b.pop(gn, None)

    row_a["cells"] = cells_a
    row_b["cells"] = cells_b
    rows[src_row_pos] = row_a
    rows[tgt_row_pos] = row_b
    day_obj["rows"] = rows
    days[day_key] = day_obj
    tt["days"] = days
    cfg["timetable"] = tt
    await store.save_event_config(event_id, cfg)
    return True
