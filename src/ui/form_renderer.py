"""Universal strictly-escaped HTML form renderer for declarative form.schema.json files."""

from __future__ import annotations

import html
from typing import Any

_TARGET_LABELS = {
    "module": "Модуль (без ПДн)",
    "core_pii": "Ядро · Сейф ПДн",
    "file_vault_pii": "File Vault · ПДн (AES-256)",
    "file_vault_ttl": "File Vault · Временный TTL",
}


def render_form_html(form_schema: dict[str, Any], submit_url: str, show_storage_badges: bool = False) -> str:
    """Render any valid form.schema.json into a clean, XSS-safe HTML5 form."""
    title = html.escape(str(form_schema.get("title", "Форма")))
    form_id = html.escape(str(form_schema.get("form_id", "form")))
    safe_action = html.escape(submit_url)

    blocks: list[str] = []
    for field in form_schema.get("fields", []):
        key = html.escape(str(field["key"]))
        label = html.escape(str(field["label"]))
        ftype = str(field["type"])
        target = str(field["target"])
        target_badge = html.escape(_TARGET_LABELS.get(target, target))
        req = " required" if field.get("required") else ""

        if ftype == "select":
            opts = "".join(
                f'<option value="{html.escape(str(o))}">{html.escape(str(o))}</option>'
                for o in field.get("options", [])
            )
            ctrl = f'<select id="{key}" name="{key}" data-target="{html.escape(target)}"{req}>{opts}</select>'
        elif ftype == "textarea":
            ctrl = f'<textarea id="{key}" name="{key}" data-target="{html.escape(target)}"{req}></textarea>'
        elif ftype == "file":
            accept = ",".join("." + html.escape(str(ext).lstrip(".")) for ext in field.get("accept", []))
            accept_attr = f' accept="{accept}"' if accept else ""
            ctrl = f'<input type="file" id="{key}" name="{key}" data-target="{html.escape(target)}"{accept_attr}{req}>'
        elif ftype == "bool":
            ctrl = f'<input type="checkbox" id="{key}" name="{key}" data-target="{html.escape(target)}">'
        else:
            input_type = {"phone": "tel", "email": "email", "int": "number", "date": "date"}.get(ftype, "text")
            ctrl = f'<input type="{input_type}" id="{key}" name="{key}" data-target="{html.escape(target)}"{req}>'

        badge_html = f' <span class="target-tag">{target_badge}</span>' if show_storage_badges else ""
        blocks.append(
            f'<div class="field-row">'
            f'<label for="{key}">{label}{badge_html}</label>'
            f"{ctrl}"
            f"</div>"
        )

    fields_html = "".join(blocks)
    return (
        "<!DOCTYPE html><html lang=\"ru\"><head><meta charset=\"utf-8\">"
        f"<title>{title}</title>"
        "<style>body{font-family:sans-serif;max-width:640px;margin:24px auto;padding:0 16px;color:#0f172a}"
        ".field-row{margin-bottom:14px;display:flex;flex-direction:column;gap:4px}"
        "label{font-weight:600;font-size:14px}.target-tag{font-weight:500;font-size:11px;color:#475569;"
        "background:#f1f5f9;padding:2px 6px;border-radius:6px;margin-left:6px}"
        "input,select,textarea{padding:8px 10px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px}"
        "button{background:#2563eb;color:#fff;border:none;padding:10px 16px;border-radius:8px;font-weight:600;cursor:pointer}</style>"
        f"</head><body><h1>{title}</h1>"
        f'<form id="{form_id}" method="post" action="{safe_action}" enctype="multipart/form-data">'
        f"{fields_html}"
        '<button type="submit">Отправить</button></form></body></html>'
    )
