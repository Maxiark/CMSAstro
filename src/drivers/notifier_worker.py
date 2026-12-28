"""Production Notifier Worker, Transports (TG / VK / Yandex SMTP / MAX) & Interactive Bot Polling."""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
import smtplib
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Any
from uuid import UUID

import httpx

from src.drivers.notifier import ChannelTransport, DeliveryOutcome, NotifierDriver

logger = logging.getLogger("cmsastro.notifier_worker")

BUILTIN_TEMPLATES: dict[str, str] = {
    "camp_invite": (
        "Приглашение на сборы «{{event_title}}».\n"
        "Пожалуйста, подтвердите участие, заполните анкету и загрузите документы в личном кабинете: {{portal_url}}\n"
        "Срок: {{deadline_text}}"
    ),
    "camp_reminder": (
        "Напоминание по сборам «{{event_title}}».\n"
        "Мы ждём ваше подтверждение и комплект документов в личном кабинете: {{portal_url}}\n"
        "Осталось времени: {{hours_left}}"
    ),
    "camp_docs_rejected": (
        "По документам на сборы «{{event_title}}» есть замечание модератора:\n"
        "{{comment}}\n"
        "Пожалуйста, обновите документы в личном кабинете: {{portal_url}}"
    ),
    "camp_confirmed": (
        "Ваше участие в сборах «{{event_title}}» подтверждено! Документы проверены.\n"
        "Подробности в личном кабинете: {{portal_url}}"
    ),
    "camp_announcement": (
        "Объявление по сборам «{{event_title}}»: {{title}}\n\n"
        "{{body}}\n\n"
        "Кабинет участника: {{portal_url}}"
    ),
    "camp_survey": (
        "Новый опрос на сборах «{{event_title}}»: {{survey_title}}\n"
        "Пройдите опрос в личном кабинете: {{portal_url}}"
    ),
    "test_message": (
        "Тестовое уведомление от портала «{{site_title}}».\n"
        "Канал {{channel}} настроен и работает корректно!"
    ),
}


@dataclass(frozen=True)
class NotifierConfig:
    """Configuration for the privileged Notifier Driver worker (from encrypted DB settings or env)."""

    dry_run: bool = True
    channel_priority: tuple[str, ...] = ("EMAIL", "TG", "MAX")
    portal_base_url: str = ""
    smtp_enabled: bool = True
    smtp_host: str = "smtp.yandex.ru"
    smtp_port: int = 465
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    tg_enabled: bool = True
    telegram_bot_token: str = ""
    telegram_bot_username: str = ""
    vk_enabled: bool = True
    vk_group_id: str = ""
    vk_group_token: str = ""
    max_api_url: str = ""
    max_bot_token: str = ""

    @classmethod
    def from_env(cls) -> NotifierConfig:
        """Load channel credentials and priority from environment variables."""
        raw_prio = os.environ.get("NOTIFIER_CHANNEL_PRIORITY", "EMAIL,TG,MAX")
        prio = tuple(c.strip().upper() for c in raw_prio.split(",") if c.strip()) or ("EMAIL", "TG", "MAX")
        smtp_user = os.environ.get("SMTP_USER", "").strip()
        return cls(
            dry_run=os.environ.get("NOTIFIER_DRY_RUN", "true").lower() == "true",
            channel_priority=prio,
            portal_base_url=os.environ.get("PORTAL_BASE_URL", "").strip(),
            smtp_enabled=True,
            smtp_host=os.environ.get("SMTP_HOST", "smtp.yandex.ru").strip(),
            smtp_port=int(os.environ.get("SMTP_PORT", "465")),
            smtp_user=smtp_user,
            smtp_password=os.environ.get("SMTP_PASSWORD", "").strip(),
            smtp_from=os.environ.get("SMTP_FROM", "").strip() or smtp_user,
            tg_enabled=True,
            telegram_bot_token=os.environ.get("TELEGRAM_BOT_TOKEN", "").strip(),
            telegram_bot_username=os.environ.get("TELEGRAM_BOT_USERNAME", "").strip().lstrip("@"),
            vk_enabled=True,
            vk_group_id=os.environ.get("VK_GROUP_ID", "").strip(),
            vk_group_token=os.environ.get("VK_GROUP_TOKEN", "").strip(),
            max_api_url=os.environ.get("MAX_API_URL", "").strip(),
            max_bot_token=os.environ.get("MAX_BOT_TOKEN", "").strip(),
        )

    @classmethod
    def from_db_settings(
        cls,
        raw: dict[str, Any] | None,
        pii_cipher: Any,
        fallback_env: bool = True,
    ) -> NotifierConfig:
        """Build NotifierConfig from encrypted DB site_settings['notifier_settings'] with optional env fallback."""
        base = cls.from_env() if fallback_env else cls()
        if not isinstance(raw, dict) or not raw:
            return base

        def _dec(enc_key: str, purpose: str, fallback_val: str) -> str:
            tok = str(raw.get(enc_key) or "").strip()
            if tok and pii_cipher is not None:
                try:
                    return pii_cipher.decrypt_secret(tok, purpose)
                except Exception:
                    return ""
            return fallback_val

        raw_prio = raw.get("channel_priority")
        if isinstance(raw_prio, list) and raw_prio:
            prio = tuple(str(c).strip().upper() for c in raw_prio if str(c).strip())
        elif isinstance(raw_prio, str) and raw_prio.strip():
            prio = tuple(c.strip().upper() for c in raw_prio.split(",") if c.strip())
        else:
            prio = base.channel_priority

        smtp_user = str(raw.get("smtp_user") or "").strip() or base.smtp_user
        smtp_from = str(raw.get("smtp_from") or "").strip() or smtp_user or base.smtp_from
        try:
            smtp_port = int(raw.get("smtp_port") or base.smtp_port)
        except (TypeError, ValueError):
            smtp_port = 465

        return cls(
            dry_run=bool(raw.get("dry_run")) if "dry_run" in raw else base.dry_run,
            channel_priority=prio or ("TG", "VK", "EMAIL", "MAX"),
            portal_base_url=str(raw.get("portal_base_url") or "").strip() or base.portal_base_url,
            smtp_enabled=bool(raw.get("smtp_enabled", True)),
            smtp_host=str(raw.get("smtp_host") or "").strip() or base.smtp_host or "smtp.yandex.ru",
            smtp_port=smtp_port,
            smtp_user=smtp_user,
            smtp_password=_dec("smtp_password_enc", "notifier:smtp_password", base.smtp_password),
            smtp_from=smtp_from,
            tg_enabled=bool(raw.get("tg_enabled", True)),
            telegram_bot_token=_dec("tg_bot_token_enc", "notifier:telegram_bot_token", base.telegram_bot_token),
            telegram_bot_username=str(raw.get("tg_bot_username") or "").strip().lstrip("@") or base.telegram_bot_username,
            vk_enabled=bool(raw.get("vk_enabled", True)),
            vk_group_id=str(raw.get("vk_group_id") or "").strip() or base.vk_group_id,
            vk_group_token=_dec("vk_group_token_enc", "notifier:vk_group_token", base.vk_group_token),
            max_api_url=base.max_api_url,
            max_bot_token=base.max_bot_token,
        )


class DryRunTransport:
    """Safe transport that records rendered messages in memory without touching external APIs."""

    def __init__(self, channel_name: str) -> None:
        """Initialize dry-run transport for channel_name."""
        self.channel_name = channel_name
        self.sent: list[tuple[str, str]] = []

    async def send(self, recipient_address: str, text: str) -> None:
        """Record rendered message in memory without sending externally."""
        self.sent.append((recipient_address, text))


class YandexSmtpTransport:
    """Sends UTF-8 plain-text email via Yandex SMTP SSL (465) or STARTTLS (587)."""

    def __init__(
        self, host: str, port: int, username: str, password: str, sender: str, subject: str = "Олимпиадная система"
    ) -> None:
        """Configure Yandex SMTP connection parameters."""
        self._host = host
        self._port = port
        self._username = username
        self._password = password
        self._sender = sender
        self._subject = subject

    def _send_sync(self, recipient_address: str, text: str) -> None:
        msg = EmailMessage()
        msg["Subject"] = self._subject
        msg["From"] = self._sender
        msg["To"] = recipient_address
        msg.set_content(text, charset="utf-8")
        if self._port == 465:
            with smtplib.SMTP_SSL(self._host, self._port, timeout=15) as smtp:
                smtp.login(self._username, self._password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(self._host, self._port, timeout=15) as smtp:
                smtp.starttls()
                smtp.login(self._username, self._password)
                smtp.send_message(msg)

    async def send(self, recipient_address: str, text: str) -> None:
        """Send UTF-8 email asynchronously via Yandex SMTP."""
        await asyncio.to_thread(self._send_sync, recipient_address, text)


class TelegramBotTransport:
    """Sends message via official Telegram Bot API sendMessage."""

    def __init__(self, bot_token: str) -> None:
        """Bind Telegram Bot API token."""
        self._url = f"https://api.telegram.org/bot{bot_token}/sendMessage"

    async def send(self, recipient_address: str, text: str) -> None:
        """Deliver message to Telegram chat_id via Bot API."""
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                self._url,
                json={"chat_id": recipient_address, "text": text, "disable_web_page_preview": True},
            )
            resp.raise_for_status()


class VkBotTransport:
    """Sends message to a VK user via VK Community Bot API (messages.send v5.199)."""

    def __init__(self, group_token: str, api_version: str = "5.199") -> None:
        """Bind VK Community API token."""
        self._token = group_token
        self._version = api_version

    async def send(self, recipient_address: str, text: str) -> None:
        """Deliver message to VK user_id / peer_id via VK API messages.send."""
        rand_id = secrets.randbelow(2**31 - 1)
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                "https://api.vk.com/method/messages.send",
                data={
                    "peer_id": str(recipient_address).strip(),
                    "random_id": str(rand_id),
                    "message": text,
                    "access_token": self._token,
                    "v": self._version,
                },
            )
            resp.raise_for_status()
            payload = resp.json()
            if "error" in payload:
                err_msg = payload["error"].get("error_msg", "VK API error")
                raise RuntimeError(f"VK API error: {err_msg}")


class MaxBotTransport:
    """Optional transport: sends message via MAX Bot HTTP API."""

    def __init__(self, api_url: str, bot_token: str) -> None:
        """Bind MAX Bot HTTP API endpoint and bearer token."""
        self._url = api_url.rstrip("/")
        self._token = bot_token

    async def send(self, recipient_address: str, text: str) -> None:
        """Deliver message to MAX user_id via MAX Bot HTTP API."""
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                f"{self._url}/messages",
                headers={"Authorization": f"Bearer {self._token}"},
                json={"user_id": recipient_address, "text": text},
            )
            resp.raise_for_status()


def build_notifier_from_config(
    cfg: NotifierConfig, extra_templates: dict[str, str] | None = None
) -> tuple[NotifierDriver, dict[str, ChannelTransport]]:
    """Assemble NotifierDriver with configured transports (TG / VK / Yandex SMTP / MAX)."""
    templates = {**BUILTIN_TEMPLATES, **(extra_templates or {})}
    transports: dict[str, ChannelTransport] = {}
    if cfg.dry_run:
        for ch in cfg.channel_priority:
            transports[ch] = DryRunTransport(ch)
    else:
        if cfg.tg_enabled and cfg.telegram_bot_token:
            transports["TG"] = TelegramBotTransport(cfg.telegram_bot_token)
        if cfg.vk_enabled and cfg.vk_group_token:
            transports["VK"] = VkBotTransport(cfg.vk_group_token)
        if cfg.smtp_enabled and cfg.smtp_user and cfg.smtp_password:
            transports["EMAIL"] = YandexSmtpTransport(
                cfg.smtp_host, cfg.smtp_port, cfg.smtp_user, cfg.smtp_password, cfg.smtp_from
            )
        if cfg.max_api_url and cfg.max_bot_token:
            transports["MAX"] = MaxBotTransport(cfg.max_api_url, cfg.max_bot_token)
    return NotifierDriver(transports=transports, templates=templates), transports


async def dispatch_with_priority(
    driver: NotifierDriver,
    contact_map: dict[str, str],
    template_id: str,
    flat_vars: dict[str, Any],
    priority: list[str] | None = None,
    attempt: int = 1,
) -> DeliveryOutcome:
    """Dispatch a single notification ticket following configured channel priority."""
    order = list(priority) if priority else (list(getattr(driver, "_transports", {}).keys()) or ["EMAIL", "TG", "MAX"])
    return await driver.dispatch_ticket(
        contact_map=contact_map,
        channel_priority=order,
        template_id=template_id,
        flat_vars=flat_vars,
        attempt=attempt,
    )


async def format_student_schedule_text(store: Any, gid: UUID) -> str:
    """Build a concise plain-text schedule message for a student's active camp(s) respecting visibility rules."""
    from src.modules.camp import schedule as camp_schedule

    my_events = await store.list_my_events(gid)
    camp_evs = [ev for ev in my_events if str(ev.get("module_id") or "") == "camp" and ev.get("status") != "FROZEN"]
    if not camp_evs:
        return "Активных сборов с расписанием сейчас нет."

    today_iso = camp_schedule.current_camp_today_iso()
    parts: list[str] = []
    for ev in camp_evs[:2]:
        eid = ev["event_id"]
        app = await store.get_my_camp_application(eid, gid)
        if not app:
            continue
        my_group = str(app.get("study_group") or "").strip()
        study_groups = await store.list_camp_groups(eid)
        gnames = [g["name"] for g in study_groups]
        tt = await store.get_camp_timetable(eid)
        tt_days = (tt or {}).get("days") or {}
        if not tt_days:
            parts.append(f"📅 {ev['title']}: расписание пока не опубликовано.")
            continue

        days_to_show: list[dict[str, Any]] = []
        for dk, d_obj in sorted(tt_days.items()):
            if not isinstance(d_obj, dict) or not d_obj.get("rows"):
                continue
            is_today = dk == today_iso
            is_ready = bool(d_obj.get("is_ready"))
            if dk < today_iso:
                continue
            if dk > today_iso and not is_ready:
                continue
            d_lbl = d_obj.get("label") or camp_schedule.format_day_label(dk)
            day_rows: list[dict[str, Any]] = []
            for r in d_obj.get("rows") or []:
                if r.get("kind") == "common":
                    day_rows.append(
                        {
                            "time_range": r.get("time", ""),
                            "subject": r.get("title", ""),
                            "is_common": True,
                        }
                    )
                else:
                    cell = camp_schedule.resolve_group_cell(r, gnames, my_group)
                    if cell and cell.get("subject"):
                        day_rows.append(
                            {
                                "time_range": f"{r.get('label', '')} ({r.get('time', '')})".strip(),
                                "subject": cell.get("subject", ""),
                                "teacher": cell.get("teacher", ""),
                                "room": cell.get("room", ""),
                                "is_common": False,
                            }
                        )
            if day_rows:
                days_to_show.append({"label": d_lbl, "is_today": is_today, "rows": day_rows})

        if not days_to_show:
            parts.append(f"📅 {ev['title']}: расписание на сегодня пока не опубликовано.")
            continue
        header = f"📅 {ev['title']}" + (f" ({my_group})" if my_group else "")
        lines = [header]
        for d in days_to_show[:2]:
            tag = " [Сегодня]" if d.get("is_today") else ""
            lines.append(f"\n▸ {d['label']}{tag}")
            for row in d.get("rows") or []:
                if row.get("is_common"):
                    lines.append(f"  {row['time_range']} — {row['subject']}")
                else:
                    extra = []
                    if row.get("teacher"):
                        extra.append(row["teacher"])
                    if row.get("room"):
                        extra.append(f"ауд. {row['room']}")
                    suffix = f" ({', '.join(extra)})" if extra else ""
                    lines.append(f"  {row['time_range']} — {row['subject']}{suffix}")
        parts.append("\n".join(lines))

    return "\n\n".join(parts) if parts else "Расписание пока не опубликовано."


async def format_student_status_text(store: Any, gid: UUID) -> str:
    """Build a concise plain-text summary of a student's active events and camp statuses."""
    from src.ui.shared import CAMP_STATUS_LABELS

    my_events = await store.list_my_events(gid)
    if not my_events:
        return "Вы пока не включены ни в одно активное мероприятие."
    lines = ["📋 Ваши мероприятия:"]
    for ev in my_events[:6]:
        title = ev.get("title") or "Мероприятие"
        st = ev.get("application_status") or ev.get("status") or ""
        lbl = CAMP_STATUS_LABELS.get(st, st)
        lines.append(f"• {title} — {lbl}")
    return "\n".join(lines)


async def handle_bot_command(
    store: Any,
    pii_cipher: Any,
    channel: str,
    chat_id: str,
    text: str,
) -> str:
    """Process an incoming Telegram or VK message/command and return the reply text."""
    ch = channel.strip().upper()
    raw_text = (text or "").strip()
    low = raw_text.lower()
    tokens = raw_text.split()
    cmd = tokens[0].lower() if tokens else ""

    # 1. Account binding: Telegram `/start <token>` or VK `привязать <CODE>` / `start <CODE>`
    bind_token = ""
    if ch == "TG" and cmd == "/start" and len(tokens) >= 2:
        bind_token = tokens[1].strip()
    elif ch == "VK" and cmd in {"привязать", "привязка", "start", "/start", "код"} and len(tokens) >= 2:
        bind_token = tokens[1].strip().upper()

    if bind_token:
        site = await store.get_site_settings()
        tok_map = dict(site.get("messenger_bind_tokens") or {})
        now_iso = datetime.now(timezone.utc).isoformat()
        rec = tok_map.get(bind_token)
        if not rec or str(rec.get("channel") or "").upper() != ch or str(rec.get("expires_at") or "") < now_iso:
            return "Код привязки не найден или истёк. Запросите новую ссылку/код в личном кабинете на сайте."
        gid = UUID(str(rec["gid"]))
        field_name = "telegram_chat_id" if ch == "TG" else "vk_user_id"
        await store.update_student_pii_card(gid, {field_name: str(chat_id).strip()}, pii_cipher=pii_cipher)
        tok_map.pop(bind_token, None)
        # Prune expired tokens
        tok_map = {k: v for k, v in tok_map.items() if str(v.get("expires_at") or "") >= now_iso}
        await store.update_site_settings({"messenger_bind_tokens": tok_map})
        pii = await store.get_subject_profile_fields(gid, pii_cipher=pii_cipher)
        name = pii.get("full_name") or "участник"
        return (
            f"Готово, {name}! Аккаунт успешно привязан, уведомления подключены.\n"
            "Доступные команды:\n"
            "• расписание (/schedule) — расписание занятий\n"
            "• статус (/status) — ваши мероприятия и статус заявки"
        )

    # 2. Interactive commands for bound students
    if cmd in {"/schedule", "расписание", "📅"} or "расписан" in low:
        subj = await store.find_subject_by_messenger_id(ch, str(chat_id), pii_cipher)
        if not subj:
            return "Ваш аккаунт ещё не привязан. Откройте Личный кабинет на сайте и нажмите «Привязать»."
        return await format_student_schedule_text(store, subj["gid"])

    if cmd in {"/status", "статус", "мероприятия", "📋"} or "статус" in low:
        subj = await store.find_subject_by_messenger_id(ch, str(chat_id), pii_cipher)
        if not subj:
            return "Ваш аккаунт ещё не привязан. Откройте Личный кабинет на сайте и нажмите «Привязать»."
        return await format_student_status_text(store, subj["gid"])

    return (
        "Привет! Я информационный бот олимпиадной системы.\n"
        "Чтобы получать уведомления и расписание, привяжите аккаунт в Личном кабинете на сайте.\n\n"
        "Команды:\n"
        "• /schedule (или «расписание») — расписание сборов\n"
        "• /status (или «статус») — ваши мероприятия"
    )


async def process_due_tickets_once(store: Any, pii_cipher: Any, cfg: NotifierConfig | None = None) -> int:
    """Fetch due delivery tickets from store and dispatch them using current NotifierConfig."""
    if cfg is None:
        site = await store.get_site_settings()
        cfg = NotifierConfig.from_db_settings(site.get("notifier_settings"), pii_cipher, fallback_env=True)
    driver, _ = build_notifier_from_config(cfg)
    tickets = await store.fetch_due_delivery_tickets(limit=25)
    processed = 0
    for t in tickets:
        contacts = await store.get_subject_contacts(t["gid"], pii_cipher=pii_cipher)
        fv = dict(t.get("flat_vars") or {})
        if cfg.portal_base_url and str(fv.get("portal_url") or "").startswith("/"):
            fv["portal_url"] = cfg.portal_base_url.rstrip("/") + str(fv["portal_url"])
        outcome = await dispatch_with_priority(
            driver=driver,
            contact_map=contacts,
            template_id=t["template_id"],
            flat_vars=fv,
            priority=list(cfg.channel_priority),
            attempt=int(t.get("attempts") or 0) + 1,
        )
        await store.update_delivery_ticket_status(
            ticket_id=t["ticket_id"],
            status=outcome.status,
            channel_used=outcome.channel_used,
            error=outcome.error,
            backoff_sec=outcome.backoff_sec,
        )
        processed += 1
    return processed


async def _poll_telegram_loop(store: Any, pii_cipher: Any) -> None:
    """Long-polling loop for Telegram bot commands (/start, /schedule, /status, /help)."""
    offset = 0
    reply_kb = {
        "keyboard": [[{"text": "📅 Расписание"}, {"text": "📋 Статус"}]],
        "resize_keyboard": True,
    }
    while True:
        try:
            site = await store.get_site_settings()
            cfg = NotifierConfig.from_db_settings(site.get("notifier_settings"), pii_cipher, fallback_env=True)
            if not (cfg.tg_enabled and cfg.telegram_bot_token and not cfg.dry_run):
                await asyncio.sleep(10)
                continue
            base_url = f"https://api.telegram.org/bot{cfg.telegram_bot_token}"
            async with httpx.AsyncClient(timeout=35.0) as client:
                resp = await client.get(f"{base_url}/getUpdates", params={"timeout": 25, "offset": offset})
                if resp.status_code != 200:
                    await asyncio.sleep(5)
                    continue
                data = resp.json()
                for upd in data.get("result") or []:
                    offset = max(offset, int(upd.get("update_id", 0)) + 1)
                    msg = upd.get("message") or {}
                    chat_id = str((msg.get("chat") or {}).get("id") or "")
                    text = str(msg.get("text") or "")
                    if not chat_id or not text:
                        continue
                    reply = await handle_bot_command(store, pii_cipher, "TG", chat_id, text)
                    await client.post(
                        f"{base_url}/sendMessage",
                        json={"chat_id": chat_id, "text": reply, "reply_markup": reply_kb, "disable_web_page_preview": True},
                    )
        except Exception as exc:
            logger.warning("Telegram poll error: %s", type(exc).__name__)
            await asyncio.sleep(5)


async def _poll_vk_loop(store: Any, pii_cipher: Any) -> None:
    """Long-polling loop for VK Community Bot messages (привязать, расписание, статус)."""
    lp_server = ""
    lp_key = ""
    lp_ts = ""
    while True:
        try:
            site = await store.get_site_settings()
            cfg = NotifierConfig.from_db_settings(site.get("notifier_settings"), pii_cipher, fallback_env=True)
            if not (cfg.vk_enabled and cfg.vk_group_token and cfg.vk_group_id and not cfg.dry_run):
                lp_server = ""
                await asyncio.sleep(10)
                continue
            async with httpx.AsyncClient(timeout=35.0) as client:
                if not lp_server:
                    r = await client.post(
                        "https://api.vk.com/method/groups.getLongPollServer",
                        data={"group_id": cfg.vk_group_id, "access_token": cfg.vk_group_token, "v": "5.199"},
                    )
                    j = r.json().get("response") or {}
                    lp_server = str(j.get("server") or "")
                    lp_key = str(j.get("key") or "")
                    lp_ts = str(j.get("ts") or "")
                    if not lp_server:
                        await asyncio.sleep(10)
                        continue
                r2 = await client.get(lp_server, params={"act": "a_check", "key": lp_key, "ts": lp_ts, "wait": 25})
                j2 = r2.json()
                if "failed" in j2:
                    lp_server = ""
                    continue
                lp_ts = str(j2.get("ts") or lp_ts)
                transport = VkBotTransport(cfg.vk_group_token)
                for upd in j2.get("updates") or []:
                    if upd.get("type") != "message_new":
                        continue
                    msg = (upd.get("object") or {}).get("message") or {}
                    peer_id = str(msg.get("peer_id") or msg.get("from_id") or "")
                    text = str(msg.get("text") or "")
                    if not peer_id or not text:
                        continue
                    reply = await handle_bot_command(store, pii_cipher, "VK", peer_id, text)
                    await transport.send(peer_id, reply)
        except Exception as exc:
            logger.warning("VK poll error: %s", type(exc).__name__)
            lp_server = ""
            await asyncio.sleep(5)


async def run_notifier_worker() -> None:
    """Main entrypoint for the standalone notifier-worker Docker container."""
    import base64
    from src.core.crypto import PiiCipher
    from src.core.db import PostgresCoreStore

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    db_url = os.environ["DATABASE_URL"]
    raw_key = os.environ["PII_MASTER_KEY_V1"].strip()
    pii_cipher = PiiCipher(base64.b64decode(raw_key))
    store = await PostgresCoreStore.create(db_url)
    logger.info("Notifier worker started (queue dispatch + TG/VK bot long-polling)")

    tg_task = asyncio.create_task(_poll_telegram_loop(store, pii_cipher))
    vk_task = asyncio.create_task(_poll_vk_loop(store, pii_cipher))
    try:
        while True:
            try:
                cnt = await process_due_tickets_once(store, pii_cipher)
                if cnt:
                    logger.info("Processed %d delivery ticket(s)", cnt)
            except Exception as exc:
                logger.warning("Queue dispatch error: %s", type(exc).__name__)
            await asyncio.sleep(5)
    finally:
        tg_task.cancel()
        vk_task.cancel()
        await store.close()


if __name__ == "__main__":
    asyncio.run(run_notifier_worker())
