"""Production Notifier Worker & Transports: Priority 1) Yandex SMTP -> 2) Telegram -> 3) MAX."""

from __future__ import annotations

import asyncio
import os
import smtplib
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Any

import httpx

from src.drivers.notifier import ChannelTransport, DeliveryOutcome, NotifierDriver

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
}


@dataclass(frozen=True)
class NotifierConfig:
    """Environment configuration for the privileged Notifier Driver worker."""

    dry_run: bool = True
    channel_priority: tuple[str, ...] = ("EMAIL", "TG", "MAX")
    smtp_host: str = "smtp.yandex.ru"
    smtp_port: int = 465
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    telegram_bot_token: str = ""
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
            smtp_host=os.environ.get("SMTP_HOST", "smtp.yandex.ru").strip(),
            smtp_port=int(os.environ.get("SMTP_PORT", "465")),
            smtp_user=smtp_user,
            smtp_password=os.environ.get("SMTP_PASSWORD", "").strip(),
            smtp_from=os.environ.get("SMTP_FROM", "").strip() or smtp_user,
            telegram_bot_token=os.environ.get("TELEGRAM_BOT_TOKEN", "").strip(),
            max_api_url=os.environ.get("MAX_API_URL", "").strip(),
            max_bot_token=os.environ.get("MAX_BOT_TOKEN", "").strip(),
        )


class DryRunTransport:
    """Safe transport that records rendered messages in memory without touching external APIs."""

    def __init__(self, channel_name: str) -> None:
        self.channel_name = channel_name
        self.sent: list[tuple[str, str]] = []

    async def send(self, recipient_address: str, text: str) -> None:
        """Record rendered message in memory without sending externally."""
        self.sent.append((recipient_address, text))


class YandexSmtpTransport:
    """Priority 1 transport: sends UTF-8 plain-text email via Yandex SMTP SSL (465) or STARTTLS (587)."""

    def __init__(
        self, host: str, port: int, username: str, password: str, sender: str, subject: str = "Олимпиадная система"
    ) -> None:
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
    """Priority 2 transport: sends message via official Telegram Bot API sendMessage."""

    def __init__(self, bot_token: str) -> None:
        self._url = f"https://api.telegram.org/bot{bot_token}/sendMessage"

    async def send(self, recipient_address: str, text: str) -> None:
        """Deliver message to Telegram chat_id via Bot API."""
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                self._url,
                json={"chat_id": recipient_address, "text": text, "disable_web_page_preview": True},
            )
            resp.raise_for_status()


class MaxBotTransport:
    """Priority 3 transport: sends message via MAX Bot HTTP API."""

    def __init__(self, api_url: str, bot_token: str) -> None:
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
    """Assemble NotifierDriver with configured transports in EMAIL -> TG -> MAX priority."""
    templates = {**BUILTIN_TEMPLATES, **(extra_templates or {})}
    transports: dict[str, ChannelTransport] = {}
    if cfg.dry_run:
        for ch in cfg.channel_priority:
            transports[ch] = DryRunTransport(ch)
    else:
        if cfg.smtp_user and cfg.smtp_password:
            transports["EMAIL"] = YandexSmtpTransport(
                cfg.smtp_host, cfg.smtp_port, cfg.smtp_user, cfg.smtp_password, cfg.smtp_from
            )
        if cfg.telegram_bot_token:
            transports["TG"] = TelegramBotTransport(cfg.telegram_bot_token)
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
    """Dispatch a single notification ticket following EMAIL -> TG -> MAX cascade."""
    order = priority or ["EMAIL", "TG", "MAX"]
    return await driver.dispatch_ticket(
        contact_map=contact_map,
        channel_priority=order,
        template_id=template_id,
        flat_vars=flat_vars,
        attempt=attempt,
    )
