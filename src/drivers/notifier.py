"""Privileged Notifier Driver: flat {{var}} templates, channel fallback (TG/MAX/Email), backoff."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal, Protocol

_VAR_TOKEN_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_]+)\s*\}\}")
_ANY_BRACES_RE = re.compile(r"\{\{.*?\}\}")


class TemplateSecurityError(ValueError):
    """Raised if a notification template contains disallowed logic or expressions."""


def render_flat_template(template_body: str, flat_vars: dict[str, Any]) -> str:
    """Render strictly logicless {{var}} placeholders without eval or attribute access."""
    for match in _ANY_BRACES_RE.finditer(template_body):
        token = match.group(0)
        if not _VAR_TOKEN_RE.fullmatch(token):
            raise TemplateSecurityError(f"Disallowed template expression: {token}")

    def _replace(m: re.Match[str]) -> str:
        key = m.group(1)
        if key not in flat_vars:
            raise KeyError(f"Missing template variable: {key}")
        return str(flat_vars[key])

    return _VAR_TOKEN_RE.sub(_replace, template_body)


class ChannelTransport(Protocol):
    """Minimal transport interface for Telegram, MAX, or Email delivery adapters."""

    async def send(self, recipient_address: str, text: str) -> None:
        """Deliver rendered text to recipient_address or raise an exception on failure."""


@dataclass(frozen=True)
class DeliveryOutcome:
    """Result of one notification delivery attempt across prioritized channels."""

    status: Literal["SENT", "RETRY", "DEAD_LETTER"]
    channel_used: str | None
    backoff_sec: int
    error: str | None = None


class NotifierDriver:
    """Dispatches one-time delivery tickets across prioritized channels with exponential backoff."""

    def __init__(
        self,
        transports: dict[str, ChannelTransport],
        templates: dict[str, str],
        max_attempts: int = 5,
    ) -> None:
        """Bind channel transports (TG/MAX/EMAIL) and pre-approved flat templates."""
        self._transports = transports
        self._templates = templates
        self._max_attempts = max_attempts

    async def dispatch_ticket(
        self,
        contact_map: dict[str, str],
        channel_priority: list[str],
        template_id: str,
        flat_vars: dict[str, Any],
        attempt: int = 1,
    ) -> DeliveryOutcome:
        """Render flat template and try available channels in order without logging raw contacts."""
        if template_id not in self._templates:
            return DeliveryOutcome("DEAD_LETTER", None, 0, f"Unknown template '{template_id}'")

        try:
            message_text = render_flat_template(self._templates[template_id], flat_vars)
        except (TemplateSecurityError, KeyError) as exc:
            return DeliveryOutcome("DEAD_LETTER", None, 0, str(exc))

        last_err = "No configured contact channel"
        for channel in channel_priority:
            addr = contact_map.get(channel)
            transport = self._transports.get(channel)
            if not addr or transport is None:
                continue
            try:
                await transport.send(addr, message_text)
                return DeliveryOutcome("SENT", channel, 0)
            except Exception as exc:
                last_err = f"{channel}: {type(exc).__name__}"

        if attempt >= self._max_attempts:
            return DeliveryOutcome("DEAD_LETTER", None, 0, last_err)
        return DeliveryOutcome("RETRY", None, backoff_sec=min(3600, 30 * (2 ** (attempt - 1))), error=last_err)
