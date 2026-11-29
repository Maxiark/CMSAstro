"""Sanitized Log Port stream for local rotation collectors and optional external auditors."""

from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from src.core.contracts import LogPortEvent

_SENSITIVE_KEYS = frozenset(
    {
        "full_name",
        "fio",
        "parent_name",
        "phone",
        "parent_phone",
        "email",
        "passport",
        "tg_chat_id",
        "tg_username",
        "max_id",
        "password",
        "api_key",
    }
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"(?:\+?\d[\s\-()]*){10,15}")


def sanitize_meta(value: Any) -> Any:
    """Recursively mask sensitive keys, emails, and phone numbers before emitting log events."""
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            key_lower = str(k).lower()
            if key_lower in _SENSITIVE_KEYS or key_lower.startswith("pii."):
                cleaned[str(k)] = "[REDACTED]"
            else:
                cleaned[str(k)] = sanitize_meta(v)
        return cleaned
    if isinstance(value, list):
        return [sanitize_meta(item) for item in value]
    if isinstance(value, str):
        masked = _EMAIL_RE.sub("[REDACTED_EMAIL]", value)
        masked = _PHONE_RE.sub("[REDACTED_PHONE]", masked)
        return masked
    return value


class LogPortEmitter:
    """Non-blocking JSONL event broadcaster exposing a local TCP stream for external collectors."""

    def __init__(self, host: str = "127.0.0.1", port: int = 9100, keep_recent: int = 200) -> None:
        """Create a Log Port emitter with bounded in-memory ring buffer and subscriber queues."""
        self.host = host
        self.port = port
        self._recent: list[LogPortEvent] = []
        self._keep_recent = keep_recent
        self._subscribers: set[asyncio.Queue[str]] = set()
        self._server: asyncio.AbstractServer | None = None

    def emit(
        self,
        actor: str,
        action: str,
        target: str,
        status: Literal["ALLOW", "DENY", "ERROR"],
        meta: dict[str, Any] | None = None,
    ) -> LogPortEvent:
        """Sanitize metadata, build a LogPortEvent, and push JSONL to all connected subscribers."""
        event = LogPortEvent(
            ts=datetime.now(timezone.utc),
            event_id=str(uuid4()),
            actor=actor,
            action=action,
            target=target,
            status=status,
            meta=sanitize_meta(meta or {}),
        )
        self._recent.append(event)
        if len(self._recent) > self._keep_recent:
            self._recent.pop(0)

        raw_json = event.model_dump_json() if hasattr(event, "model_dump_json") else event.json()
        line = raw_json + "\n"
        for q in list(self._subscribers):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(line)
            except asyncio.QueueFull:
                pass
        return event

    def recent_events(self) -> list[LogPortEvent]:
        """Return a snapshot copy of recent sanitized events (primarily for diagnostics/tests)."""
        return list(self._recent)

    async def start_tcp_server(self) -> None:
        """Start local TCP broadcast server so log-collector or auditor can subscribe to JSONL."""
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)

    async def stop_tcp_server(self) -> None:
        """Gracefully close the Log Port TCP server."""
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle_client(
        self, _reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        queue: asyncio.Queue[str] = asyncio.Queue(maxsize=1000)
        self._subscribers.add(queue)
        try:
            while True:
                line = await queue.get()
                writer.write(line.encode("utf-8"))
                await writer.drain()
        except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
            pass
        finally:
            self._subscribers.discard(queue)
            writer.close()
