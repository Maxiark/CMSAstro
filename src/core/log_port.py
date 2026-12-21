"""Sanitized, hash-chained Log Port stream for local collectors and external auditors."""

from __future__ import annotations

import asyncio
import hashlib
import json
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
_PHONE_RE = re.compile(r"(?<![A-Za-z0-9_])(?:\+?\d[\s\-()]*){10,15}")
_GENESIS_HASH = "0" * 64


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


def compute_entry_hash(
    ts_iso: str,
    event_id: str,
    actor: str,
    action: str,
    target: str,
    status: str,
    meta: dict[str, Any],
    prev_hash: str,
) -> str:
    """Compute deterministic SHA-256 hash linking a log event to its predecessor."""
    canonical = json.dumps(
        {
            "ts": ts_iso,
            "event_id": event_id,
            "actor": actor,
            "action": action,
            "target": target,
            "status": status,
            "meta": meta,
            "prev_hash": prev_hash,
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_log_chain(events: list[LogPortEvent]) -> bool:
    """Verify SHA-256 integrity chain across an ordered sequence of LogPortEvent records."""
    expected_prev = _GENESIS_HASH
    for ev in events:
        if ev.prev_hash != expected_prev:
            return False
        recomputed = compute_entry_hash(
            ts_iso=ev.ts.isoformat(),
            event_id=ev.event_id,
            actor=ev.actor,
            action=ev.action,
            target=ev.target,
            status=ev.status,
            meta=ev.meta,
            prev_hash=ev.prev_hash,
        )
        if ev.entry_hash != recomputed:
            return False
        expected_prev = ev.entry_hash
    return True


class LogPortEmitter:
    """Non-blocking hash-chained JSONL broadcaster exposing a local TCP stream."""

    def __init__(self, host: str = "127.0.0.1", port: int = 9100, keep_recent: int = 200) -> None:
        """Create a Log Port emitter with bounded ring buffer, hash chain, and subscriber queues."""
        self.host = host
        self.port = port
        self._recent: list[LogPortEvent] = []
        self._keep_recent = keep_recent
        self._last_hash = _GENESIS_HASH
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
        """Sanitize actor and meta, link SHA-256 hash chain, and broadcast JSONL to subscribers."""
        now = datetime.now(timezone.utc)
        ev_id = str(uuid4())
        safe_actor = str(sanitize_meta(actor))
        safe_meta = sanitize_meta(meta or {})
        prev_h = self._last_hash
        entry_h = compute_entry_hash(
            ts_iso=now.isoformat(),
            event_id=ev_id,
            actor=safe_actor,
            action=action,
            target=target,
            status=status,
            meta=safe_meta,
            prev_hash=prev_h,
        )
        self._last_hash = entry_h

        event = LogPortEvent(
            ts=now,
            event_id=ev_id,
            actor=safe_actor,
            action=action,
            target=target,
            status=status,
            meta=safe_meta,
            prev_hash=prev_h,
            entry_hash=entry_h,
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
        """Return a snapshot copy of recent sanitized, hash-chained events."""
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
