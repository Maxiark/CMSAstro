"""Local rotating log collector subscribing to Core Log Port with optional external auditor."""

from __future__ import annotations

import argparse
import asyncio
import os
from pathlib import Path

import httpx


class RotatingLogSink:
    """Append-only JSONL file writer with strict byte-size rotation to cap disk usage."""

    def __init__(self, log_dir: Path, max_bytes: int = 5_000_000, max_files: int = 5) -> None:
        """Initialize log directory and rotation limits."""
        self.log_dir = log_dir
        self.max_bytes = max_bytes
        self.max_files = max_files
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.active_file = self.log_dir / "core_events.jsonl"

    def write_line(self, jsonl_line: str) -> None:
        """Append one JSONL line and rotate files whenever active_file exceeds max_bytes."""
        payload = jsonl_line if jsonl_line.endswith("\n") else jsonl_line + "\n"
        encoded = payload.encode("utf-8")
        if self.active_file.exists() and (self.active_file.stat().st_size + len(encoded)) > self.max_bytes:
            self._rotate()
        with self.active_file.open("ab") as fh:
            fh.write(encoded)

    def _rotate(self) -> None:
        oldest = self.log_dir / f"core_events.jsonl.{self.max_files}"
        if oldest.exists():
            oldest.unlink()
        for idx in range(self.max_files - 1, 0, -1):
            src = self.log_dir / f"core_events.jsonl.{idx}"
            dst = self.log_dir / f"core_events.jsonl.{idx + 1}"
            if src.exists():
                src.rename(dst)
        if self.active_file.exists():
            self.active_file.rename(self.log_dir / "core_events.jsonl.1")


class LogCollectorClient:
    """Async TCP subscriber to Core Log Port with automatic reconnect and external auditor relay."""

    def __init__(
        self,
        host: str,
        port: int,
        sink: RotatingLogSink,
        external_auditor_url: str | None = None,
    ) -> None:
        """Configure Log Port target, local rotating sink, and optional external auditor URL."""
        self.host = host
        self.port = port
        self.sink = sink
        self.external_auditor_url = (external_auditor_url or "").strip() or None

    async def handle_line(self, line: str, http_client: httpx.AsyncClient | None = None) -> None:
        """Persist line locally and forward to external auditor if configured."""
        self.sink.write_line(line)
        if self.external_auditor_url and http_client is not None:
            try:
                await http_client.post(
                    self.external_auditor_url,
                    content=line.encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    timeout=3.0,
                )
            except httpx.HTTPError:
                pass  # Never block local logging if external auditor is temporarily unreachable

    async def run_forever(self, retry_delay_sec: float = 2.0) -> None:
        """Connect to Core Log Port and stream lines indefinitely with auto-reconnect."""
        async with httpx.AsyncClient() as http_client:
            while True:
                try:
                    reader, writer = await asyncio.open_connection(self.host, self.port)
                    try:
                        while True:
                            raw = await reader.readline()
                            if not raw:
                                break
                            await self.handle_line(raw.decode("utf-8").strip(), http_client)
                    finally:
                        writer.close()
                except (OSError, asyncio.CancelledError):
                    await asyncio.sleep(retry_delay_sec)


def main() -> int:
    """CLI entrypoint for the log-collector Docker service."""
    parser = argparse.ArgumentParser(description="Olympiad Core Log Port collector.")
    parser.add_argument("--host", default=os.environ.get("LOG_PORT_HOST", "core"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("LOG_PORT_PORT", "9100")))
    parser.add_argument("--dir", default="/var/log/olympiad")
    parser.add_argument("--max-bytes", type=int, default=5_000_000)
    parser.add_argument("--max-files", type=int, default=5)
    args = parser.parse_args()

    ext_enabled = os.environ.get("EXTERNAL_AUDITOR_ENABLED", "false").lower() == "true"
    ext_url = os.environ.get("EXTERNAL_AUDITOR_URL", "") if ext_enabled else None

    sink = RotatingLogSink(Path(args.dir), max_bytes=args.max_bytes, max_files=args.max_files)
    client = LogCollectorClient(args.host, args.port, sink, external_auditor_url=ext_url)
    asyncio.run(client.run_forever())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
