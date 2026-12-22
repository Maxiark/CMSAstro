"""HTTP API client for independent event modules — zero direct imports of Core DB or Drivers."""

from __future__ import annotations

from typing import Any
from uuid import UUID

import httpx


class CoreApiClient:
    """Thin async HTTP client communicating strictly with the 9 narrow Core API endpoints."""

    def __init__(
        self,
        base_url: str,
        module_id: str,
        api_key: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        """Configure Core base URL, module credentials, and optional ASGI test transport."""
        self.base_url = base_url.rstrip("/")
        self.headers = {"X-Module-Id": module_id, "X-Module-Key": api_key}
        self._transport = transport

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.base_url,
            headers=self.headers,
            transport=self._transport,
            timeout=10.0,
        )

    async def query_cohort(
        self, event_id: UUID, filters: dict[str, Any], fields: list[str], limit: int = 100
    ) -> list[dict[str, Any]]:
        """Fetch blind local_id records matching manifest-permitted filters."""
        async with self._client() as client:
            resp = await client.post(
                "/core/cohort/query",
                json={"event_id": str(event_id), "filters": filters, "fields": fields, "limit": limit},
            )
            resp.raise_for_status()
            return list(resp.json())

    async def write_facts(self, event_id: UUID, items: list[dict[str, Any]]) -> dict[str, Any]:
        """Submit batch of append-only facts for local_id values."""
        async with self._client() as client:
            resp = await client.post(
                "/core/facts/write",
                json={"event_id": str(event_id), "items": items},
            )
            resp.raise_for_status()
            return dict(resp.json())

    async def notify(
        self,
        event_id: UUID,
        local_ids: list[str],
        template_id: str,
        flat_vars: dict[str, Any],
        idempotency_prefix: str,
    ) -> dict[str, Any]:
        """Request Core to enqueue template notifications via Notifier Driver."""
        async with self._client() as client:
            resp = await client.post(
                "/core/notify",
                json={
                    "event_id": str(event_id),
                    "local_ids": local_ids,
                    "template_id": template_id,
                    "flat_vars": flat_vars,
                    "idempotency_prefix": idempotency_prefix,
                },
            )
            resp.raise_for_status()
            return dict(resp.json())
