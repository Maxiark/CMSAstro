"""Reference 4-step workflow for Probnik module: invite -> register -> RSVP -> grade."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal
from uuid import UUID

from src.modules.probnik.client import CoreApiClient


@dataclass
class LocalParticipation:
    """Module-local participation state keyed strictly by blind local_id."""

    local_id: str
    grade: int | None
    status: Literal["INVITED", "REGISTERED", "CONFIRMED", "DECLINED", "GRADED"] = "INVITED"
    slot_time: str | None = None


class ProbnikModuleService:
    """Self-contained event logic for Probnik operating solely on local_id via CoreApiClient."""

    def __init__(self, core_client: CoreApiClient, module_id: str = "probnik_autumn_2026") -> None:
        """Bind module service to its CoreApiClient and local state dictionary."""
        self.core = core_client
        self.module_id = module_id
        self.participants: dict[str, LocalParticipation] = {}

    async def invite_cohort(
        self, event_id: UUID, grade: int, region: str | None = None
    ) -> list[str]:
        """Step 1: Pull blind local_id cohort from Core and enqueue invitation pings."""
        filters: dict[str, object] = {"core.grade": grade}
        if region is not None:
            filters["core.region"] = region
        rows = await self.core.query_cohort(
            event_id=event_id,
            filters=filters,
            fields=["core.grade", "core.region"],
        )
        invited_ids: list[str] = []
        for row in rows:
            lid = str(row["local_id"])
            self.participants[lid] = LocalParticipation(
                local_id=lid, grade=row.get("fields", {}).get("core.grade"), status="INVITED"
            )
            invited_ids.append(lid)

        if invited_ids:
            await self.core.notify(
                event_id=event_id,
                local_ids=invited_ids,
                template_id="probnik_invite",
                flat_vars={"event": "Осенний пробник 2026"},
                idempotency_prefix=f"inv_{event_id.hex[:8]}",
            )
        return invited_ids

    def register_slot(self, local_id: str, slot_time: str) -> LocalParticipation:
        """Step 2: Record participant's chosen time slot from the declarative registration form."""
        part = self.participants[local_id]
        part.slot_time = slot_time
        part.status = "REGISTERED"
        return part

    def confirm_rsvp(self, local_id: str, going: bool) -> LocalParticipation:
        """Step 3: Record RSVP confirmation or decline before the exam day."""
        part = self.participants[local_id]
        part.status = "CONFIRMED" if going else "DECLINED"
        return part

    async def grade_and_publish(
        self, event_id: UUID, scores: dict[str, float]
    ) -> dict[str, object]:
        """Step 4: Push final scores and attendance facts to Core and notify graded participants."""
        items: list[dict[str, object]] = []
        graded_ids: list[str] = []
        for lid, score in scores.items():
            if lid in self.participants:
                self.participants[lid].status = "GRADED"
            graded_ids.append(lid)
            items.append(
                {
                    "local_id": lid,
                    "field_key": f"mod.{self.module_id}.score",
                    "value": score,
                    "idempotency_key": f"score:{event_id.hex[:8]}:{lid}",
                }
            )
            items.append(
                {
                    "local_id": lid,
                    "field_key": f"mod.{self.module_id}.attendance",
                    "value": "PRESENT",
                    "idempotency_key": f"att:{event_id.hex[:8]}:{lid}",
                }
            )

        res = await self.core.write_facts(event_id=event_id, items=items)
        if graded_ids and not res.get("frozen_alert"):
            await self.core.notify(
                event_id=event_id,
                local_ids=graded_ids,
                template_id="probnik_result",
                flat_vars={"event": "Осенний пробник 2026"},
                idempotency_prefix=f"res_{event_id.hex[:8]}",
            )
        return res
