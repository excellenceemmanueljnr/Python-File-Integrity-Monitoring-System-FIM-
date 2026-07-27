"""Detection and persisted alert models."""

from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel
from pydantic import Field as PydanticField
from sqlmodel import Field, SQLModel


class Detection(BaseModel):
    """A rule match before persistence as an alert."""

    rule_id: str
    name: str
    severity: str
    file_path: str
    change_type: str
    previous_hash: str | None = None
    current_hash: str | None = None
    evidence: dict[str, object] = PydanticField(default_factory=dict)
    recommended_action: str
    in_web_root: bool = False
    bulk_cluster: bool = False


class Alert(SQLModel, table=True):
    """A persisted, analyst-manageable detection."""

    id: int | None = Field(default=None, primary_key=True)
    rule_id: str = Field(index=True)
    severity: str = Field(index=True)
    risk_score: int
    file_path: str = Field(index=True)
    change_type: str
    previous_hash: str | None = None
    current_hash: str | None = None
    evidence: str
    recommended_action: str
    status: str = Field(default="New", index=True)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), index=True)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), index=True)
