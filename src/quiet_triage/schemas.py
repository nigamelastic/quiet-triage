"""Strict data contracts for model responses."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field


class Label(StrEnum):
    """Triage label for one finding."""

    REAL_ISSUE = "real_issue"
    LIKELY_FALSE_POSITIVE = "likely_false_positive"
    NEEDS_HUMAN = "needs_human"


class TriageResponse(BaseModel):
    """The only response shape accepted from a local model (SPEC §5)."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    label: Label
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str = Field(min_length=1)
    evidence_checks: list[Annotated[str, Field(min_length=1)]] = Field(min_length=1)
