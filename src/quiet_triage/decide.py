"""Decision aggregation and non-destructive ranking.

Model responses become a per-finding ``triage`` object (SPEC §5), are re-ranked
with the SPEC §7 formula, and can be recorded one by one in the ledger. The
number of findings never changes: this module can reorder and annotate, never
remove or hide.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import NamedTuple

from pydantic import BaseModel, ConfigDict, Field

from .config import Settings
from .inputs import Finding
from .ledger import Decision, append, utc_timestamp
from .schemas import Label, TriageResponse

_LABEL_WEIGHT: dict[Label, float] = {
    Label.REAL_ISSUE: 3.0,
    Label.NEEDS_HUMAN: 2.0,
    Label.LIKELY_FALSE_POSITIVE: 1.0,
}

FALSE_POSITIVE_NOTICE = "Suggested false positive \u2014 verify before dismissing."


class TriageResult(BaseModel):
    """The per-finding decision attached to an output finding (SPEC §5)."""

    model_config = ConfigDict(extra="forbid")

    label: Label
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str = Field(min_length=1)
    evidence_checks: list[str] = Field(min_length=1)
    model: str = Field(min_length=1)
    manifest_sha256: str | None = None
    evaluated_at: str = Field(min_length=1)
    rank: int = Field(ge=1)
    notice: str | None = None


class TriagedFinding(Finding):
    """An input finding plus its triage decision."""

    triage: TriageResult


class _Pending(NamedTuple):
    score: float
    finding: Finding
    label: Label
    confidence: float
    reason: str
    evidence_checks: list[str]
    notice: str | None


def effective_score(label: Label, confidence: float, finding: Finding) -> float:
    """SPEC §7: label weight × confidence × original priority."""
    return _LABEL_WEIGHT[label] * confidence * finding.original_priority


def apply_triage(
    findings: Sequence[Finding],
    responses: Sequence[TriageResponse],
    settings: Settings,
    *,
    model: str,
    manifest_sha256: str | None = None,
    ledger_path: str | Path | None = None,
    now: datetime | None = None,
) -> list[TriagedFinding]:
    """Attach a decision to every finding and return them ranked.

    Responses are matched to findings by position and must be one per finding.
    A confidence below ``settings.confidence_threshold`` downgrades the label to
    ``needs_human`` while keeping the model's reason. Rank 1 is the highest
    effective score; ties break on finding ID. When *ledger_path* is given, one
    entry per finding is appended in final rank order.
    """
    if len(responses) != len(findings):
        raise ValueError(
            "expected one response per finding: "
            f"{len(findings)} findings, {len(responses)} responses"
        )

    moment = now if now is not None else datetime.now(UTC)
    evaluated_at = utc_timestamp(moment)

    pending: list[_Pending] = []
    for finding, response in zip(findings, responses, strict=True):
        label = response.label
        if response.confidence < settings.confidence_threshold:
            label = Label.NEEDS_HUMAN
        notice = FALSE_POSITIVE_NOTICE if label is Label.LIKELY_FALSE_POSITIVE else None
        pending.append(
            _Pending(
                score=effective_score(label, response.confidence, finding),
                finding=finding,
                label=label,
                confidence=response.confidence,
                reason=response.reason,
                evidence_checks=list(response.evidence_checks),
                notice=notice,
            )
        )

    pending.sort(key=lambda item: (-item.score, item.finding.id))

    triaged: list[TriagedFinding] = []
    for rank, item in enumerate(pending, start=1):
        triage = TriageResult(
            label=item.label,
            confidence=item.confidence,
            reason=item.reason,
            evidence_checks=item.evidence_checks,
            model=model,
            manifest_sha256=manifest_sha256,
            evaluated_at=evaluated_at,
            rank=rank,
            notice=item.notice,
        )
        data = item.finding.model_dump()
        data.pop("triage", None)
        triaged.append(TriagedFinding(**data, triage=triage))

    if len(triaged) != len(findings):  # pragma: no cover - invariant guard
        raise RuntimeError("triage must never add or remove findings")

    if ledger_path is not None:
        for triaged_finding in triaged:
            append(
                ledger_path,
                Decision(
                    finding_id=triaged_finding.id,
                    label=triaged_finding.triage.label,
                    confidence=triaged_finding.triage.confidence,
                    reason=triaged_finding.triage.reason,
                    model=model,
                ),
                now=moment,
            )
    return triaged
