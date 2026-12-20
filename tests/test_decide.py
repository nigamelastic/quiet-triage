"""Tests for decision aggregation and ranking."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from quiet_triage.config import Settings
from quiet_triage.decide import (
    FALSE_POSITIVE_NOTICE,
    TriagedFinding,
    apply_triage,
    effective_score,
)
from quiet_triage.inputs import Finding
from quiet_triage.ledger import verify
from quiet_triage.schemas import Label, TriageResponse

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


def _finding(index: int, severity: str = "medium") -> Finding:
    return Finding(
        id=f"finding-{index:02d}",
        source_tool="test-scanner",
        title=f"Finding {index}",
        severity=severity,
    )


def _response(
    label: Label = Label.REAL_ISSUE,
    confidence: float = 0.9,
    reason: str = "The evidence supports this.",
) -> TriageResponse:
    return TriageResponse(
        label=label, confidence=confidence, reason=reason, evidence_checks=["Verify it"]
    )


def _apply(
    findings: list[Finding],
    responses: list[TriageResponse],
    *,
    settings: Settings | None = None,
    ledger_path: Path | None = None,
) -> list[TriagedFinding]:
    return apply_triage(
        findings,
        responses,
        settings if settings is not None else Settings(),
        model="test-model@1.0",
        manifest_sha256="a" * 64,
        ledger_path=ledger_path,
        now=NOW,
    )


# --- Count invariant -------------------------------------------------------


def test_every_finding_survives() -> None:
    findings = [_finding(index) for index in range(5)]
    triaged = _apply(findings, [_response() for _ in findings])
    assert len(triaged) == len(findings)
    assert {finding.id for finding in triaged} == {finding.id for finding in findings}


def test_duplicate_findings_are_not_merged() -> None:
    triaged = _apply([_finding(1), _finding(1)], [_response(), _response()])
    assert len(triaged) == 2


def test_response_count_must_match() -> None:
    with pytest.raises(ValueError, match="one response per finding"):
        _apply([_finding(1)], [])


# --- Threshold behaviour ---------------------------------------------------


def test_low_confidence_becomes_needs_human_and_keeps_reason() -> None:
    triaged = _apply(
        [_finding(1)],
        [_response(label=Label.REAL_ISSUE, confidence=0.5, reason="weak signal")],
    )
    assert triaged[0].triage.label is Label.NEEDS_HUMAN
    assert triaged[0].triage.reason == "weak signal"


def test_threshold_is_inclusive() -> None:
    triaged = _apply([_finding(1)], [_response(confidence=0.65)])
    assert triaged[0].triage.label is Label.REAL_ISSUE


def test_custom_threshold_is_honoured() -> None:
    triaged = _apply(
        [_finding(1)],
        [_response(confidence=0.7)],
        settings=Settings(confidence_threshold=0.8),
    )
    assert triaged[0].triage.label is Label.NEEDS_HUMAN


# --- Ranking ---------------------------------------------------------------


def test_ranking_uses_spec_formula() -> None:
    findings = [
        _finding(1, "high"),  # priority 4
        _finding(2, "low"),  # priority 2
        _finding(3, "critical"),  # priority 5
        _finding(4, "medium"),  # priority 3
    ]
    responses = [
        _response(Label.REAL_ISSUE, 0.9),  # 3 * 0.9 * 4 = 10.8
        _response(Label.REAL_ISSUE, 0.8),  # 3 * 0.8 * 2 = 4.8
        _response(Label.LIKELY_FALSE_POSITIVE, 0.7),  # 1 * 0.7 * 5 = 3.5
        _response(Label.NEEDS_HUMAN, 0.7),  # 2 * 0.7 * 3 = 4.2
    ]
    triaged = _apply(findings, responses)
    assert [finding.id for finding in triaged] == [
        "finding-01",
        "finding-02",
        "finding-04",
        "finding-03",
    ]
    assert [finding.triage.rank for finding in triaged] == [1, 2, 3, 4]


def test_effective_score_formula() -> None:
    finding = _finding(1, "high")  # priority 4
    assert effective_score(Label.REAL_ISSUE, 0.5, finding) == pytest.approx(6.0)


def test_ranking_is_deterministic() -> None:
    findings = [_finding(index) for index in range(4)]
    responses = [_response(confidence=0.8) for _ in findings]
    first = _apply(findings, responses)
    second = _apply(findings, responses)
    assert [(finding.id, finding.triage.rank) for finding in first] == [
        (finding.id, finding.triage.rank) for finding in second
    ]


def test_ties_break_on_finding_id() -> None:
    findings = [
        Finding(id="zeta", source_tool="t", title="Z", severity="medium"),
        Finding(id="alpha", source_tool="t", title="A", severity="medium"),
    ]
    triaged = _apply(findings, [_response(), _response()])
    assert [finding.id for finding in triaged] == ["alpha", "zeta"]


# --- Annotation ------------------------------------------------------------


def test_false_positive_gets_visible_notice() -> None:
    triaged = _apply(
        [_finding(1), _finding(2)],
        [
            _response(Label.LIKELY_FALSE_POSITIVE, 0.9),
            _response(Label.REAL_ISSUE, 0.9),
        ],
    )
    by_id = {finding.id: finding for finding in triaged}
    assert by_id["finding-01"].triage.notice == FALSE_POSITIVE_NOTICE
    assert by_id["finding-02"].triage.notice is None


def test_triage_metadata_is_recorded() -> None:
    triage = _apply([_finding(1)], [_response()])[0].triage
    assert triage.model == "test-model@1.0"
    assert triage.manifest_sha256 == "a" * 64
    assert triage.evaluated_at == "2026-12-01T12:00:00Z"


# --- Ledger ----------------------------------------------------------------


def test_one_ledger_entry_per_finding_in_rank_order(tmp_path: Path) -> None:
    ledger = tmp_path / "decisions.jsonl"
    findings = [_finding(1, "low"), _finding(2, "critical")]
    responses = [
        _response(Label.REAL_ISSUE, 0.5),  # 3 * 0.5 * 2 = 3.0
        _response(Label.REAL_ISSUE, 0.9),  # 3 * 0.9 * 5 = 13.5
    ]
    triaged = _apply(findings, responses, ledger_path=ledger)

    assert verify(ledger) == 2
    lines = [json.loads(line) for line in ledger.read_text(encoding="utf-8").splitlines()]
    assert [line["finding_id"] for line in lines] == [finding.id for finding in triaged]
    assert lines[0]["finding_id"] == "finding-02"
