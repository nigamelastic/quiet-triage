"""Tests for the benchmark harness: metric math and reproducibility."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest
from bench.eval import (
    DEFAULT_CORPUS,
    BenchError,
    BenchItem,
    ExpectedLabel,
    evaluate,
    load_corpus,
    main,
    mock_predict,
    render_report,
)

from quiet_triage.inputs import Finding
from quiet_triage.schemas import Label


def _item(label: ExpectedLabel, finding_id: str = "f-1") -> BenchItem:
    return BenchItem(
        finding=Finding(id=finding_id, source_tool="test", title="T", severity="medium"),
        label=label,
        source="synthetic: unit test",
    )


def _sequence(*labels: Label) -> Callable[[Finding], Label]:
    remaining = iter(labels)
    return lambda _finding: next(remaining)


# --- Metric math on a hand-computed set ------------------------------------


def test_metric_math() -> None:
    items = [
        _item("false_positive"),  # predicted likely_false_positive -> TP
        _item("false_positive"),  # predicted real_issue -> FN
        _item("real"),  # predicted likely_false_positive -> FP
        _item("real"),  # predicted needs_human -> TN (not dismissed)
    ]
    predict = _sequence(
        Label.LIKELY_FALSE_POSITIVE,
        Label.REAL_ISSUE,
        Label.LIKELY_FALSE_POSITIVE,
        Label.NEEDS_HUMAN,
    )
    metrics = evaluate(items, predict)

    assert metrics.total == 4
    assert metrics.real_total == 2
    assert metrics.false_positive_total == 2
    assert metrics.true_positive == 1
    assert metrics.false_negative == 1
    assert metrics.false_positive == 1
    assert metrics.true_negative == 1
    assert metrics.needs_human == 1
    assert metrics.precision == pytest.approx(0.5)
    assert metrics.recall == pytest.approx(0.5)
    assert metrics.f1 == pytest.approx(0.5)
    assert metrics.false_positive_reduction_pct == pytest.approx(50.0)
    assert metrics.missed_real_issue_pct == pytest.approx(50.0)


def test_needs_human_is_never_a_dismissal() -> None:
    metrics = evaluate([_item("false_positive")], _sequence(Label.NEEDS_HUMAN))
    assert metrics.true_positive == 0
    assert metrics.false_negative == 1
    assert metrics.needs_human == 1


def test_no_dismissals_does_not_divide_by_zero() -> None:
    metrics = evaluate(
        [_item("real"), _item("false_positive")],
        _sequence(Label.NEEDS_HUMAN, Label.REAL_ISSUE),
    )
    assert metrics.precision == 0.0
    assert metrics.recall == 0.0
    assert metrics.f1 == 0.0


# --- Corpus ----------------------------------------------------------------


def test_corpus_is_large_and_labeled() -> None:
    items = load_corpus(DEFAULT_CORPUS)
    assert len(items) >= 100
    assert {item.label for item in items} == {"real", "false_positive"}
    assert all(item.source.startswith("synthetic:") for item in items)
    assert len({item.finding.id for item in items}) == len(items)


def test_invalid_corpus_line_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "bad.jsonl"
    path.write_text('{"finding": {}, "label": "real", "source": "x"}\n', encoding="utf-8")
    with pytest.raises(BenchError, match="line 1"):
        load_corpus(path)


def test_unknown_label_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "bad.jsonl"
    finding = {"id": "f", "source_tool": "t", "title": "T", "severity": "medium"}
    path.write_text(
        json.dumps({"finding": finding, "label": "maybe", "source": "x"}) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(BenchError, match="line 1"):
        load_corpus(path)


def test_empty_corpus_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "empty.jsonl"
    path.write_text("", encoding="utf-8")
    with pytest.raises(BenchError, match="empty"):
        load_corpus(path)


# --- Reproducibility and report -------------------------------------------


def test_mock_metrics_are_reproducible() -> None:
    items = load_corpus(DEFAULT_CORPUS)
    assert evaluate(items, mock_predict) == evaluate(items, mock_predict)


def test_report_is_deterministic_for_a_fixed_date() -> None:
    metrics = evaluate(load_corpus(DEFAULT_CORPUS), mock_predict)
    kwargs = {
        "model_name": "mock",
        "manifest_sha256": "n/a",
        "run_date": "2026-12-20",
        "mock": True,
    }
    assert render_report(metrics, **kwargs) == render_report(metrics, **kwargs)


def test_report_contains_provenance_and_counts() -> None:
    metrics = evaluate(
        [_item("false_positive"), _item("real")],
        _sequence(Label.LIKELY_FALSE_POSITIVE, Label.NEEDS_HUMAN),
    )
    report = render_report(
        metrics,
        model_name="demo@1.0",
        manifest_sha256="a" * 64,
        run_date="2026-12-20",
        mock=False,
    )
    assert "demo@1.0" in report
    assert "a" * 64 in report
    assert "2026-12-20" in report
    assert "MOCK MODEL" not in report
    assert "False-positive reduction | 100.0%" in report
    assert "Missed real issues | 0.0%" in report


def test_mock_report_is_clearly_labeled() -> None:
    metrics = evaluate(load_corpus(DEFAULT_CORPUS), mock_predict)
    report = render_report(
        metrics,
        model_name="mock",
        manifest_sha256="n/a",
        run_date="2026-12-20",
        mock=True,
    )
    assert "MOCK MODEL - these numbers are not accuracy evidence." in report


def test_cli_writes_the_report(tmp_path: Path) -> None:
    out = tmp_path / "results.md"
    assert main(["--mock", "--out", str(out), "--date", "2026-12-20"]) == 0
    text = out.read_text(encoding="utf-8")
    assert "Generated by `bench/eval.py`" in text
    assert "MOCK MODEL" in text
