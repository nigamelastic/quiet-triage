"""Benchmark harness: reproducible evidence for any accuracy claim.

Runs a labeled corpus through the triage pipeline and measures how well the
model's "likely false positive" suggestion performs:

- true positive: a false positive that was flagged as likely_false_positive
- false positive: a real issue that was flagged as likely_false_positive
- false negative: a false positive that was left for a human
- true negative: a real issue that was left for a human

``needs_human`` counts as "not dismissed" everywhere: it never hides a finding.
Precision, recall and F1 describe the likely-false-positive class; the
false-positive reduction is its recall, and the missed-real-issue rate is the
share of real issues wrongly dismissed.

The report is written by this harness, never by hand.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Callable, Sequence
from datetime import date
from pathlib import Path
from typing import Literal, NamedTuple

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from quiet_triage.config import DEFAULT_ENDPOINT, Settings
from quiet_triage.inference import LocalClient
from quiet_triage.inputs import Finding
from quiet_triage.prompts import render_prompt
from quiet_triage.provenance import load_manifest
from quiet_triage.schemas import Label

BENCH_ROOT = Path(__file__).resolve().parent
DEFAULT_CORPUS = BENCH_ROOT / "corpus" / "corpus.jsonl"
DEFAULT_RESULTS = BENCH_ROOT / "results.md"

ExpectedLabel = Literal["real", "false_positive"]


class BenchError(ValueError):
    """Raised when the corpus cannot be read or is invalid."""


class BenchItem(BaseModel):
    """One labeled corpus item: a finding, its ground truth, and a source note."""

    model_config = ConfigDict(extra="forbid")

    finding: Finding
    label: ExpectedLabel
    source: str = Field(min_length=1)


class Metrics(NamedTuple):
    """Confusion matrix and derived rates for the likely-false-positive class."""

    total: int
    real_total: int
    false_positive_total: int
    true_positive: int
    false_positive: int
    false_negative: int
    true_negative: int
    needs_human: int
    precision: float
    recall: float
    f1: float
    false_positive_reduction_pct: float
    missed_real_issue_pct: float


def _ratio(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0


def evaluate(items: Sequence[BenchItem], predict: Callable[[Finding], Label]) -> Metrics:
    """Score *predict* against the corpus labels."""
    tp = fp = fn = tn = needs_human = 0
    for item in items:
        predicted = predict(item.finding)
        if predicted is Label.NEEDS_HUMAN:
            needs_human += 1
        dismissed = predicted is Label.LIKELY_FALSE_POSITIVE
        expected_false = item.label == "false_positive"
        if expected_false and dismissed:
            tp += 1
        elif expected_false:
            fn += 1
        elif dismissed:
            fp += 1
        else:
            tn += 1

    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = _ratio(2 * precision * recall, precision + recall)
    return Metrics(
        total=len(items),
        real_total=fp + tn,
        false_positive_total=tp + fn,
        true_positive=tp,
        false_positive=fp,
        false_negative=fn,
        true_negative=tn,
        needs_human=needs_human,
        precision=precision,
        recall=recall,
        f1=f1,
        false_positive_reduction_pct=100.0 * recall,
        missed_real_issue_pct=100.0 * _ratio(fp, fp + tn),
    )


def load_corpus(path: str | Path = DEFAULT_CORPUS) -> list[BenchItem]:
    """Read a JSONL corpus, validating every line."""
    corpus_path = Path(path)
    try:
        lines = corpus_path.read_text(encoding="utf-8-sig").splitlines()
    except OSError as exc:
        raise BenchError(f"cannot read corpus {corpus_path}: {exc}") from exc

    items: list[BenchItem] = []
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError as exc:
            raise BenchError(
                f"{corpus_path} line {line_number}: not valid JSON: {exc.msg}"
            ) from exc
        try:
            items.append(BenchItem.model_validate(raw))
        except ValidationError as exc:
            raise BenchError(f"{corpus_path} line {line_number}: invalid item: {exc}") from exc

    if not items:
        raise BenchError(f"{corpus_path}: corpus is empty")
    return items


def mock_predict(finding: Finding) -> Label:
    """Deterministic stand-in for a model. Its numbers are never accuracy evidence."""
    text = f"{finding.title} {finding.evidence_redacted}".lower()
    if any(
        marker in text
        for marker in (
            "test fixture",
            "test-only",
            "unreachable",
            "generated code",
            "never imported",
            "sanitized by allowlist",
        )
    ):
        return Label.LIKELY_FALSE_POSITIVE
    if any(
        marker in text
        for marker in (
            "injection",
            "outdated",
            "unauthenticated",
            "default credentials",
            "tls 1.0",
            "traversal",
            "xss",
            "vulnerable",
            "deserialization",
            "ssrf",
            "hardcoded",
        )
    ):
        return Label.REAL_ISSUE
    if finding.confidence < 0.6:
        return Label.NEEDS_HUMAN
    return Label.REAL_ISSUE


def local_predictor(client: LocalClient, settings: Settings) -> Callable[[Finding], Label]:
    """Wrap a local model client as a corpus predictor."""

    def predict(finding: Finding) -> Label:
        rendered = render_prompt(finding, settings)
        return client.triage(rendered.user, system=rendered.system).response.label

    return predict


def render_report(
    metrics: Metrics,
    *,
    model_name: str,
    manifest_sha256: str,
    run_date: str,
    mock: bool,
) -> str:
    """Render the Markdown report. Numbers come only from *metrics*."""
    lines = [
        "# Benchmark results",
        "",
        "> Generated by `bench/eval.py`. Do not edit by hand.",
        "",
    ]
    if mock:
        lines += [
            "**MOCK MODEL - these numbers are not accuracy evidence.**",
            "",
            "They only prove that the harness is deterministic. Run against a real",
            "vetted model before making any claim.",
            "",
        ]
    lines += [
        "## Provenance",
        "",
        f"- Model: `{model_name}`",
        f"- Manifest SHA-256: `{manifest_sha256}`",
        f"- Date: {run_date}",
        f"- Corpus: {metrics.total} items "
        f"({metrics.real_total} real, {metrics.false_positive_total} false positive)",
        "",
        "## Confusion matrix",
        "",
        "| Outcome | Count |",
        "| --- | --- |",
        f"| True positive (false positive correctly suggested) | {metrics.true_positive} |",
        f"| False positive (real issue wrongly suggested) | {metrics.false_positive} |",
        f"| False negative (false positive left for a human) | {metrics.false_negative} |",
        f"| True negative (real issue left for a human) | {metrics.true_negative} |",
        f"| `needs_human` predictions | {metrics.needs_human} |",
        "",
        "## Metrics",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Precision (likely-false-positive class) | {metrics.precision:.3f} |",
        f"| Recall (likely-false-positive class) | {metrics.recall:.3f} |",
        f"| F1 | {metrics.f1:.3f} |",
        f"| False-positive reduction | {metrics.false_positive_reduction_pct:.1f}% |",
        f"| Missed real issues | {metrics.missed_real_issue_pct:.1f}% |",
        "",
        "`needs_human` counts as not dismissed: it never hides a finding.",
        "",
    ]
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the quiet-triage benchmark harness.")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--out", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--mock", action="store_true", help="use the deterministic mock predictor")
    parser.add_argument("--model", help="model name served by the local endpoint")
    parser.add_argument("--manifest", type=Path, help="provenance manifest for the model")
    parser.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    parser.add_argument("--date", default=None, help="override the report date")
    args = parser.parse_args(argv)

    items = load_corpus(args.corpus)
    run_date = args.date or date.today().isoformat()

    if args.mock:
        predict: Callable[[Finding], Label] = mock_predict
        model_name = "mock: deterministic keyword heuristic"
        manifest_sha256 = "n/a (mock predictor)"
    else:
        if not args.model or not args.manifest:
            parser.error("--model and --manifest are required unless --mock is used")
        manifest = load_manifest(args.manifest)
        predict = local_predictor(LocalClient(endpoint=args.endpoint, model=args.model), Settings())
        model_name = f"{manifest.model_name}@{manifest.version}"
        manifest_sha256 = manifest.file_sha256 or "not recorded"

    metrics = evaluate(items, predict)
    report = render_report(
        metrics,
        model_name=model_name,
        manifest_sha256=manifest_sha256,
        run_date=run_date,
        mock=args.mock,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report, encoding="utf-8")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
