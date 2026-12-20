"""End-to-end CLI tests: fully offline, inference mocked, socket guard active."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

import quiet_triage.cli as cli
from quiet_triage.inference import InferenceOutcome
from quiet_triage.ledger import Decision, append, verify
from quiet_triage.schemas import Label, TriageResponse

FIXTURES = Path(__file__).parent / "fixtures"
MANIFEST = Path(__file__).parents[1] / "manifests" / "example.json"
runner = CliRunner()


class _FakeClient:
    """Stands in for LocalClient; never touches the network."""

    calls: list[str] = []

    def __init__(self, *, endpoint: str, model: str, timeout: float = 30.0) -> None:
        self.endpoint = endpoint
        self.model = model
        self.timeout = timeout

    def triage(self, prompt: str, system: str | None = None) -> InferenceOutcome:
        _FakeClient.calls.append(prompt)
        return InferenceOutcome(
            response=TriageResponse(
                label=Label.REAL_ISSUE,
                confidence=0.9,
                reason="mocked reason",
                evidence_checks=["mocked check"],
            )
        )


@pytest.fixture(autouse=True)
def _fake_inference(monkeypatch: pytest.MonkeyPatch) -> None:
    _FakeClient.calls = []
    monkeypatch.setattr(cli, "LocalClient", _FakeClient)


def _invoke(*args: str):
    return runner.invoke(cli.app, list(args))


def _triage_args(tmp_path: Path, *extra: str) -> list[str]:
    return [
        str(FIXTURES / "findings.json"),
        "--out",
        str(tmp_path / "triaged.json"),
        "--ledger",
        str(tmp_path / "decisions.jsonl"),
        "--manifest",
        str(MANIFEST),
        *extra,
    ]


# --- Happy path ------------------------------------------------------------


def test_end_to_end_json_and_ledger(tmp_path: Path) -> None:
    out = tmp_path / "triaged.json"
    ledger = tmp_path / "decisions.jsonl"

    result = _invoke(*_triage_args(tmp_path))

    assert result.exit_code == 0, result.output
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "1.0"
    assert payload["input_schema_version"] == "1.0"
    assert len(payload["findings"]) == 2
    assert payload["findings"][0]["triage"]["rank"] == 1
    assert verify(ledger) == 2
    assert len(_FakeClient.calls) == 2


def test_verify_ledger_after_run(tmp_path: Path) -> None:
    ledger = tmp_path / "decisions.jsonl"
    assert _invoke(*_triage_args(tmp_path)).exit_code == 0

    result = _invoke("verify-ledger", str(ledger))

    assert result.exit_code == 0
    assert "OK: 2 entries verified" in result.output


@pytest.mark.parametrize("fmt", ["markdown", "sarif"])
def test_other_output_formats(tmp_path: Path, fmt: str) -> None:
    out = tmp_path / f"triaged.{fmt}"
    result = _invoke(
        str(FIXTURES / "findings.json"),
        "--out",
        str(out),
        "--ledger",
        str(tmp_path / "decisions.jsonl"),
        "--manifest",
        str(MANIFEST),
        "--format",
        fmt,
    )
    assert result.exit_code == 0, result.output
    text = out.read_text(encoding="utf-8")
    if fmt == "markdown":
        assert "quiet-triage report" in text
        assert "| 1 |" in text
    else:
        sarif = json.loads(text)
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) == 2


def test_no_raw_secret_in_outputs(tmp_path: Path) -> None:
    out = tmp_path / "triaged.json"
    ledger = tmp_path / "decisions.jsonl"
    assert _invoke(*_triage_args(tmp_path)).exit_code == 0
    assert "FAKE-TOKEN-FOR-TESTS" not in out.read_text(encoding="utf-8")
    assert "FAKE-TOKEN-FOR-TESTS" not in ledger.read_text(encoding="utf-8")


# --- Refusals --------------------------------------------------------------


def test_unsafe_endpoint_is_refused(tmp_path: Path) -> None:
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"endpoint": "http://example.com:11434"}), encoding="utf-8")
    result = _invoke(*_triage_args(tmp_path, "--config", str(config)))
    assert result.exit_code == 2
    assert "not loopback" in result.output


def test_missing_manifest_is_refused(tmp_path: Path) -> None:
    result = _invoke(
        str(FIXTURES / "findings.json"),
        "--out",
        str(tmp_path / "triaged.json"),
        "--ledger",
        str(tmp_path / "decisions.jsonl"),
    )
    assert result.exit_code == 2
    assert "manifest" in result.output.lower()


def test_invalid_manifest_is_refused(tmp_path: Path) -> None:
    bad = tmp_path / "manifest.json"
    bad.write_text(json.dumps({"model_name": "x"}), encoding="utf-8")
    result = _invoke(
        str(FIXTURES / "findings.json"),
        "--out",
        str(tmp_path / "triaged.json"),
        "--ledger",
        str(tmp_path / "decisions.jsonl"),
        "--manifest",
        str(bad),
    )
    assert result.exit_code == 2
    assert "missing required field" in result.output


def test_invalid_input_is_refused(tmp_path: Path) -> None:
    result = _invoke(
        str(FIXTURES / "unknown.json"),
        "--out",
        str(tmp_path / "triaged.json"),
        "--ledger",
        str(tmp_path / "decisions.jsonl"),
        "--manifest",
        str(MANIFEST),
    )
    assert result.exit_code == 1


def test_tampered_ledger_fails_verification(tmp_path: Path) -> None:
    ledger = tmp_path / "decisions.jsonl"
    append(
        ledger,
        Decision(
            finding_id="f-1",
            label=Label.REAL_ISSUE,
            confidence=0.9,
            reason="because",
            model="m@1",
        ),
    )
    line = json.loads(ledger.read_text(encoding="utf-8"))
    line["label"] = "likely_false_positive"
    ledger.write_text(json.dumps(line) + "\n", encoding="utf-8")

    result = _invoke("verify-ledger", str(ledger))
    assert result.exit_code == 3
    assert "hash mismatch" in result.output


# --- Subcommands -----------------------------------------------------------


def test_models_list(tmp_path: Path) -> None:
    result = _invoke("models", "list", "--dir", str(MANIFEST.parent))
    assert result.exit_code == 0
    assert "example-local-7b@1.0" in result.output


def test_models_list_missing_directory(tmp_path: Path) -> None:
    result = _invoke("models", "list", "--dir", str(tmp_path / "missing"))
    assert result.exit_code == 2


def test_bench_command_writes_report(tmp_path: Path) -> None:
    report = tmp_path / "results.md"
    result = _invoke("bench", "--report", str(report), "--mock")
    assert result.exit_code == 0, result.output
    assert "MOCK MODEL" in report.read_text(encoding="utf-8")


# --- Help ------------------------------------------------------------------


def test_help_includes_safety_reminder_and_examples() -> None:
    result = _invoke("--help")
    assert result.exit_code == 0
    output = result.output.lower()
    assert "loopback" in output
    assert "never" in output
    assert "verify-ledger" in output
