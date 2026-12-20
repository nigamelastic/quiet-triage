"""Tests for the triage-bridge JSON and SARIF input adapters."""

from __future__ import annotations

from pathlib import Path

import pytest

from quiet_triage.inputs import (
    InputError,
    Severity,
    load_document,
    load_findings,
    parse_findings,
    redact,
)

FIXTURES = Path(__file__).parent / "fixtures"


# --- Loading both formats --------------------------------------------------


def test_load_finding_json() -> None:
    findings = load_findings(FIXTURES / "findings.json")
    assert len(findings) == 2
    first, second = findings
    assert first.source_tool == "nuclei"
    assert first.severity is Severity.HIGH
    assert first.remediation.summary == "Upgrade OpenSSL to a supported version."
    assert second.severity is Severity.MEDIUM
    assert first.original_priority > second.original_priority


def test_load_sarif() -> None:
    findings = load_findings(FIXTURES / "report.sarif")
    assert len(findings) == 2
    sql, crypto = findings
    assert sql.tool_finding_id == "py/sql-injection"
    assert sql.severity is Severity.HIGH  # from the rule's default level "error"
    assert sql.target == "src/app/db.py:42"
    assert "cursor.execute" in sql.evidence_redacted
    assert sql.remediation.references == ["https://example.org/rules/sql-injection"]
    assert crypto.severity is Severity.MEDIUM  # explicit "warning" level


def test_sarif_ids_are_deterministic() -> None:
    first = load_findings(FIXTURES / "report.sarif")
    second = load_findings(FIXTURES / "report.sarif")
    assert [finding.id for finding in first] == [finding.id for finding in second]


def test_extra_fields_are_preserved() -> None:
    findings = load_findings(FIXTURES / "findings.json")
    assert findings[0].model_extra is not None
    assert findings[0].model_extra["status"] == "new"


# --- Redaction -------------------------------------------------------------


def test_fake_bearer_token_is_redacted() -> None:
    raw = (FIXTURES / "findings.json").read_text(encoding="utf-8")
    assert "FAKE-TOKEN-FOR-TESTS-1234567890" in raw  # the fixture really contains it
    findings = load_findings(FIXTURES / "findings.json")
    assert "FAKE-TOKEN-FOR-TESTS-1234567890" not in findings[0].evidence_redacted
    assert "***REDACTED***" in findings[0].evidence_redacted


def test_sarif_key_value_secret_is_redacted() -> None:
    findings = load_findings(FIXTURES / "report.sarif")
    assert "FAKE-KEY-FOR-TESTS" not in findings[1].evidence_redacted
    assert "***REDACTED***" in findings[1].evidence_redacted


@pytest.mark.parametrize(
    ("raw", "secret"),
    [
        ("Authorization: Bearer abcdefgh12345678", "abcdefgh12345678"),
        ("token=supersecretvalue", "supersecretvalue"),
        ("contact admin@example.org", "admin@example.org"),
        ("digest " + "a" * 40, "a" * 40),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----", "MIIB"),
        ("https://user:hunter2@example.org/repo", "hunter2"),
    ],
)
def test_redact_patterns(raw: str, secret: str) -> None:
    cleaned = redact(raw)
    assert secret not in cleaned
    assert "***REDACTED***" in cleaned


# --- Errors and versioning -------------------------------------------------


def test_unknown_format_raises_actionable_error() -> None:
    with pytest.raises(InputError, match="SARIF 2.1.0"):
        load_findings(FIXTURES / "unknown.json")


def test_invalid_json_raises_input_error(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(InputError, match="not valid JSON"):
        load_findings(bad)


def test_missing_file_raises_input_error(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="cannot read"):
        load_findings(tmp_path / "nope.json")


def test_unsupported_sarif_version() -> None:
    with pytest.raises(InputError, match="SARIF version"):
        parse_findings({"version": "2.0.0", "runs": []})


def test_schema_version_mismatch_warns() -> None:
    with pytest.warns(UserWarning, match="schema_version"):
        assert parse_findings({"schema_version": "9.9", "findings": []}) == []


def test_plain_list_and_single_finding() -> None:
    single = {"id": "abc", "source_tool": "manual", "title": "Example", "severity": "low"}
    assert len(parse_findings(single)) == 1
    assert len(parse_findings([single, single])) == 2


def test_invalid_finding_reports_index() -> None:
    valid = {"id": "a", "source_tool": "x", "title": "ok", "severity": "low"}
    with pytest.raises(InputError, match="index 1"):
        parse_findings([valid, {"id": "b"}])


def test_no_results_is_an_empty_list() -> None:
    assert parse_findings({"version": "2.1.0", "runs": []}) == []


# --- Metadata, robustness, uniqueness ---------------------------------------


def test_schema_version_is_preserved() -> None:
    document = load_document(FIXTURES / "findings.json")
    assert document.schema_version == "1.0"
    assert len(document.findings) == 2


def test_matching_schema_version_does_not_warn(recwarn: pytest.WarningsRecorder) -> None:
    parse_findings({"schema_version": "1.0", "findings": []})
    assert [w for w in recwarn if issubclass(w.category, UserWarning)] == []


def test_finding_with_version_field_is_not_misread_as_sarif() -> None:
    finding = {
        "id": "a",
        "source_tool": "manual",
        "title": "Example",
        "severity": "low",
        "version": "2.0.0",
    }
    assert len(parse_findings(finding)) == 1


def test_sarif_ids_are_unique_for_duplicate_results() -> None:
    result = {
        "ruleId": "rule-1",
        "message": {"text": "same finding"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": "a.py"},
                    "region": {"startLine": 1},
                }
            }
        ],
    }
    sarif = {"version": "2.1.0", "runs": [{"results": [result, result, result, result]}]}
    findings = parse_findings(sarif)
    assert len(findings) == 4
    assert len({finding.id for finding in findings}) == 4


def test_sarif_empty_message_does_not_crash() -> None:
    sarif = {
        "version": "2.1.0",
        "runs": [{"results": [{"ruleId": "rule-1", "message": {"text": "\n"}}]}],
    }
    findings = parse_findings(sarif)
    assert findings[0].title == "rule-1"


def test_malformed_sarif_structures_raise_input_error() -> None:
    with pytest.raises(InputError, match="run 0"):
        parse_findings({"version": "2.1.0", "runs": [42]})
    with pytest.raises(InputError, match="result 0"):
        parse_findings({"version": "2.1.0", "runs": [{"results": [42]}]})


def test_bom_prefixed_json_loads(tmp_path: Path) -> None:
    path = tmp_path / "bom.json"
    path.write_text(
        '\ufeff{"id": "a", "source_tool": "x", "title": "t", "severity": "low"}',
        encoding="utf-8",
    )
    assert len(load_findings(path)) == 1


def test_target_is_redacted() -> None:
    finding = load_findings(FIXTURES / "hostile_finding.json")[0]
    assert "FAKE-TOKEN-FOR-TESTS" not in finding.target
    assert "***REDACTED***" in finding.target
