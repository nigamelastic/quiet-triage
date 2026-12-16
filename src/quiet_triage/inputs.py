"""Input adapters for triage-bridge Finding JSON and SARIF 2.1.0.

Both formats are normalized into :class:`Finding`. Evidence text is redacted on
the way in, so no secret-like material can reach prompts, outputs, or the
ledger. Unknown formats fail with an actionable error instead of guessing.
"""

from __future__ import annotations

import hashlib
import json
import re
import warnings
from enum import StrEnum
from pathlib import Path
from typing import Any, NamedTuple

from pydantic import BaseModel, ConfigDict, Field, ValidationError

SCHEMA_VERSION = "1.0"


class InputError(ValueError):
    """Raised when an input file cannot be read or is not a supported format."""


# --- Redaction -------------------------------------------------------------
# Mirrors the triage-bridge contract (SPEC §5, "Redaction requirements")
# without depending on that package: quiet-triage must work standalone.

_REDACTED = "***REDACTED***"

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    flags=re.DOTALL,
)
_AUTH_HEADER_RE = re.compile(
    r"(?P<prefix>Authorization\s*:\s*)(?P<scheme>[A-Za-z]+)\s+[^\s,;\"']+",
    flags=re.IGNORECASE,
)
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._\-+/=]{8,}", flags=re.IGNORECASE)
_SECRET_KV_RE = re.compile(
    r"(?P<kq>[\"']?)"
    r"(?P<key>(?i:api[_-]?key|api[_-]?secret|secret|token|password|passwd|pwd|access[_-]?key))"
    r"(?P=kq)"
    r"(?P<sep>\s*[:=]\s*)"
    r"(?P<quote>[\"']?)"
    r"(?P<value>[^\s\"',;]{4,})"
    r"(?P=quote)",
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_LONG_HEX_RE = re.compile(r"\b(?=[A-Fa-f0-9]{40,}\b)[A-Fa-f0-9]{40,}\b")
_URL_USERINFO_RE = re.compile(r"(?P<scheme>https?://)[^/\s:@]+:[^/\s@]+@", flags=re.IGNORECASE)


def _redact_match(match: re.Match[str]) -> str:
    if "prefix" in match.groupdict():
        return f"{match.group('prefix')}{match.group('scheme')} {_REDACTED}"
    if "scheme" in match.groupdict():
        return f"{match.group('scheme')}{_REDACTED}@"
    if "key" in match.groupdict():
        key_quote = match.group("kq")
        quote = match.group("quote")
        key = match.group("key")
        sep = match.group("sep")
        return f"{key_quote}{key}{key_quote}{sep}{quote}{_REDACTED}{quote}"
    return _REDACTED


def redact(text: str) -> str:
    """Replace secret-like material in *text*.

    Conservative on purpose: over-redaction is preferable to leaking a
    credential that a scanner echoed into a finding.
    """
    if not text:
        return text
    out = _PRIVATE_KEY_RE.sub(_REDACTED, text)
    out = _AUTH_HEADER_RE.sub(_redact_match, out)
    out = _BEARER_RE.sub(f"Bearer {_REDACTED}", out)
    out = _SECRET_KV_RE.sub(_redact_match, out)
    out = _URL_USERINFO_RE.sub(_redact_match, out)
    out = _EMAIL_RE.sub(_REDACTED, out)
    out = _LONG_HEX_RE.sub(_REDACTED, out)
    return out


# --- Data contract ---------------------------------------------------------


class Severity(StrEnum):
    """Severity values shared by triage-bridge and SARIF adapters."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Remediation(BaseModel):
    """Actionable fix guidance carried alongside a finding."""

    model_config = ConfigDict(extra="allow")

    summary: str = Field(min_length=1)
    steps: list[str] = Field(default_factory=list)
    effort: str = "medium"
    references: list[str] = Field(default_factory=list)


_SEVERITY_PRIORITY: dict[Severity, float] = {
    Severity.CRITICAL: 5.0,
    Severity.HIGH: 4.0,
    Severity.MEDIUM: 3.0,
    Severity.LOW: 2.0,
    Severity.INFO: 1.0,
}


class Finding(BaseModel):
    """A security finding, compatible with the triage-bridge contract.

    Unknown fields are preserved (``extra="allow"``) so a triage-bridge report
    round-trips without losing data.
    """

    model_config = ConfigDict(extra="allow")

    id: str = Field(min_length=1)
    source_tool: str = Field(min_length=1)
    title: str = Field(min_length=1)
    target: str = ""
    tool_finding_id: str = ""
    severity: Severity
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    evidence_redacted: str = ""
    plain_meaning: str = ""
    remediation: Remediation = Field(
        default_factory=lambda: Remediation(summary="Review the finding and apply the vendor fix.")
    )

    @property
    def original_priority(self) -> float:
        """Deterministic priority used by the ranking formula (SPEC §7).

        Severity is the only signal available for both triage-bridge and SARIF
        input, and it never depends on model output.
        """
        return _SEVERITY_PRIORITY[self.severity]


def _redact_finding(finding: Finding) -> Finding:
    """Scrub secret-like material from every free-text field we carry forward.

    ``target`` is included because it is interpolated into prompts verbatim.
    """
    remediation = finding.remediation.model_copy(
        update={
            "summary": redact(finding.remediation.summary),
            "steps": [redact(step) for step in finding.remediation.steps],
        }
    )
    return finding.model_copy(
        update={
            "title": redact(finding.title),
            "target": redact(finding.target),
            "evidence_redacted": redact(finding.evidence_redacted),
            "plain_meaning": redact(finding.plain_meaning),
            "remediation": remediation,
        }
    )


# --- Loading ---------------------------------------------------------------


class FindingDocument(NamedTuple):
    """Loaded findings plus report-level metadata that must not be lost."""

    schema_version: str | None
    findings: list[Finding]


def load_document(path: str | Path) -> FindingDocument:
    """Load *path* (triage-bridge JSON or SARIF 2.1.0) with its schema version."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise InputError(f"cannot read {source}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(
            f"{source} is not valid JSON: {exc.msg} (line {exc.lineno}, column {exc.colno})"
        ) from exc
    return parse_document(data, source=str(source))


def load_findings(path: str | Path) -> list[Finding]:
    """Load findings from *path* (triage-bridge JSON or SARIF 2.1.0)."""
    return load_document(path).findings


def parse_findings(data: Any, source: str = "<memory>") -> list[Finding]:
    """Normalize already-parsed JSON into findings, detecting the format."""
    return parse_document(data, source).findings


def parse_document(data: Any, source: str = "<memory>") -> FindingDocument:
    """Normalize already-parsed JSON, preserving the triage-bridge schema version."""
    if isinstance(data, dict) and "runs" in data:
        return FindingDocument(None, _from_sarif(data, source))

    if isinstance(data, dict) and "findings" in data:
        version = _schema_version(data, source)
        raw_findings = data["findings"]
        if not isinstance(raw_findings, list):
            raise InputError(f"{source}: 'findings' must be a JSON array")
        findings = [
            _finding_from_mapping(item, source, index) for index, item in enumerate(raw_findings)
        ]
        return FindingDocument(version, findings)

    if isinstance(data, list):
        return FindingDocument(
            None,
            [_finding_from_mapping(item, source, index) for index, item in enumerate(data)],
        )

    if isinstance(data, dict) and "id" in data and "title" in data:
        return FindingDocument(None, [_finding_from_mapping(data, source, 0)])

    if isinstance(data, dict) and str(data.get("version", "")).startswith("2."):
        # SARIF-shaped but missing "runs": let the SARIF adapter report that.
        return FindingDocument(None, _from_sarif(data, source))

    raise InputError(
        f"{source}: unsupported input format. Expected SARIF 2.1.0 (a JSON object with 'runs') "
        "or triage-bridge Finding JSON (a 'findings' array, a list of findings, or one Finding "
        "object)."
    )


def _schema_version(data: dict[str, Any], source: str) -> str | None:
    version = data.get("schema_version")
    if version is None:
        return None
    if str(version) != SCHEMA_VERSION:
        warnings.warn(
            f"{source}: schema_version {version!r} differs from supported {SCHEMA_VERSION!r}; "
            "fields may be missing or renamed",
            UserWarning,
            stacklevel=3,
        )
    return str(version)


def _finding_from_mapping(item: Any, source: str, index: int) -> Finding:
    if not isinstance(item, dict):
        raise InputError(f"{source}: finding at index {index} must be a JSON object")
    try:
        finding = Finding.model_validate(item)
    except ValidationError as exc:
        raise InputError(f"{source}: invalid finding at index {index}: {exc}") from exc
    return _redact_finding(finding)


# --- SARIF 2.1.0 -----------------------------------------------------------

_SARIF_LEVEL_SEVERITY: dict[str, Severity] = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "none": Severity.INFO,
}


def _from_sarif(data: dict[str, Any], source: str) -> list[Finding]:
    version = str(data.get("version", ""))
    if version != "2.1.0":
        raise InputError(f"{source}: unsupported SARIF version {version!r}; expected 2.1.0")
    runs = data.get("runs")
    if not isinstance(runs, list):
        raise InputError(f"{source}: SARIF document has no 'runs' array")

    findings: list[Finding] = []
    for run_index, run in enumerate(runs):
        if not isinstance(run, dict):
            raise InputError(f"{source}: SARIF run {run_index} must be a JSON object")
        rules = _sarif_rules(run)
        results = run.get("results", [])
        if not isinstance(results, list):
            raise InputError(f"{source}: SARIF run {run_index} 'results' must be a JSON array")
        for result_index, result in enumerate(results):
            if not isinstance(result, dict):
                raise InputError(
                    f"{source}: SARIF run {run_index} result {result_index} must be a JSON object"
                )
            findings.append(_sarif_result(result, rules, run_index, result_index))
    return findings


def _sarif_rules(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    tool = run.get("tool")
    driver = tool.get("driver") if isinstance(tool, dict) else None
    rules = driver.get("rules") if isinstance(driver, dict) else None
    if not isinstance(rules, list):
        return {}
    return {str(rule["id"]): rule for rule in rules if isinstance(rule, dict) and "id" in rule}


def _sarif_result(
    result: dict[str, Any],
    rules: dict[str, dict[str, Any]],
    run_index: int,
    result_index: int,
) -> Finding:
    rule_id = str(result.get("ruleId") or "unknown-rule")
    rule = rules.get(rule_id, {})
    message = _text(result.get("message")) or f"{rule_id} reported a result"
    level = str(result.get("level") or _rule_level(rule) or "warning")
    severity = _SARIF_LEVEL_SEVERITY.get(level, Severity.MEDIUM)
    uri, line, snippet = _sarif_location(result)
    target = f"{uri}:{line}" if line is not None else uri

    first_line = message.strip().splitlines()[0][:200] if message.strip() else ""
    title = _rule_text(rule, "shortDescription") or first_line or rule_id
    help_uri = str(rule.get("helpUri") or "")
    remediation = Remediation(
        summary=_rule_text(rule, "help") or "Review the rule guidance and apply the vendor fix.",
        references=[help_uri] if help_uri else [],
    )
    evidence = [message]
    if snippet:
        evidence.append(f"code: {snippet}")
    if target:
        evidence.append(f"location: {target}")

    finding_id = hashlib.sha256(
        f"sarif\n{run_index}\n{result_index}\n{rule_id}\n{target}".encode()
    ).hexdigest()
    return _redact_finding(
        Finding(
            id=finding_id,
            source_tool="sarif",
            tool_finding_id=rule_id,
            title=title,
            target=target,
            severity=severity,
            confidence=0.6,
            evidence_redacted="\n".join(evidence),
            plain_meaning=message,
            remediation=remediation,
        )
    )


def _rule_level(rule: dict[str, Any]) -> str:
    default_configuration = rule.get("defaultConfiguration")
    if isinstance(default_configuration, dict):
        return str(default_configuration.get("level") or "")
    return ""


def _rule_text(rule: dict[str, Any], key: str) -> str:
    return _text(rule.get(key))


def _text(value: Any) -> str:
    if isinstance(value, dict):
        text = value.get("text")
        return str(text) if text is not None else ""
    return str(value) if value is not None else ""


def _sarif_location(result: dict[str, Any]) -> tuple[str, int | None, str]:
    locations = result.get("locations")
    if not isinstance(locations, list) or not locations:
        return "", None, ""
    location = locations[0]
    if not isinstance(location, dict):
        return "", None, ""
    physical = location.get("physicalLocation")
    if not isinstance(physical, dict):
        return "", None, ""

    artifact = physical.get("artifactLocation")
    uri = str(artifact.get("uri") or "") if isinstance(artifact, dict) else ""

    region = physical.get("region")
    line: int | None = None
    snippet = ""
    if isinstance(region, dict):
        start_line = region.get("startLine")
        if isinstance(start_line, int) and not isinstance(start_line, bool):
            line = start_line
        snippet_obj = region.get("snippet")
        if isinstance(snippet_obj, dict):
            snippet = str(snippet_obj.get("text") or "")
    return uri, line, snippet
