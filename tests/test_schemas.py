"""Tests for the strict model-response schema."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from quiet_triage.schemas import Label, TriageResponse

VALID: dict[str, Any] = {
    "label": "real_issue",
    "confidence": 0.82,
    "reason": "The banner shows an outdated OpenSSL reachable from the internet.",
    "evidence_checks": ["Confirm the port is internet-facing"],
}


def test_valid_response_parses() -> None:
    response = TriageResponse.model_validate(VALID)
    assert response.label is Label.REAL_ISSUE
    assert response.confidence == 0.82


def test_json_roundtrip() -> None:
    response = TriageResponse.model_validate_json(
        '{"label": "needs_human", "confidence": 0.4, "reason": "Not enough evidence.", '
        '"evidence_checks": ["Look at the request logs"]}'
    )
    assert response.label is Label.NEEDS_HUMAN


@pytest.mark.parametrize(
    "override",
    [
        {"label": "totally_safe"},
        {"confidence": 1.5},
        {"confidence": -0.1},
        {"confidence": True},
        {"confidence": "0.5"},
        {"reason": ""},
        {"reason": "   "},
        {"evidence_checks": []},
        {"evidence_checks": [""]},
        {"unexpected": "key"},
    ],
)
def test_invalid_responses_are_rejected(override: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        TriageResponse.model_validate({**VALID, **override})


def test_integer_confidence_is_accepted() -> None:
    response = TriageResponse.model_validate({**VALID, "confidence": 1})
    assert response.confidence == 1.0


def test_missing_fields_are_rejected() -> None:
    for field in VALID:
        data = {key: value for key, value in VALID.items() if key != field}
        with pytest.raises(ValidationError):
            TriageResponse.model_validate(data)
