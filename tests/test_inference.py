"""Tests for the local inference client.

Every test uses ``httpx.MockTransport``: no real HTTP, no sockets. The live
round-trip is the opt-in ``integration`` test, excluded by default.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from quiet_triage.config import UnsafeEndpoint
from quiet_triage.inference import LocalClient
from quiet_triage.schemas import Label

VALID_BODY: dict[str, Any] = {
    "label": "likely_false_positive",
    "confidence": 0.9,
    "reason": "The flagged line is inside a test fixture.",
    "evidence_checks": ["Open the file at line 42"],
}


def _completion(content: str) -> dict[str, Any]:
    return {"choices": [{"message": {"role": "assistant", "content": content}}]}


def _client(
    handler: Callable[[httpx.Request], httpx.Response],
    *,
    endpoint: str = "http://127.0.0.1:11434",
    sleep: Callable[[float], None] = lambda _seconds: None,
) -> LocalClient:
    return LocalClient(
        endpoint=endpoint,
        model="test-model",
        transport=httpx.MockTransport(handler),
        sleep=sleep,
    )


def test_successful_triage_parses_response() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=_completion(json.dumps(VALID_BODY)))

    outcome = _client(handler).triage("prompt text", system="system text")

    assert outcome.error is None
    assert outcome.response.label is Label.LIKELY_FALSE_POSITIVE
    assert len(requests) == 1
    request = requests[0]
    assert request.url.path == "/v1/chat/completions"
    body = json.loads(request.content)
    assert body["temperature"] == 0
    assert body["stream"] is False
    assert body["messages"][0] == {"role": "system", "content": "system text"}
    assert body["messages"][-1] == {"role": "user", "content": "prompt text"}


def test_endpoint_with_v1_path_is_not_doubled() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        return httpx.Response(200, json=_completion(json.dumps(VALID_BODY)))

    _client(handler, endpoint="http://127.0.0.1:11434/v1/").triage("prompt")
    assert seen == ["/v1/chat/completions"]


def test_timeout_falls_back_to_needs_human() -> None:
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        raise httpx.ReadTimeout("timed out", request=request)

    outcome = _client(handler).triage("prompt")

    assert attempts == 3  # one attempt plus two retries
    assert outcome.response.label is Label.NEEDS_HUMAN
    assert outcome.response.reason == "local model unavailable"
    assert outcome.error is not None
    assert "Timeout" in outcome.error


def test_server_error_falls_back_to_needs_human() -> None:
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(500, json={"error": "boom"})

    outcome = _client(handler).triage("prompt")

    assert attempts == 3
    assert outcome.response.label is Label.NEEDS_HUMAN
    assert outcome.error is not None
    assert "500" in outcome.error


def test_invalid_model_output_falls_back_to_needs_human() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_completion("this is not JSON"))

    outcome = _client(handler).triage("prompt")

    assert outcome.response.label is Label.NEEDS_HUMAN
    assert outcome.error is not None


def test_retry_backoff_is_linear() -> None:
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    _client(handler, sleep=sleeps.append).triage("prompt")
    assert sleeps == [1.0, 2.0]


def test_non_loopback_endpoint_raises_before_any_request() -> None:
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json=_completion(json.dumps(VALID_BODY)))

    with pytest.raises(UnsafeEndpoint):
        LocalClient(
            endpoint="http://example.com",
            model="test-model",
            transport=httpx.MockTransport(handler),
        )
    assert called is False


@pytest.mark.integration
def test_live_local_model_roundtrip() -> None:
    """Opt-in: needs a running local model (pytest -m integration)."""
    endpoint = os.environ.get("QUIET_TRIAGE_ENDPOINT", "http://127.0.0.1:11434")
    model = os.environ.get("QUIET_TRIAGE_MODEL", "local-model")
    outcome = LocalClient(endpoint=endpoint, model=model).triage(
        "There is no evidence. Answer needs_human.",
        system="You classify security findings. Answer with the required JSON only.",
    )
    assert outcome.response.reason
