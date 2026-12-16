"""Local inference client.

Only loopback endpoints are accepted, and the endpoint is re-validated on
every call: a bad host can never be reached even if a client object was
constructed with a mutated value.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

import httpx
from pydantic import BaseModel, Field

from .config import DEFAULT_ENDPOINT, validate_endpoint
from .schemas import Label, TriageResponse

_CHAT_PATH = "/v1/chat/completions"
_DEFAULT_RETRIES = 2


class InferenceOutcome(BaseModel):
    """A validated response, or a needs_human fallback carrying the error."""

    response: TriageResponse
    error: str | None = None


class _ChatMessage(BaseModel):
    content: str


class _ChatChoice(BaseModel):
    message: _ChatMessage


class _ChatCompletion(BaseModel):
    choices: list[_ChatChoice] = Field(min_length=1)


def _unavailable() -> TriageResponse:
    return TriageResponse(
        label=Label.NEEDS_HUMAN,
        confidence=0.0,
        reason="local model unavailable",
        evidence_checks=["Start the local model server, then retry"],
    )


def _chat_url(endpoint: str) -> str:
    base = endpoint.rstrip("/")
    if base.endswith("/v1"):
        return base + "/chat/completions"
    return base + _CHAT_PATH


class LocalClient:
    """Minimal client for an Ollama/llama.cpp-compatible local server."""

    def __init__(
        self,
        endpoint: str = DEFAULT_ENDPOINT,
        model: str = "local-model",
        *,
        timeout: float = 30.0,
        max_retries: int = _DEFAULT_RETRIES,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if max_retries < 0:
            raise ValueError("max_retries must be zero or greater")
        self._endpoint = validate_endpoint(endpoint)
        self._model = model
        self._timeout = timeout
        self._max_retries = max_retries
        self._transport = transport
        self._sleep = sleep

    @property
    def endpoint(self) -> str:
        return self._endpoint

    def triage(self, prompt: str, system: str | None = None) -> InferenceOutcome:
        """Ask the local model to triage one rendered prompt.

        Transport errors, non-2xx responses, and unparseable model output are
        retried up to ``max_retries`` times with linear backoff. After that the
        outcome is ``needs_human`` with the last error attached; the prompt is
        never dropped or altered.
        """
        url = _chat_url(validate_endpoint(self._endpoint))
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        payload: dict[str, Any] = {
            "model": self._model,
            "messages": messages,
            "temperature": 0,
            "stream": False,
        }

        last_error = "unknown error"
        for attempt in range(self._max_retries + 1):
            if attempt:
                self._sleep(float(attempt))
            try:
                with httpx.Client(
                    timeout=self._timeout, transport=self._transport, trust_env=False
                ) as client:
                    http_response = client.post(url, json=payload)
                    http_response.raise_for_status()
                    completion = _ChatCompletion.model_validate(http_response.json())
                    return InferenceOutcome(
                        response=TriageResponse.model_validate_json(
                            completion.choices[0].message.content
                        )
                    )
            except (httpx.HTTPError, ValueError) as exc:
                last_error = f"{type(exc).__name__}: {exc}"
        return InferenceOutcome(response=_unavailable(), error=last_error)
