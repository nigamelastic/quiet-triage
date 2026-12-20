"""Tests for the loopback-only endpoint guard and settings defaults."""

from __future__ import annotations

import socket

import pytest
from pydantic import ValidationError

from quiet_triage.config import Settings, UnsafeEndpoint, validate_endpoint

LOOPBACK_ENDPOINTS = [
    "http://127.0.0.1:11434",
    "http://localhost:11434",
    "http://[::1]:11434",
    "https://127.0.0.1:11434",
]

UNSAFE_ENDPOINTS = [
    "http://0.0.0.0:11434",
    "http://example.com:11434",
    "https://api.openai.com/v1",
    "http://192.168.1.10:11434",
    "http://10.0.0.5:11434",
    "http://127.0.0.1.nip.io:11434",
    "http://[::2]:11434",
    "http://user:secret@127.0.0.1:11434",
    "http://127.0.0.1:11434/?token=abc",
    "http://127.0.0.1:11434/#fragment",
    "ftp://127.0.0.1:11434",
    "not-a-url",
]


@pytest.mark.parametrize("endpoint", LOOPBACK_ENDPOINTS)
def test_loopback_endpoints_accepted(endpoint: str) -> None:
    assert validate_endpoint(endpoint) == endpoint
    assert Settings(endpoint=endpoint).endpoint == endpoint


@pytest.mark.parametrize("endpoint", UNSAFE_ENDPOINTS)
def test_non_loopback_endpoints_rejected(endpoint: str) -> None:
    with pytest.raises(UnsafeEndpoint):
        validate_endpoint(endpoint)


def test_credentials_rejected_even_on_loopback() -> None:
    with pytest.raises(UnsafeEndpoint, match="credentials"):
        validate_endpoint("http://user:pass@127.0.0.1:11434")


def test_invalid_port_rejected() -> None:
    with pytest.raises(UnsafeEndpoint, match="port"):
        validate_endpoint("http://127.0.0.1:not-a-port")


def test_settings_defaults() -> None:
    settings = Settings()
    assert settings.endpoint == "http://127.0.0.1:11434"
    assert settings.timeout == 30.0
    assert settings.temperature == 0.0
    assert settings.confidence_threshold == 0.65
    assert settings.max_prompt_chars == 4000


def test_settings_rejects_unsafe_endpoint() -> None:
    with pytest.raises(ValidationError):
        Settings(endpoint="http://example.com")


def test_temperature_is_fixed_at_zero() -> None:
    with pytest.raises(ValidationError):
        Settings(temperature=0.7)


@pytest.mark.parametrize("threshold", [-0.1, 1.1])
def test_confidence_threshold_bounds(threshold: float) -> None:
    with pytest.raises(ValidationError):
        Settings(confidence_threshold=threshold)


def test_unknown_settings_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(endpoint="http://127.0.0.1:11434", api_key="sk-not-allowed")  # type: ignore[call-arg]


def test_socket_guard_blocks_outbound_network() -> None:
    with pytest.raises(RuntimeError, match="blocked"):
        socket.create_connection(("127.0.0.1", 11434))
