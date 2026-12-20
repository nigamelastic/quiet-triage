"""Shared test fixtures.

The autouse socket guard proves the suite is fully offline: any attempt to open
a network connection fails loudly instead of reaching the machine's network.
Tests that need HTTP must use a mocked transport.
"""

from __future__ import annotations

import socket
from collections.abc import Iterator
from typing import NoReturn

import pytest


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Block outbound sockets for every test in the suite."""

    def _blocked(*args: object, **kwargs: object) -> NoReturn:
        raise RuntimeError("network access is blocked in the test suite")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    yield
