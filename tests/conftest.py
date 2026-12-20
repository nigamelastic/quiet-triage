"""Shared test fixtures.

The autouse socket guard proves the default suite is fully offline: any attempt
to open a network connection fails loudly instead of reaching the machine's
network. Opt-in ``integration`` tests are exempt because they talk to a live
loopback model on purpose.
"""

from __future__ import annotations

import socket
from collections.abc import Iterator
from typing import NoReturn

import pytest


@pytest.fixture(autouse=True)
def _no_network(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Block outbound sockets for every non-integration test."""
    if request.node.get_closest_marker("integration") is not None:
        yield
        return

    def _blocked(*args: object, **kwargs: object) -> NoReturn:
        raise RuntimeError("network access is blocked in the test suite")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)
    yield
