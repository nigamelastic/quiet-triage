"""Runtime settings and the hard loopback network boundary.

Every inference endpoint in quiet-triage passes through :func:`validate_endpoint`.
The product promise is that nothing leaves the user's machine, so a host that is
not loopback is a programming error, not a configuration choice.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_LOOPBACK_HOSTNAMES = frozenset({"localhost", "::1", "127.0.0.1"})
_LOOPBACK_HINT = "use 127.0.0.1, localhost, or ::1"
DEFAULT_ENDPOINT = "http://127.0.0.1:11434"


class UnsafeEndpoint(ValueError):
    """Raised when an inference endpoint is not a loopback address."""


def validate_endpoint(url: str) -> str:
    """Return *url* if it points at a loopback inference endpoint.

    Accepts ``http`` (or ``https``) URLs whose host is ``127.0.0.1``,
    ``localhost``, or ``::1`` (with or without brackets). Credentials embedded
    in the URL are rejected outright rather than silently forwarded.

    Raises:
        UnsafeEndpoint: if the URL is malformed, carries credentials, or does
            not point at the local machine.
    """
    parsed = urlsplit(url)
    if parsed.scheme not in _ALLOWED_SCHEMES:
        raise UnsafeEndpoint(
            f"unsupported scheme {parsed.scheme!r}: use http (or https on loopback)"
        )
    if parsed.username is not None or parsed.password is not None:
        raise UnsafeEndpoint("credentials are not allowed in the inference endpoint URL")
    if parsed.query or parsed.fragment:
        raise UnsafeEndpoint("the inference endpoint must not contain a query string or fragment")
    try:
        parsed.port  # noqa: B018  # force urllib to validate the port
    except ValueError as exc:
        raise UnsafeEndpoint(f"invalid port in endpoint {url!r}") from exc

    host = parsed.hostname
    if host is None:
        raise UnsafeEndpoint(f"missing host in endpoint {url!r}: {_LOOPBACK_HINT}")

    if host not in _LOOPBACK_HOSTNAMES:
        try:
            address = ipaddress.ip_address(host)
        except ValueError as exc:
            raise UnsafeEndpoint(f"host {host!r} is not loopback: {_LOOPBACK_HINT}") from exc
        if not address.is_loopback:
            raise UnsafeEndpoint(f"host {host!r} is not loopback: {_LOOPBACK_HINT}")

    return url


class Settings(BaseModel):
    """Configuration for one triage session.

    The endpoint is validated on construction, so an unsafe host can never
    reach the inference client. Temperature is fixed at 0 for reproducible
    labels (SPEC §6).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    endpoint: str = DEFAULT_ENDPOINT
    timeout: float = Field(default=30.0, gt=0)
    temperature: float = 0.0
    confidence_threshold: float = Field(default=0.65, ge=0.0, le=1.0)
    max_prompt_chars: int = Field(default=4000, gt=0)

    @field_validator("endpoint")
    @classmethod
    def _endpoint_must_be_loopback(cls, value: str) -> str:
        return validate_endpoint(value)

    @field_validator("temperature")
    @classmethod
    def _temperature_is_fixed(cls, value: float) -> float:
        if value != 0:
            raise ValueError("temperature is fixed at 0 for reproducible triage (SPEC §6)")
        return value
