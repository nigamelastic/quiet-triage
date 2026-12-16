"""Prompt templates and deterministic rendering.

Templates live next to this module so they ship with the package (root-level
``prompts/`` would not survive a wheel install). Every template treats finding
text as untrusted data, and rendering is bounded and reproducible.
"""

from __future__ import annotations

import re
from importlib import resources
from typing import NamedTuple

from ..config import Settings
from ..inputs import Finding

_TRUNCATION_MARKER = "\n...[truncated]"
_CLOSE_TAG = "</untrusted_finding>"
_MIN_BODY_BUDGET = 80
_DELIMITER_RE = re.compile(r"</?\s*untrusted_finding\s*>", flags=re.IGNORECASE)


def _as_data(value: str) -> str:
    """Neutralize delimiter tokens so untrusted text cannot close the block."""
    return _DELIMITER_RE.sub("[delimiter removed]", value)


class RenderedPrompt(NamedTuple):
    """A prompt ready for the local model."""

    system: str
    user: str

    @property
    def char_count(self) -> int:
        """Length of the finding-specific part, bounded by ``max_prompt_chars``."""
        return len(self.user)


def _read_template(name: str) -> str:
    return resources.files(__package__).joinpath(name).read_text(encoding="utf-8").strip()


SYSTEM_PROMPT = _read_template("system.txt")
_FINDING_TEMPLATE = _read_template("finding.txt")
if _CLOSE_TAG not in _FINDING_TEMPLATE:  # pragma: no cover - guards a broken template
    raise RuntimeError(f"finding template must contain {_CLOSE_TAG!r}")


def render_prompt(finding: Finding, settings: Settings) -> RenderedPrompt:
    """Render the finding prompt, deterministically bounded by *settings*.

    The closing delimiter is always present, even when the body is truncated,
    so untrusted text can never escape its container.

    Raises:
        ValueError: if ``max_prompt_chars`` is too small to hold the
            delimiters plus a minimal body.
    """
    rendered = _FINDING_TEMPLATE.format(
        title=_as_data(finding.title),
        severity=finding.severity.value,
        target=_as_data(finding.target) or "unknown",
        evidence=_as_data(finding.evidence_redacted) or "(none provided)",
        plain_meaning=_as_data(finding.plain_meaning) or "(none provided)",
        remediation=_as_data(finding.remediation.summary),
    )
    head, _, tail = rendered.partition(_CLOSE_TAG)

    budget = settings.max_prompt_chars - len(_CLOSE_TAG) - len(tail)
    if budget < _MIN_BODY_BUDGET:
        raise ValueError(
            f"max_prompt_chars={settings.max_prompt_chars} is too small: "
            f"need at least {_MIN_BODY_BUDGET + len(_CLOSE_TAG) + len(tail)}"
        )
    if len(head) > budget:
        head = head[: budget - len(_TRUNCATION_MARKER)] + _TRUNCATION_MARKER

    return RenderedPrompt(system=SYSTEM_PROMPT, user=f"{head}{_CLOSE_TAG}{tail}")
