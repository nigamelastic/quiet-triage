"""Append-only, hash-chained decision ledger.

Every model decision is recorded exactly once. Each line carries the hash of
the previous line, so editing, deleting, or reordering any line is detectable
with :func:`verify`. The ledger stores no reason text: only its SHA-256, the
label, the model ID, and a timestamp (SPEC §5, AGENTS.md rule 8).
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .schemas import Label

GENESIS_HASH = "0" * 64


class LedgerError(ValueError):
    """Raised when the ledger is unreadable, malformed, or fails verification."""


class Decision(BaseModel):
    """What was decided about one finding, before it is written to the ledger."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(min_length=1)
    label: Label
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str = Field(min_length=1)
    model: str = Field(min_length=1)


class LedgerEntry(BaseModel):
    """One stored line: the decision (reason hashed) plus its chain links."""

    model_config = ConfigDict(extra="forbid")

    seq: int = Field(ge=1)
    prev_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    finding_id: str = Field(min_length=1)
    label: Label
    confidence: float = Field(ge=0.0, le=1.0)
    reason_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    model: str = Field(min_length=1)
    timestamp: str = Field(min_length=1)
    hash: str = Field(pattern=r"^[0-9a-f]{64}$")


def _canonical(payload: dict[str, Any]) -> str:
    """Deterministic JSON: sorted keys, no whitespace variance."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _entry_hash(payload: dict[str, Any]) -> str:
    """SHA-256 over the canonical entry without its own ``hash`` field."""
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def utc_timestamp(moment: datetime | None) -> str:
    """Render *moment* (or now) as an ISO-8601 UTC string with a ``Z`` suffix."""
    value = moment if moment is not None else datetime.now(UTC)
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise LedgerError(f"cannot read ledger {path}: {exc}") from exc


def _last_entry(lines: list[str], path: Path) -> LedgerEntry | None:
    if not lines:
        return None
    try:
        return LedgerEntry.model_validate_json(lines[-1])
    except ValidationError as exc:
        raise LedgerError(f"{path}: last ledger line is invalid: {exc}") from exc


def append(
    path: str | Path,
    decision: Decision,
    *,
    now: datetime | None = None,
) -> LedgerEntry:
    """Append *decision* to the ledger at *path*, continuing the hash chain.

    The file is created ``0600`` where the OS supports it. Returns the stored
    entry, including its sequence number and hash.
    """
    ledger_path = Path(path)
    last = _last_entry(_read_lines(ledger_path), ledger_path)

    seq = 1 if last is None else last.seq + 1
    prev_hash = GENESIS_HASH if last is None else last.hash
    payload: dict[str, Any] = {
        "seq": seq,
        "prev_hash": prev_hash,
        "finding_id": decision.finding_id,
        "label": decision.label.value,
        "confidence": decision.confidence,
        "reason_sha256": hashlib.sha256(decision.reason.encode("utf-8")).hexdigest(),
        "model": decision.model,
        "timestamp": utc_timestamp(now),
    }
    entry = LedgerEntry.model_validate({**payload, "hash": _entry_hash(payload)})

    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(ledger_path, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        handle.write(_canonical(entry.model_dump(mode="json")) + "\n")
    return entry


def verify(path: str | Path) -> int:
    """Verify the whole chain and return the number of entries.

    Raises:
        LedgerError: on the first broken link, with the line number and what
            went wrong (bad JSON, wrong sequence, broken ``prev_hash``, or a
            hash mismatch).
    """
    ledger_path = Path(path)
    if not ledger_path.exists():
        raise LedgerError(f"{ledger_path}: ledger file does not exist")

    lines = _read_lines(ledger_path)
    prev_hash = GENESIS_HASH
    for line_number, line in enumerate(lines, start=1):
        raw = _parse_line(line, line_number)
        stored_hash = raw.pop("hash", None)
        if not isinstance(stored_hash, str):
            raise LedgerError(f"line {line_number}: missing 'hash' field")
        try:
            entry = LedgerEntry.model_validate({**raw, "hash": stored_hash})
        except ValidationError as exc:
            raise LedgerError(f"line {line_number}: invalid ledger entry: {exc}") from exc

        if entry.seq != line_number:
            raise LedgerError(
                f"line {line_number}: expected seq {line_number}, found {entry.seq} "
                "(a line may be missing or reordered)"
            )
        if entry.prev_hash != prev_hash:
            raise LedgerError(
                f"line {line_number}: prev_hash does not match line {line_number - 1}"
            )
        computed = _entry_hash(raw)
        if computed != stored_hash:
            raise LedgerError(
                f"line {line_number}: hash mismatch "
                f"(stored {stored_hash[:12]}..., computed {computed[:12]}...)"
            )
        prev_hash = stored_hash
    return len(lines)


def _parse_line(line: str, line_number: int) -> dict[str, Any]:
    try:
        raw = json.loads(line)
    except json.JSONDecodeError as exc:
        raise LedgerError(f"line {line_number}: not valid JSON: {exc.msg}") from exc
    if not isinstance(raw, dict):
        raise LedgerError(f"line {line_number}: ledger entry must be a JSON object")
    return raw
