"""Tests for the hash-chained decision ledger."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from datetime import UTC, datetime
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from quiet_triage.ledger import (
    GENESIS_HASH,
    Decision,
    LedgerEntry,
    LedgerError,
    append,
    verify,
)
from quiet_triage.schemas import Label

FIXED_NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


def _decision(index: int, reason: str = "because the evidence matches") -> Decision:
    return Decision(
        finding_id=f"finding-{index}",
        label=Label.REAL_ISSUE,
        confidence=0.8,
        reason=f"{reason} ({index})",
        model="test-model@1.0",
    )


def _append_many(path: Path, count: int) -> list[LedgerEntry]:
    return [append(path, _decision(i), now=FIXED_NOW) for i in range(1, count + 1)]


def _lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def _rewrite_line(path: Path, index: int, **updates: Any) -> None:
    lines = _lines(path)
    data = json.loads(lines[index])
    data.update(updates)
    lines[index] = json.dumps(data)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# --- Chain basics ----------------------------------------------------------


def test_first_entry_starts_the_chain(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    entry = append(path, _decision(1), now=FIXED_NOW)
    assert entry.seq == 1
    assert entry.prev_hash == GENESIS_HASH
    assert len(entry.hash) == 64


def test_ten_entries_verify(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    entries = _append_many(path, 10)
    assert verify(path) == 10
    for previous, current in pairwise(entries):
        assert current.prev_hash == previous.hash
        assert current.seq == previous.seq + 1


def test_ledger_lines_are_canonical_json(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    _append_many(path, 1)
    line = _lines(path)[0]
    canonical = json.dumps(
        json.loads(line), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    assert line == canonical


def test_hash_is_deterministic(tmp_path: Path) -> None:
    first = append(tmp_path / "a.jsonl", _decision(1), now=FIXED_NOW)
    second = append(tmp_path / "b.jsonl", _decision(1), now=FIXED_NOW)
    assert first.hash == second.hash


def test_reappending_after_verification_continues_chain(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    entries = _append_many(path, 2)
    assert verify(path) == 2
    third = append(path, _decision(3), now=FIXED_NOW)
    assert third.seq == 3
    assert third.prev_hash == entries[-1].hash
    assert verify(path) == 3


# --- Tamper detection ------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("label", "likely_false_positive"),
        ("confidence", 0.1),
        ("finding_id", "tampered"),
        ("model", "evil-model@1"),
        ("reason_sha256", "f" * 64),
        ("timestamp", "2020-01-01T00:00:00Z"),
        ("prev_hash", "a" * 64),
        ("seq", 99),
        ("hash", "b" * 64),
    ],
)
def test_editing_any_field_breaks_verification(tmp_path: Path, field: str, value: Any) -> None:
    path = tmp_path / "ledger.jsonl"
    _append_many(path, 3)
    _rewrite_line(path, 1, **{field: value})
    with pytest.raises(LedgerError, match="line 2"):
        verify(path)


def test_deleting_a_middle_line_breaks_linkage(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    _append_many(path, 4)
    lines = _lines(path)
    del lines[1]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(LedgerError, match="line 2"):
        verify(path)


def test_reordering_lines_breaks_linkage(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    _append_many(path, 3)
    lines = _lines(path)
    lines[1], lines[2] = lines[2], lines[1]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(LedgerError, match="line 2"):
        verify(path)


def test_invalid_json_line_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    _append_many(path, 2)
    with path.open("a", encoding="utf-8") as handle:
        handle.write("this is not json\n")
    with pytest.raises(LedgerError, match="line 3: not valid JSON"):
        verify(path)


def test_unknown_field_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    _append_many(path, 2)
    _rewrite_line(path, 1, unexpected="value")
    with pytest.raises(LedgerError, match="line 2: invalid ledger entry"):
        verify(path)


# --- File handling ---------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions only")
def test_ledger_file_is_private(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    append(path, _decision(1), now=FIXED_NOW)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_missing_file_cannot_be_verified(tmp_path: Path) -> None:
    with pytest.raises(LedgerError, match="does not exist"):
        verify(tmp_path / "missing.jsonl")


def test_empty_ledger_verifies(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    path.write_text("", encoding="utf-8")
    assert verify(path) == 0


def test_malformed_last_line_refuses_append(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    path.write_text("{broken\n", encoding="utf-8")
    with pytest.raises(LedgerError, match="last ledger line is invalid"):
        append(path, _decision(1))


def test_parent_directories_are_created(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "dir" / "ledger.jsonl"
    append(path, _decision(1), now=FIXED_NOW)
    assert verify(path) == 1


# --- What is stored --------------------------------------------------------


def test_reason_is_hashed_not_stored(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    reason = "the password is hunter2-do-not-store-me"
    entry = append(
        path,
        Decision(
            finding_id="f-1",
            label=Label.NEEDS_HUMAN,
            confidence=0.4,
            reason=reason,
            model="test-model@1.0",
        ),
        now=FIXED_NOW,
    )
    stored = path.read_text(encoding="utf-8")
    assert "hunter2-do-not-store-me" not in stored
    assert entry.reason_sha256 == hashlib.sha256(reason.encode()).hexdigest()


@pytest.mark.parametrize(
    "override",
    [
        {"label": "totally_safe"},
        {"confidence": 1.5},
        {"confidence": -0.1},
        {"reason": ""},
        {"finding_id": ""},
        {"model": ""},
    ],
)
def test_decision_rejects_invalid_values(override: dict[str, Any]) -> None:
    valid = {
        "finding_id": "f-1",
        "label": "real_issue",
        "confidence": 0.8,
        "reason": "because",
        "model": "m@1",
    }
    with pytest.raises(ValidationError):
        Decision.model_validate({**valid, **override})
