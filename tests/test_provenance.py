"""Tests for provenance manifest loading and validation."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from quiet_triage.provenance import (
    Manifest,
    ProvenanceError,
    list_manifests,
    load_manifest,
    sha256_file,
)

EXAMPLE = Path(__file__).parents[1] / "manifests" / "example.json"

VALID: dict[str, Any] = {
    "model_name": "test-local-3b",
    "version": "0.1",
    "source_url": "https://example.invalid/models/test-local-3b",
    "license": "Apache-2.0",
    "vetted_on": "2026-12-01",
    "vetted_by": "test maintainers",
}


def _write_manifest(path: Path, data: dict[str, Any]) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_example_manifest_is_valid() -> None:
    manifest = load_manifest(EXAMPLE)
    assert isinstance(manifest, Manifest)
    assert manifest.model_name == "example-local-7b"
    assert manifest.license == "Apache-2.0"
    assert manifest.file_sha256 == "0" * 64


@pytest.mark.parametrize("field", ["license", "vetted_on", "source_url"])
def test_missing_required_field_is_refused(tmp_path: Path, field: str) -> None:
    data = dict(VALID)
    del data[field]
    path = _write_manifest(tmp_path / "manifest.json", data)
    with pytest.raises(ProvenanceError, match=field):
        load_manifest(path)


def test_hash_mismatch_is_refused(tmp_path: Path) -> None:
    model = tmp_path / "model.gguf"
    model.write_bytes(b"not really weights")
    path = _write_manifest(tmp_path / "manifest.json", {**VALID, "file_sha256": "0" * 64})
    with pytest.raises(ProvenanceError, match="hash mismatch"):
        load_manifest(path, model_path=model)


def test_matching_hash_is_accepted(tmp_path: Path) -> None:
    model = tmp_path / "model.gguf"
    model.write_bytes(b"not really weights")
    digest = hashlib.sha256(b"not really weights").hexdigest()
    path = _write_manifest(tmp_path / "manifest.json", {**VALID, "file_sha256": digest})
    manifest = load_manifest(path, model_path=model)
    assert manifest.file_sha256 == digest


def test_sha256_file_matches_hashlib(tmp_path: Path) -> None:
    model = tmp_path / "model.bin"
    model.write_bytes(b"payload")
    assert sha256_file(model) == hashlib.sha256(b"payload").hexdigest()


def test_malformed_hash_is_rejected(tmp_path: Path) -> None:
    path = _write_manifest(tmp_path / "manifest.json", {**VALID, "file_sha256": "not-a-hash"})
    with pytest.raises(ProvenanceError, match="file_sha256"):
        load_manifest(path)


def test_non_http_source_url_is_rejected(tmp_path: Path) -> None:
    path = _write_manifest(
        tmp_path / "manifest.json", {**VALID, "source_url": "file:///etc/passwd"}
    )
    with pytest.raises(ProvenanceError, match="source_url"):
        load_manifest(path)


def test_unknown_field_is_rejected(tmp_path: Path) -> None:
    path = _write_manifest(tmp_path / "manifest.json", {**VALID, "trust_me": True})
    with pytest.raises(ProvenanceError, match="invalid manifest"):
        load_manifest(path)


def test_invalid_json_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "manifest.json"
    path.write_text("{broken", encoding="utf-8")
    with pytest.raises(ProvenanceError, match="not valid JSON"):
        load_manifest(path)


def test_list_manifests_returns_only_valid_ones(tmp_path: Path) -> None:
    _write_manifest(tmp_path / "good.json", VALID)
    _write_manifest(tmp_path / "also-good.json", {**VALID, "model_name": "other-3b"})
    _write_manifest(tmp_path / "bad.json", {"model_name": "incomplete"})
    with pytest.warns(UserWarning, match="skipping invalid manifest"):
        manifests = list_manifests(tmp_path)
    assert sorted(manifest.model_name for manifest in manifests) == ["other-3b", "test-local-3b"]


def test_list_manifests_requires_a_directory(tmp_path: Path) -> None:
    with pytest.raises(ProvenanceError, match="does not exist"):
        list_manifests(tmp_path / "missing")
