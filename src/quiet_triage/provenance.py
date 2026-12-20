"""Provenance manifests: no model may run without a vetted record.

AGENTS.md rule 5 requires a manifest with the model name, version, SHA-256
(for local files), license, source URL, and the date it was vetted. Anything
less is refused rather than guessed.
"""

from __future__ import annotations

import hashlib
import json
import re
import warnings
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_CHUNK_SIZE = 1024 * 1024


class ProvenanceError(ValueError):
    """Raised when a manifest is missing, invalid, or does not match a model file."""


class Manifest(BaseModel):
    """A vetted model provenance record (SPEC §5)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    model_name: str = Field(min_length=1)
    version: str = Field(min_length=1)
    source_url: str = Field(min_length=1)
    license: str = Field(min_length=1)
    file_sha256: str | None = None
    vetted_on: date
    vetted_by: str = Field(min_length=1)
    notes: str = ""

    @field_validator("source_url")
    @classmethod
    def _source_url_must_be_http(cls, value: str) -> str:
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("source_url must be an http(s) URL")
        return value

    @field_validator("file_sha256")
    @classmethod
    def _sha256_format(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.lower()
        if _SHA256_RE.fullmatch(normalized) is None:
            raise ValueError("file_sha256 must be a 64-character hex SHA-256 digest")
        return normalized


def sha256_file(path: str | Path) -> str:
    """Return the hex SHA-256 digest of *path*."""
    digest = hashlib.sha256()
    try:
        with Path(path).open("rb") as handle:
            for chunk in iter(lambda: handle.read(_CHUNK_SIZE), b""):
                digest.update(chunk)
    except OSError as exc:
        raise ProvenanceError(f"cannot read model file {path}: {exc}") from exc
    return digest.hexdigest()


def load_manifest(path: str | Path, model_path: str | Path | None = None) -> Manifest:
    """Load and validate one manifest.

    Args:
        path: Manifest JSON file.
        model_path: Optional local model file. When the manifest declares
            ``file_sha256``, the file must hash to exactly that value.

    Raises:
        ProvenanceError: if the file is unreadable, invalid, missing a required
            field, or does not match *model_path*.
    """
    manifest_path = Path(path)
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise ProvenanceError(f"cannot read manifest {manifest_path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ProvenanceError(
            f"{manifest_path} is not valid JSON: {exc.msg} (line {exc.lineno})"
        ) from exc

    try:
        manifest = Manifest.model_validate(raw)
    except ValidationError as exc:
        missing = sorted(
            {
                str(error["loc"][0]) if error["loc"] else "<root>"
                for error in exc.errors()
                if error["type"] == "missing"
            }
        )
        if missing:
            raise ProvenanceError(
                f"{manifest_path}: manifest is missing required field(s): {', '.join(missing)}"
            ) from exc
        raise ProvenanceError(f"{manifest_path}: invalid manifest: {exc}") from exc

    if model_path is not None and manifest.file_sha256 is not None:
        actual = sha256_file(model_path)
        if actual != manifest.file_sha256:
            raise ProvenanceError(
                f"{manifest_path}: model file hash mismatch for {model_path}: "
                f"manifest says {manifest.file_sha256}, file is {actual}"
            )
    return manifest


def list_manifests(directory: str | Path) -> list[Manifest]:
    """Return every valid manifest in *directory*, sorted by file name.

    Invalid manifests are skipped with a warning: a caller must never receive
    a half-vetted model by accident.
    """
    base = Path(directory)
    if not base.is_dir():
        raise ProvenanceError(f"manifest directory {base} does not exist")

    manifests: list[Manifest] = []
    for path in sorted(base.glob("*.json")):
        try:
            manifests.append(load_manifest(path))
        except ProvenanceError as exc:
            warnings.warn(f"skipping invalid manifest: {exc}", UserWarning, stacklevel=2)
    return manifests
