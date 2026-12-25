"""Safe JSON/YAML snapshot ingestion provider (default operational mode)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from app.engine.normalizer import SnapshotValidationError, normalize_snapshot
from app.providers.base import CloudProviderAdapter, ProviderCapability
from app.schemas.resource import NormalizedResource

ALLOWED_EXTENSIONS = {".json", ".yaml", ".yml"}


def parse_snapshot_bytes(
    content: bytes,
    filename: str,
    *,
    max_size_bytes: int = 5 * 1024 * 1024,
) -> Any:
    """Safely parse untrusted JSON or YAML snapshot bytes without executing code."""
    if not filename:
        raise SnapshotValidationError("Filename is required.")
    suffix = Path(filename).suffix.lower()
    if suffix not in ALLOWED_EXTENSIONS:
        raise SnapshotValidationError(
            f"Unsupported file type '{suffix or 'unknown'}'. Upload a .json, .yaml, or .yml file."
        )
    if len(content) == 0:
        raise SnapshotValidationError("Uploaded file is empty.")
    if len(content) > max_size_bytes:
        max_mb = max_size_bytes / (1024 * 1024)
        raise SnapshotValidationError(
            f"Uploaded file exceeds the maximum allowed size of {max_mb:.0f} MB."
        )

    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SnapshotValidationError("Snapshot file must be valid UTF-8 text.") from exc

    if suffix == ".json":
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise SnapshotValidationError(
                f"Malformed JSON syntax at line {exc.lineno}, column {exc.colno}."
            ) from exc

    try:
        # safe_load prevents arbitrary Python object deserialization / code execution.
        parsed = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise SnapshotValidationError("Malformed YAML syntax in uploaded snapshot.") from exc

    if parsed is None:
        raise SnapshotValidationError("YAML snapshot contains no data.")
    return parsed


class SnapshotProviderAdapter(CloudProviderAdapter):
    """Default adapter that validates and normalizes uploaded snapshots."""

    def __init__(
        self,
        raw_payload: Any | None = None,
        *,
        selected_provider: str | None = None,
        max_resources: int = 1000,
        source_type: str = "upload",
    ) -> None:
        self._raw_payload = raw_payload
        self._selected_provider = selected_provider
        self._max_resources = max_resources
        self._source_type = source_type

    def capability(self) -> ProviderCapability:
        return ProviderCapability(
            provider="snapshot",
            display_name="Snapshot Upload (JSON / YAML)",
            mode="snapshot",
            configured=True,
            available=True,
            read_only=True,
            status_label="Available",
            required_permissions=("No cloud credentials required",),
            notes=(
                "Reliable default mode. Upload AWS, Azure, GCP, or normalized JSON/YAML "
                "snapshots safely offline without granting live cloud access."
            ),
        )

    def collect_resources(self) -> list[NormalizedResource]:
        if self._raw_payload is None:
            return []
        _, _, resources, _ = normalize_snapshot(
            self._raw_payload,
            selected_provider=self._selected_provider,
            max_resources=self._max_resources,
            default_source=self._source_type,
        )
        return resources
