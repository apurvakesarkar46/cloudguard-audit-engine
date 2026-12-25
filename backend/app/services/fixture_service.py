"""Catalogue of bundled, safe synthetic demo snapshot fixtures."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from app.schemas.audit import FixtureInfoResponse


@dataclass(frozen=True)
class FixtureSpec:
    fixture_id: str
    filename: str
    provider: str
    title: str
    description: str


FIXTURE_SPECS: dict[str, FixtureSpec] = {
    "aws-vulnerable": FixtureSpec(
        fixture_id="aws-vulnerable",
        filename="aws_sample.json",
        provider="aws",
        title="AWS Sample Snapshot (Misconfigured)",
        description="Synthetic AWS snapshot exercising storage, IAM, network, RDS, EC2, logging, and missing-field rules.",
    ),
    "aws-hardened-v2": FixtureSpec(
        fixture_id="aws-hardened-v2",
        filename="aws_hardened_v2.yaml",
        provider="aws",
        title="AWS Hardened v2 Snapshot (YAML)",
        description="Partially remediated YAML snapshot designed to compare against aws_sample.json (shows resolved, unchanged, and new findings).",
    ),
    "azure-sample": FixtureSpec(
        fixture_id="azure-sample",
        filename="azure_sample.json",
        provider="azure",
        title="Azure Sample Snapshot",
        description="Synthetic Azure Blob, NSG, Azure SQL, Service Principal, and Monitor snapshot.",
    ),
    "gcp-sample": FixtureSpec(
        fixture_id="gcp-sample",
        filename="gcp_sample.json",
        provider="gcp",
        title="GCP Sample Snapshot",
        description="Synthetic GCS, Firewall, GCE, and Audit Log snapshot.",
    ),
    "clean-baseline": FixtureSpec(
        fixture_id="clean-baseline",
        filename="clean_sample.json",
        provider="aws",
        title="Clean Hardened Baseline",
        description="Baseline configuration expected to produce zero findings.",
    ),
}


def _resolve_fixture_path(sample_data_dir: str, filename: str) -> Path:
    base = Path(sample_data_dir).resolve()
    target = (base / filename).resolve()
    if base not in target.parents:
        raise ValueError("Invalid fixture path.")
    return target


def list_fixtures(sample_data_dir: str) -> list[FixtureInfoResponse]:
    items: list[FixtureInfoResponse] = []
    for spec in FIXTURE_SPECS.values():
        path = _resolve_fixture_path(sample_data_dir, spec.filename)
        if not path.is_file():
            continue
        raw = path.read_bytes()
        data = json.loads(raw) if path.suffix == ".json" else yaml.safe_load(raw)
        count = len(data.get("resources", [])) if isinstance(data, dict) else 0
        items.append(
            FixtureInfoResponse(
                fixture_id=spec.fixture_id,
                filename=spec.filename,
                provider=spec.provider,
                title=spec.title,
                description=spec.description,
                resource_count=count,
            )
        )
    return items


def load_fixture_bytes(sample_data_dir: str, fixture_id: str) -> tuple[FixtureSpec, bytes]:
    spec = FIXTURE_SPECS.get(fixture_id)
    if spec is None:
        raise FileNotFoundError(f"Unknown demo fixture '{fixture_id}'.")
    path = _resolve_fixture_path(sample_data_dir, spec.filename)
    if not path.is_file():
        raise FileNotFoundError(f"Demo fixture file '{spec.filename}' is missing on disk.")
    return spec, path.read_bytes()


def preview_fixture_json(sample_data_dir: str, fixture_id: str) -> tuple[str, Any]:
    spec, raw = load_fixture_bytes(sample_data_dir, fixture_id)
    return spec.filename, raw
