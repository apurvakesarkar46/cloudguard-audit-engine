"""Unit tests for snapshot parsing, validation, normalization, and provider adapters."""

from __future__ import annotations

import pytest

from app.engine.normalizer import SnapshotValidationError, normalize_snapshot
from app.providers.aws_readonly import AwsReadOnlyAdapter
from app.providers.azure_readonly import AzureReadOnlyAdapter
from app.providers.base import ProviderUnavailableError
from app.providers.gcp_readonly import GcpReadOnlyAdapter
from app.providers.snapshot import parse_snapshot_bytes


def test_parse_valid_json_and_yaml():
    js = b'{"provider":"aws","resources":[{"resource_id":"b1","resource_type":"s3_bucket","name":"b1","configuration":{}}]}'
    assert parse_snapshot_bytes(js, "snap.json")["provider"] == "aws"

    ym = b"provider: gcp\nresources:\n  - resource_id: g1\n    resource_type: gcs_bucket\n    name: g1\n"
    assert parse_snapshot_bytes(ym, "snap.yaml")["provider"] == "gcp"


def test_parse_rejects_invalid_extension_syntax_empty_and_oversized():
    with pytest.raises(SnapshotValidationError, match="Unsupported file type"):
        parse_snapshot_bytes(b"{}", "evil.exe")
    with pytest.raises(SnapshotValidationError, match="empty"):
        parse_snapshot_bytes(b"", "empty.json")
    with pytest.raises(SnapshotValidationError, match="maximum allowed size"):
        parse_snapshot_bytes(b"{" + b"a" * 200 + b"}", "big.json", max_size_bytes=50)
    with pytest.raises(SnapshotValidationError, match="Malformed JSON"):
        parse_snapshot_bytes(b"{bad json", "bad.json")
    with pytest.raises(SnapshotValidationError, match="Malformed YAML"):
        parse_snapshot_bytes(b"a: [unclosed", "bad.yml")


def test_normalize_validation_and_limits():
    with pytest.raises(SnapshotValidationError, match="resources"):
        normalize_snapshot({"provider": "aws"})
    with pytest.raises(SnapshotValidationError, match="no resources"):
        normalize_snapshot({"provider": "aws", "resources": []})
    with pytest.raises(SnapshotValidationError, match="maximum allowed resource count"):
        normalize_snapshot(
            {
                "provider": "aws",
                "resources": [
                    {"resource_id": f"r{i}", "resource_type": "storage_bucket", "name": f"r{i}"}
                    for i in range(5)
                ],
            },
            max_resources=2,
        )


def test_yaml_safe_load_blocks_python_object_execution():
    payload = b"!!python/object/apply:os.system ['echo pwned']"
    with pytest.raises(SnapshotValidationError):
        parse_snapshot_bytes(payload, "exploit.yaml")


def test_live_provider_adapters_are_read_only_and_truthfully_unavailable():
    for adapter in (
        AwsReadOnlyAdapter(enabled=False),
        AzureReadOnlyAdapter(enabled=False),
        GcpReadOnlyAdapter(enabled=False),
    ):
        cap = adapter.capability()
        assert cap.read_only is True
        assert cap.available is False
        assert cap.configured is False
        with pytest.raises(ProviderUnavailableError):
            adapter.collect_resources()
