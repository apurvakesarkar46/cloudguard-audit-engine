"""Deterministic severity model definitions and helper utilities."""

from __future__ import annotations

from enum import Enum


class Severity(str, Enum):
    """Standardized finding severity levels (highest to lowest)."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_ORDER: dict[str, int] = {
    Severity.CRITICAL.value: 0,
    Severity.HIGH.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.LOW.value: 3,
    Severity.INFO.value: 4,
}

SEVERITY_DESCRIPTIONS: dict[str, str] = {
    "CRITICAL": (
        "Direct exposure or unrestricted control that could enable immediate unauthorized "
        "data modification, destruction, or full account compromise."
    ),
    "HIGH": (
        "Significant misconfiguration exposing sensitive resources, management planes, "
        "or privileged identities to high likelihood of abuse."
    ),
    "MEDIUM": (
        "Weakness in defense-in-depth controls (encryption, credential hygiene, or "
        "network placement) that increases blast radius or impact."
    ),
    "LOW": (
        "Operational or visibility gap (such as missing access logs or stale unused roles) "
        "that weakens detection or least-privilege posture."
    ),
    "INFO": (
        "Informational observation representing a broad policy allowance that warrants "
        "periodic review based on workload requirements."
    ),
}


def empty_severity_counts() -> dict[str, int]:
    """Return zeroed severity counters in canonical order."""
    return {level.value: 0 for level in Severity}
