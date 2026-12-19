"""Canonical JSON security evidence serialization."""

import json
from typing import Any


def normalize_evidence(report: object) -> dict[str, Any]:
    """Normalize generated evidence to its JSON representation."""
    normalized = json.loads(json.dumps(report, allow_nan=False))

    if not isinstance(normalized, dict):
        raise ValueError("Invalid evidence report")

    return normalized
