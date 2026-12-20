"""Regression tests for advisory evidence serialization."""

from dataclasses import asdict, dataclass

import pytest

from cloudops.security.evidence_serialization import normalize_evidence


@dataclass(frozen=True)
class PackageEvidence:
    """Representative nested package evidence."""

    advisories: tuple[dict[str, object], ...]


def test_normalize_dataclass_advisories() -> None:
    evidence = {
        "packages": [
            asdict(
                PackageEvidence(
                    advisories=(
                        {
                            "requires_review": True,
                            "disposition": "zero_version_only",
                        },
                    ),
                )
            )
        ],
        "production_release_authorized": False,
    }

    normalized = normalize_evidence(evidence)

    advisories = normalized["packages"][0]["advisories"]

    assert isinstance(advisories, list)
    assert advisories[0]["requires_review"] is True
    assert advisories[0]["disposition"] == "zero_version_only"
    assert normalized["production_release_authorized"] is False

    assert isinstance(
        evidence["packages"][0]["advisories"],
        tuple,
    )


@pytest.mark.parametrize("invalid", [None, [], "invalid", 123])
def test_invalid_evidence(invalid: object) -> None:
    with pytest.raises(ValueError, match="Invalid evidence report"):
        normalize_evidence(invalid)


def test_nonfinite_evidence() -> None:
    with pytest.raises(ValueError):
        normalize_evidence({"value": float("nan")})
