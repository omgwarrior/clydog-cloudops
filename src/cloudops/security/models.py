"""Strongly typed security domain models."""

from dataclasses import dataclass
from enum import StrEnum


class AdvisoryDisposition(StrEnum):
    """Detailed outcome of an advisory assessment."""

    PUBLISHED_FIX_MET = "published_fix_met"
    BELOW_PUBLISHED_FIX = "below_published_fix"
    ZERO_VERSION_ONLY = "zero_version_only"
    OVERLAPPING_FIX_RECORDS = "overlapping_fix_records"
    COMPARISON_FAILED = "comparison_failed"


class PackageStatus(StrEnum):
    """Package security reconciliation status."""

    PUBLISHED_FIXES_MET = "published_fixes_met"
    NO_ADVISORY_ENTRY = "no_advisory_entry"
    VIRTUAL_METAPACKAGE = "virtual_metapackage"
    REQUIRES_REVIEW = "requires_review"


@dataclass(frozen=True, slots=True)
class InstalledPackage:
    """An installed Alpine binary package."""

    name: str
    version: str
    origin: str | None
    architecture: str
    virtual: bool = False
    dependencies: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Advisory:
    """An upstream package security advisory."""

    origin: str
    repository: str
    identifier: str
    fixed_version: str

    @property
    def requires_review(self) -> bool:
        """Identify special or unresolved version entries."""
        return self.fixed_version == "0"


@dataclass(frozen=True, slots=True)
class AdvisoryAssessment:
    """Assessment of an individual security advisory."""

    advisory: Advisory
    comparison: str | None
    requires_review: bool
    disposition: AdvisoryDisposition


@dataclass(frozen=True, slots=True)
class PackageAssessment:
    """Security assessment of an installed package."""

    package: InstalledPackage
    status: PackageStatus
    advisories: tuple[AdvisoryAssessment, ...] = ()
