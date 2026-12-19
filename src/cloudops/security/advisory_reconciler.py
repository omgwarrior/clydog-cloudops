"""Reconcile installed packages with upstream security advisories."""

from cloudops.security.advisory_database import AdvisoryDatabase
from cloudops.security.models import (
    Advisory,
    AdvisoryAssessment,
    AdvisoryDisposition,
    InstalledPackage,
    PackageAssessment,
    PackageStatus,
)
from cloudops.security.version_comparator import (
    VersionComparator,
    VersionComparisonError,
    VersionRelation,
)


class AdvisoryReconciler:
    """Evaluate installed packages against published security fixes."""

    def __init__(
        self,
        database: AdvisoryDatabase,
        comparator: VersionComparator,
    ) -> None:
        self._database = database
        self._comparator = comparator

    def reconcile(
        self,
        packages: tuple[InstalledPackage, ...],
    ) -> tuple[PackageAssessment, ...]:
        """Assess every package in a validated inventory."""

        if not packages:
            raise ValueError("Empty package inventory")

        names = {package.name for package in packages}

        if len(names) != len(packages):
            raise ValueError("Duplicate installed packages")

        return tuple(self._assess_package(package) for package in packages)

    def _assess_package(
        self,
        package: InstalledPackage,
    ) -> PackageAssessment:
        if package.virtual:
            if package.origin is not None:
                raise ValueError("Invalid virtual package origin")

            return PackageAssessment(
                package=package,
                status=PackageStatus.VIRTUAL_METAPACKAGE,
            )

        if package.origin is None:
            return PackageAssessment(
                package=package,
                status=PackageStatus.REQUIRES_REVIEW,
            )

        advisories = self._database.for_origin(package.origin)

        if not advisories:
            return PackageAssessment(
                package=package,
                status=PackageStatus.NO_ADVISORY_ENTRY,
            )

        assessments = tuple(
            self._assess_advisory(package, advisory) for advisory in advisories
        )

        status = (
            PackageStatus.REQUIRES_REVIEW
            if any(item.requires_review for item in assessments)
            else PackageStatus.PUBLISHED_FIXES_MET
        )

        return PackageAssessment(
            package=package,
            status=status,
            advisories=assessments,
        )

    def _assess_advisory(
        self,
        package: InstalledPackage,
        advisory: Advisory,
    ) -> AdvisoryAssessment:
        if advisory.requires_review:
            overlapping = any(
                entry.identifier == advisory.identifier and not entry.requires_review
                for entry in self._database.for_origin(advisory.origin)
            )

            disposition = (
                AdvisoryDisposition.OVERLAPPING_FIX_RECORDS
                if overlapping
                else AdvisoryDisposition.ZERO_VERSION_ONLY
            )

            return AdvisoryAssessment(
                advisory=advisory,
                comparison=None,
                requires_review=True,
                disposition=disposition,
            )

        try:
            relation = self._comparator.compare(
                package.version,
                advisory.fixed_version,
            )
        except (ValueError, VersionComparisonError):
            return AdvisoryAssessment(
                advisory=advisory,
                comparison=None,
                requires_review=True,
                disposition=AdvisoryDisposition.COMPARISON_FAILED,
            )

        requires_review = relation is VersionRelation.LESS

        disposition = (
            AdvisoryDisposition.BELOW_PUBLISHED_FIX
            if requires_review
            else AdvisoryDisposition.PUBLISHED_FIX_MET
        )

        return AdvisoryAssessment(
            advisory=advisory,
            comparison=relation.value,
            requires_review=requires_review,
            disposition=disposition,
        )
