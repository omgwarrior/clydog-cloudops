"""Tests for upstream advisory reconciliation."""

from unittest.mock import Mock, call

import pytest

from cloudops.security.advisory_database import AdvisoryDatabase
from cloudops.security.advisory_reconciler import AdvisoryReconciler
from cloudops.security.models import (
    Advisory,
    AdvisoryDisposition,
    InstalledPackage,
    PackageStatus,
)
from cloudops.security.version_comparator import (
    VersionComparator,
    VersionComparisonError,
    VersionRelation,
)

PACKAGE = InstalledPackage(
    name="libexample",
    version="2.0-r1",
    origin="example",
    architecture="x86_64",
)


def make_advisory(
    fixed_version: str = "2.0-r0",
    identifier: str = "TEST-ADVISORY-1",
    origin: str = "example",
) -> Advisory:
    return Advisory(
        origin=origin,
        repository="main",
        identifier=identifier,
        fixed_version=fixed_version,
    )


@pytest.mark.parametrize(
    ("relation", "status", "review"),
    [
        (
            VersionRelation.GREATER,
            PackageStatus.PUBLISHED_FIXES_MET,
            False,
        ),
        (
            VersionRelation.EQUAL,
            PackageStatus.PUBLISHED_FIXES_MET,
            False,
        ),
        (
            VersionRelation.LESS,
            PackageStatus.REQUIRES_REVIEW,
            True,
        ),
    ],
)
def test_version_relationship(relation, status, review):
    comparator = Mock(spec=VersionComparator)
    comparator.compare.return_value = relation

    database = AdvisoryDatabase((make_advisory(),))

    result = AdvisoryReconciler(database, comparator).reconcile((PACKAGE,))[0]

    assert result.status is status
    assert result.package == PACKAGE
    assert result.advisories[0].comparison == relation.value
    assert result.advisories[0].requires_review is review

    expected_disposition = (
        AdvisoryDisposition.BELOW_PUBLISHED_FIX
        if review
        else AdvisoryDisposition.PUBLISHED_FIX_MET
    )

    assert result.advisories[0].disposition is expected_disposition

    comparator.compare.assert_called_once_with("2.0-r1", "2.0-r0")


def test_no_advisory_entry():
    comparator = Mock(spec=VersionComparator)

    database = AdvisoryDatabase((make_advisory(origin="libexample"),))

    result = AdvisoryReconciler(database, comparator).reconcile((PACKAGE,))[0]

    assert result.status is PackageStatus.NO_ADVISORY_ENTRY
    assert result.advisories == ()

    comparator.compare.assert_not_called()


def test_special_advisory():
    comparator = Mock(spec=VersionComparator)

    database = AdvisoryDatabase((make_advisory("0"),))

    result = AdvisoryReconciler(database, comparator).reconcile((PACKAGE,))[0]

    assert result.status is PackageStatus.REQUIRES_REVIEW
    assert result.advisories[0].comparison is None
    assert result.advisories[0].requires_review

    comparator.compare.assert_not_called()


@pytest.mark.parametrize(
    "error",
    [
        ValueError("Invalid version"),
        VersionComparisonError("Native comparison failed"),
    ],
)
def test_comparison_failure(error):
    comparator = Mock(spec=VersionComparator)
    comparator.compare.side_effect = error

    result = AdvisoryReconciler(
        AdvisoryDatabase((make_advisory(),)),
        comparator,
    ).reconcile((PACKAGE,))[0]

    assert result.status is PackageStatus.REQUIRES_REVIEW
    assert result.advisories[0].comparison is None
    assert result.advisories[0].requires_review


def test_multiple_advisories():
    comparator = Mock(spec=VersionComparator)

    comparator.compare.side_effect = [
        VersionRelation.GREATER,
        VersionRelation.LESS,
        VersionRelation.EQUAL,
    ]

    database = AdvisoryDatabase(
        (
            make_advisory("1.0-r0", "TEST-1"),
            make_advisory("3.0-r0", "TEST-2"),
            make_advisory("2.0-r1", "TEST-3"),
        )
    )

    result = AdvisoryReconciler(database, comparator).reconcile((PACKAGE,))[0]

    assert result.status is PackageStatus.REQUIRES_REVIEW
    assert len(result.advisories) == 3

    assert comparator.compare.call_args_list == [
        call("2.0-r1", "1.0-r0"),
        call("2.0-r1", "3.0-r0"),
        call("2.0-r1", "2.0-r1"),
    ]


def test_virtual_metapackage():
    comparator = Mock(spec=VersionComparator)

    package = InstalledPackage(
        name=".python-rundeps",
        version="1.0",
        origin=None,
        architecture="noarch",
        virtual=True,
        dependencies=("libexample",),
    )

    result = AdvisoryReconciler(
        AdvisoryDatabase(()),
        comparator,
    ).reconcile((package,))[0]

    assert result.status is PackageStatus.VIRTUAL_METAPACKAGE
    assert result.advisories == ()

    comparator.compare.assert_not_called()


def test_invalid_virtual_origin():
    package = InstalledPackage(
        name=".invalid",
        version="1.0",
        origin="example",
        architecture="noarch",
        virtual=True,
    )

    reconciler = AdvisoryReconciler(
        AdvisoryDatabase(()),
        Mock(spec=VersionComparator),
    )

    with pytest.raises(ValueError, match="virtual package origin"):
        reconciler.reconcile((package,))


def test_missing_origin():
    package = InstalledPackage(
        name="unknown",
        version="1.0-r0",
        origin=None,
        architecture="x86_64",
    )

    result = AdvisoryReconciler(
        AdvisoryDatabase(()),
        Mock(spec=VersionComparator),
    ).reconcile((package,))[0]

    assert result.status is PackageStatus.REQUIRES_REVIEW


@pytest.mark.parametrize(
    ("packages", "message"),
    [
        ((), "Empty package inventory"),
        ((PACKAGE, PACKAGE), "Duplicate installed packages"),
    ],
)
def test_invalid_inventory(packages, message):
    reconciler = AdvisoryReconciler(
        AdvisoryDatabase(()),
        Mock(spec=VersionComparator),
    )

    with pytest.raises(ValueError, match=message):
        reconciler.reconcile(packages)


@pytest.mark.parametrize("repository", ["main", "community"])
@pytest.mark.parametrize(
    "relation",
    [VersionRelation.GREATER, VersionRelation.LESS],
)
def test_overlapping_fix_records(repository, relation):
    comparator = Mock(spec=VersionComparator)
    comparator.compare.return_value = relation

    special = make_advisory("0")

    concrete = Advisory(
        origin="example",
        repository=repository,
        identifier=special.identifier,
        fixed_version="1.3.2-r0",
    )

    database = AdvisoryDatabase((special, concrete))

    result = AdvisoryReconciler(
        database,
        comparator,
    ).reconcile((PACKAGE,))[0]

    assert result.status is PackageStatus.REQUIRES_REVIEW
    assert len(result.advisories) == 2

    zero, versioned = result.advisories

    assert zero.disposition is AdvisoryDisposition.OVERLAPPING_FIX_RECORDS

    assert zero.requires_review
    assert zero.comparison is None

    expected = (
        AdvisoryDisposition.BELOW_PUBLISHED_FIX
        if relation is VersionRelation.LESS
        else AdvisoryDisposition.PUBLISHED_FIX_MET
    )

    assert versioned.disposition is expected

    comparator.compare.assert_called_once_with(
        PACKAGE.version,
        concrete.fixed_version,
    )


def test_zero_version_with_unrelated_advisories():
    comparator = Mock(spec=VersionComparator)
    comparator.compare.return_value = VersionRelation.GREATER

    database = AdvisoryDatabase(
        (
            make_advisory("0"),
            make_advisory("1.0-r0", "TEST-OTHER"),
            make_advisory("1.0-r0", origin="other"),
        )
    )

    result = AdvisoryReconciler(
        database,
        comparator,
    ).reconcile((PACKAGE,))[0]

    assert result.status is PackageStatus.REQUIRES_REVIEW

    assert result.advisories[0].disposition is AdvisoryDisposition.ZERO_VERSION_ONLY

    assert result.advisories[0].requires_review


@pytest.mark.parametrize(
    "error",
    [
        ValueError("Malformed version"),
        VersionComparisonError("Comparison failed"),
    ],
)
def test_comparison_failure_disposition(error):
    comparator = Mock(spec=VersionComparator)
    comparator.compare.side_effect = error

    result = AdvisoryReconciler(
        AdvisoryDatabase((make_advisory(),)),
        comparator,
    ).reconcile((PACKAGE,))[0]

    assert result.status is PackageStatus.REQUIRES_REVIEW

    assert result.advisories[0].disposition is AdvisoryDisposition.COMPARISON_FAILED

    assert result.advisories[0].requires_review
