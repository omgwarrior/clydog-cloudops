"""Tests for conservative advisory release policy."""

import pytest

from cloudops.security.advisory_policy import AdvisoryPolicy

IMAGE_ID = "sha256:" + "a" * 64


def make_report(status, advisories, *, virtual=False):
    return {
        "schema_version": 1,
        "scope": "alpine_os_packages_only",
        "production_release_authorized": False,
        "image": {
            "configuration_digest": IMAGE_ID,
        },
        "packages": [
            {
                "package": {
                    "name": "example",
                    "origin": None if virtual else "example",
                    "virtual": virtual,
                },
                "status": status,
                "advisories": advisories,
            }
        ],
        "summary": {
            "package_statuses": {status: 1},
            "installed_packages": 1,
            "assessed_packages": 1,
        },
    }


@pytest.mark.parametrize(
    ("status", "advisories", "expected"),
    [
        (
            "published_fixes_met",
            [
                {
                    "requires_review": False,
                    "disposition": "published_fix_met",
                }
            ],
            True,
        ),
        (
            "requires_review",
            [
                {
                    "requires_review": True,
                    "disposition": "overlapping_fix_records",
                }
            ],
            False,
        ),
        ("no_advisory_entry", [], False),
    ],
)
def test_policy_decision(status, advisories, expected):
    decision = AdvisoryPolicy.evaluate(
        make_report(status, advisories),
        expected_image_id=IMAGE_ID,
        expected_package_count=1,
    )

    assert decision.advisory_policy_passed is expected
    assert decision.production_release_authorized is False


def test_virtual_only_inventory():
    decision = AdvisoryPolicy.evaluate(
        make_report("virtual_metapackage", [], virtual=True),
        expected_image_id=IMAGE_ID,
        expected_package_count=1,
    )

    assert not decision.advisory_policy_passed


def test_image_identity_mismatch():
    report = make_report("no_advisory_entry", [])

    with pytest.raises(ValueError, match="identity"):
        AdvisoryPolicy.evaluate(
            report,
            expected_image_id="sha256:" + "b" * 64,
            expected_package_count=1,
        )


def test_tampered_summary():
    report = make_report("no_advisory_entry", [])
    report["summary"]["assessed_packages"] = 99

    with pytest.raises(ValueError, match="summary"):
        AdvisoryPolicy.evaluate(
            report,
            expected_image_id=IMAGE_ID,
            expected_package_count=1,
        )


def test_inconsistent_advisory():
    report = make_report(
        "published_fixes_met",
        [
            {
                "requires_review": False,
                "disposition": "comparison_failed",
            }
        ],
    )

    with pytest.raises(ValueError, match="outcome"):
        AdvisoryPolicy.evaluate(
            report,
            expected_image_id=IMAGE_ID,
            expected_package_count=1,
        )


def test_inconsistent_package_status():
    report = make_report("published_fixes_met", [])

    with pytest.raises(ValueError, match="package status"):
        AdvisoryPolicy.evaluate(
            report,
            expected_image_id=IMAGE_ID,
            expected_package_count=1,
        )


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("schema_version",), 2),
        (("scope",), "invalid"),
        (("production_release_authorized",), True),
        (("image",), None),
        (("packages",), None),
        (("packages",), []),
        (("packages",), [{}, {}]),
        (("packages", 0), None),
        (("packages", 0, "package"), None),
        (("packages", 0, "package", "name"), ""),
        (("packages", 0, "package", "name"), 123),
        (("packages", 0, "advisories"), None),
        (("packages", 0, "advisories"), [None]),
        (("packages", 0, "advisories"), [{"requires_review": "false"}]),
        (
            ("packages", 0, "advisories"),
            [{"requires_review": True, "disposition": "invalid"}],
        ),
        (("packages", 0, "package", "virtual"), True),
        (("summary",), None),
        (("summary", "package_statuses"), {}),
        (("summary", "installed_packages"), 0),
    ],
)
def test_enforcement_malformed(path, value):
    report = make_report("no_advisory_entry", [])
    target = report

    for key in path[:-1]:
        target = target[key]

    target[path[-1]] = value

    with pytest.raises(ValueError):
        AdvisoryPolicy.evaluate(
            report,
            expected_image_id=IMAGE_ID,
            expected_package_count=1,
        )


def test_enforcement_invalid_root():
    with pytest.raises(ValueError):
        AdvisoryPolicy.evaluate(
            None,
            expected_image_id=IMAGE_ID,
            expected_package_count=1,
        )


def test_enforcement_duplicate_packages():
    report = make_report("no_advisory_entry", [])
    report["packages"].append(report["packages"][0])

    with pytest.raises(ValueError):
        AdvisoryPolicy.evaluate(
            report,
            expected_image_id=IMAGE_ID,
            expected_package_count=2,
        )


def test_enforcement_invalid_virtual_advisory():
    report = make_report(
        "virtual_metapackage",
        [{"requires_review": False, "disposition": "published_fix_met"}],
        virtual=True,
    )

    with pytest.raises(ValueError):
        AdvisoryPolicy.evaluate(
            report,
            expected_image_id=IMAGE_ID,
            expected_package_count=1,
        )


def test_enforcement_missing_origin():
    report = make_report("requires_review", [])
    report["packages"][0]["package"]["origin"] = None

    decision = AdvisoryPolicy.evaluate(
        report,
        expected_image_id=IMAGE_ID,
        expected_package_count=1,
    )

    assert not decision.advisory_policy_passed
    assert not decision.production_release_authorized
