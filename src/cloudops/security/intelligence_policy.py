"""Fail-closed vulnerability intelligence policy."""

from dataclasses import dataclass
from typing import Any

from cloudops.security.advisory_policy import AdvisoryPolicy


@dataclass(frozen=True, slots=True)
class IntelligenceDecision:
    assessed_packages: int
    advisory_policy_passed: bool
    source_blocked_packages: tuple[str, ...]
    osv_blocked_packages: tuple[str, ...]
    intelligence_gate_passed: bool
    production_release_authorized: bool = False


def evaluate(
    advisory: dict[str, Any],
    source: dict[str, Any],
    osv: dict[str, Any],
    *,
    expected_image_id: str,
    expected_package_count: int,
) -> IntelligenceDecision:
    """Recompute the intelligence decision from package evidence."""

    decision = AdvisoryPolicy.evaluate(
        advisory,
        expected_image_id=expected_image_id,
        expected_package_count=expected_package_count,
    )

    for report in (source, osv):
        if report["schema_version"] != 1:
            raise ValueError("Unsupported evidence schema")

        if report["image"] != advisory["image"]:
            raise ValueError("Evidence image mismatch")

        if report["production_release_authorized"] is not False:
            raise ValueError("Unexpected authorization")

    expected = {
        item["package"]["name"]: (
            item["package"]["origin"],
            item["package"]["version"],
        )
        for item in advisory["packages"]
        if not item["package"]["virtual"]
    }

    if not expected:
        raise ValueError("Empty real package inventory")

    source_inventory = {}
    source_blocked = set()

    for item in source["packages"]:
        name = item["package"]

        if name in source_inventory:
            raise ValueError("Duplicate source package evidence")

        source_inventory[name] = (
            item["origin"],
            item["installed_version"],
        )

        if not all(
            (
                item["source_version_matches"] is True,
                item["source_version"] == item["installed_version"],
                item["source_metadata_status"] == "secfixes_parsed",
                item["source_only_records"] == [],
                item["database_only_records"] == [],
            )
        ):
            source_blocked.add(name)

    osv_inventory = {}
    osv_blocked = set()

    for item in osv["packages"]:
        for name in item["binary_packages"]:
            if name in osv_inventory:
                raise ValueError("Duplicate OSV package evidence")

            osv_inventory[name] = (
                item["origin"],
                item["installed_version"],
            )

            if not all(
                (
                    item["status"] == "no_installed_version_matches",
                    item["installed_version_findings"] == [],
                    type(item["historical_advisory_count"]) is int,
                    item["historical_advisory_count"] > 0,
                )
            ):
                osv_blocked.add(name)

    if expected != source_inventory:
        raise ValueError("Source inventory mismatch")

    if expected != osv_inventory:
        raise ValueError("OSV inventory mismatch")

    passed = all(
        (
            decision.advisory_policy_passed,
            not source_blocked,
            not osv_blocked,
        )
    )

    return IntelligenceDecision(
        assessed_packages=len(expected),
        advisory_policy_passed=decision.advisory_policy_passed,
        source_blocked_packages=tuple(sorted(source_blocked)),
        osv_blocked_packages=tuple(sorted(osv_blocked)),
        intelligence_gate_passed=passed,
    )
