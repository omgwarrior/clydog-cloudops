"""Conservative release policy for Alpine advisory evidence."""

from collections import Counter
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class AdvisoryPolicyDecision:
    """Result of an OS advisory policy assessment."""

    assessed_packages: int
    review_required_packages: int
    no_advisory_entry_packages: int
    advisory_policy_passed: bool
    production_release_authorized: bool = False


class AdvisoryPolicy:
    """Evaluate structured advisory evidence."""

    @staticmethod
    def evaluate(
        report: object,
        *,
        expected_image_id: str,
        expected_package_count: int,
    ) -> AdvisoryPolicyDecision:
        if not isinstance(report, dict):
            raise ValueError("Invalid evidence report")

        if (
            report.get("schema_version") != 1
            or report.get("scope") != "alpine_os_packages_only"
            or report.get("production_release_authorized") is not False
        ):
            raise ValueError("Unsupported evidence metadata")

        image = report.get("image")

        if (
            not isinstance(image, dict)
            or image.get("configuration_digest") != expected_image_id
        ):
            raise ValueError("Image identity mismatch")

        packages = report.get("packages")

        if (
            not isinstance(packages, list)
            or not packages
            or len(packages) != expected_package_count
        ):
            raise ValueError("Invalid package inventory")

        statuses: Counter[str] = Counter()
        names: set[str] = set()

        for item in packages:
            if not isinstance(item, dict):
                raise ValueError("Invalid package assessment")

            package = item.get("package")

            if not isinstance(package, dict):
                raise ValueError("Missing package metadata")

            name = package.get("name")

            if not isinstance(name, str) or not name or name in names:
                raise ValueError("Invalid package name")

            names.add(name)

            status = item.get("status")
            advisories = item.get("advisories")

            if not isinstance(advisories, list):
                raise ValueError("Invalid advisory assessments")

            review_required = False

            for assessment in advisories:
                if not isinstance(assessment, dict):
                    raise ValueError("Invalid advisory record")

                review = assessment.get("requires_review")
                disposition = assessment.get("disposition")

                if type(review) is not bool:
                    raise ValueError("Invalid review status")

                if not review and disposition != "published_fix_met":
                    raise ValueError("Inconsistent advisory outcome")

                if review and disposition not in {
                    "below_published_fix",
                    "zero_version_only",
                    "overlapping_fix_records",
                    "comparison_failed",
                }:
                    raise ValueError("Invalid review disposition")

                review_required = review_required or review

            if package.get("virtual") is True:
                if advisories or package.get("origin") is not None:
                    raise ValueError("Invalid virtual package")

                expected_status = "virtual_metapackage"

            elif package.get("origin") is None or review_required:
                expected_status = "requires_review"

            elif not advisories:
                expected_status = "no_advisory_entry"

            else:
                expected_status = "published_fixes_met"

            if status != expected_status:
                raise ValueError("Inconsistent package status")

            statuses[expected_status] += 1

        summary = report.get("summary")

        if (
            not isinstance(summary, dict)
            or summary.get("package_statuses") != dict(statuses)
            or summary.get("assessed_packages") != len(packages)
            or summary.get("installed_packages") != len(packages)
        ):
            raise ValueError("Evidence summary mismatch")

        return AdvisoryPolicyDecision(
            assessed_packages=len(packages),
            review_required_packages=statuses["requires_review"],
            no_advisory_entry_packages=statuses["no_advisory_entry"],
            advisory_policy_passed=(
                statuses["requires_review"] == 0
                and statuses["no_advisory_entry"] == 0
                and statuses["published_fixes_met"] > 0
            ),
        )
