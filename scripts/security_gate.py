"""Fail-closed container vulnerability security policy."""

import argparse
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Vulnerability:
    vulnerability_id: str
    package: str
    installed_version: str
    severity: str
    fixed_version: str

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> "Vulnerability":
        required = (
            "VulnerabilityID",
            "PkgName",
            "InstalledVersion",
            "Severity",
        )

        for field in required:
            value = record.get(field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"Missing or invalid field: {field}")

        severity = record["Severity"]

        if severity not in {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise ValueError(f"Invalid severity: {severity}")

        fixed_version = record.get("FixedVersion", "")

        if not isinstance(fixed_version, str):
            raise ValueError("Invalid FixedVersion")

        return cls(
            vulnerability_id=record["VulnerabilityID"],
            package=record["PkgName"],
            installed_version=record["InstalledVersion"],
            severity=severity,
            fixed_version=fixed_version,
        )


class TrivyReport:
    """Validate and normalize Trivy container scan evidence."""

    def __init__(self, report: dict[str, Any]) -> None:
        self.report = report
        self.image_id = ""
        self.os_family = ""
        self.os_version = ""
        self.package_counts: dict[str, int] = {}
        self.validated = False
        self.findings: list[Vulnerability] = []

    def validate(self, expected_image_id: str) -> None:
        self.validated = False
        self.findings = []
        self.package_counts = {}

        if not isinstance(self.report, dict):
            raise ValueError("Report must be a JSON object")

        if self.report.get("SchemaVersion") != 2:
            raise ValueError("Unsupported Trivy schema version")

        if self.report.get("ArtifactType") != "container_image":
            raise ValueError("Expected container image report")

        metadata = self.report.get("Metadata")

        if not isinstance(metadata, dict):
            raise ValueError("Missing image metadata")

        image_id = metadata.get("ImageID")

        if not isinstance(image_id, str) or not re.fullmatch(
            r"sha256:[a-f0-9]{64}", image_id
        ):
            raise ValueError("Missing or invalid image identity")

        if not re.fullmatch(r"sha256:[a-f0-9]{64}", expected_image_id):
            raise ValueError("Invalid expected image identity")

        if image_id != expected_image_id:
            raise ValueError(
                "Image identity mismatch: "
                f"expected {expected_image_id}, scanned {image_id}"
            )

        self.image_id = image_id

        os_metadata = metadata.get("OS")

        if not isinstance(os_metadata, dict):
            raise ValueError("Missing operating system metadata")

        os_family = os_metadata.get("Family")
        os_version = os_metadata.get("Name")

        if not isinstance(os_family, str) or os_family not in {"debian", "alpine"}:
            raise ValueError("Unsupported operating system family")

        if not isinstance(os_version, str) or not os_version.strip():
            raise ValueError("Missing operating system version")

        self.os_family = os_family
        self.os_version = os_version

        results = self.report.get("Results")

        if not isinstance(results, list) or not results:
            raise ValueError("Missing scan results")

        coverage: set[tuple[str, str]] = set()
        findings: list[Vulnerability] = []

        for result in results:
            if not isinstance(result, dict):
                raise ValueError("Invalid scan target")

            target = result.get("Target")
            scan_class = result.get("Class")
            scan_type = result.get("Type")

            if not isinstance(target, str) or not target.strip():
                raise ValueError("Invalid scan target")

            if not isinstance(scan_class, str) or not scan_class.strip():
                raise ValueError("Invalid scan class")

            if not isinstance(scan_type, str) or not scan_type.strip():
                raise ValueError("Invalid scan type")

            if scan_class == "os-pkgs" and scan_type != self.os_family:
                raise ValueError("Inconsistent operating system scan type")

            if scan_class == "os-pkgs" or (
                scan_class == "lang-pkgs" and scan_type == "python-pkg"
            ):
                packages = result.get("Packages")

                if not isinstance(packages, list) or not packages:
                    raise ValueError("Missing package inventory")

                for package in packages:
                    if not isinstance(package, dict):
                        raise ValueError("Invalid package inventory record")

                    for field in ("Name", "Version"):
                        value = package.get(field)

                        if not isinstance(value, str) or not value.strip():
                            raise ValueError(
                                f"Invalid package inventory field: {field}"
                            )

                self.package_counts[scan_class] = self.package_counts.get(
                    scan_class, 0
                ) + len(packages)

            coverage.add((scan_class, scan_type))

            records = result.get("Vulnerabilities")

            if records is None:
                records = []

            if not isinstance(records, list):
                raise ValueError("Invalid vulnerability records")

            for record in records:
                if not isinstance(record, dict):
                    raise ValueError("Invalid vulnerability record")

                findings.append(Vulnerability.from_record(record))

        required_coverage = {
            ("os-pkgs", self.os_family),
            ("lang-pkgs", "python-pkg"),
        }

        if not required_coverage.issubset(coverage):
            raise ValueError("Incomplete OS or Python scan coverage")

        self.findings = findings
        self.validated = True


class SecurityPolicy:
    """Reject HIGH, CRITICAL and UNKNOWN vulnerability findings."""

    def evaluate(self, report: TrivyReport) -> dict[str, Any]:
        if not report.validated:
            raise ValueError("Security report has not been validated")

        blocked = [
            finding
            for finding in report.findings
            if finding.severity in {"HIGH", "CRITICAL", "UNKNOWN"}
        ]

        fixable = [finding for finding in blocked if finding.fixed_version]

        return {
            "image_id": report.image_id,
            "os_family": report.os_family,
            "os_version": report.os_version,
            "package_counts": report.package_counts,
            "total_findings": len(report.findings),
            "unknown": sum(
                finding.severity == "UNKNOWN" for finding in report.findings
            ),
            "low": sum(finding.severity == "LOW" for finding in report.findings),
            "medium": sum(finding.severity == "MEDIUM" for finding in report.findings),
            "critical": sum(finding.severity == "CRITICAL" for finding in blocked),
            "high": sum(finding.severity == "HIGH" for finding in blocked),
            "unique_blocking_ids": len(
                {finding.vulnerability_id for finding in blocked}
            ),
            "fix_available": len(fixable),
            "no_fix_reported": len(blocked) - len(fixable),
            "release_approved": not blocked,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="CloudOps container security gate")
    parser.add_argument("report", type=Path)
    parser.add_argument(
        "--expected-image-id",
        required=True,
        help="Independently obtained Docker image ID",
    )
    args = parser.parse_args()

    try:
        report = TrivyReport(json.loads(args.report.read_text()))
        report.validate(args.expected_image_id)
        summary = SecurityPolicy().evaluate(report)

    except (OSError, ValueError) as error:
        print(
            json.dumps(
                {
                    "release_approved": False,
                    "error": str(error),
                },
                indent=2,
            )
        )
        return 2

    print(json.dumps(summary, indent=2))

    return 0 if summary["release_approved"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
