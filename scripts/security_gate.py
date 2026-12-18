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

        fixed_version = record.get("FixedVersion") or ""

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
        self.findings: list[Vulnerability] = []

    def validate(self, expected_image_id: str) -> None:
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
            ("os-pkgs", "debian"),
            ("lang-pkgs", "python-pkg"),
        }

        if not required_coverage.issubset(coverage):
            raise ValueError("Incomplete OS or Python scan coverage")

        self.findings = findings


class SecurityPolicy:
    """Reject all HIGH and CRITICAL vulnerability findings."""

    def evaluate(self, report: TrivyReport) -> dict[str, Any]:
        blocked = [
            finding
            for finding in report.findings
            if finding.severity in {"HIGH", "CRITICAL"}
        ]

        fixable = [finding for finding in blocked if finding.fixed_version]

        return {
            "image_id": report.image_id,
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
