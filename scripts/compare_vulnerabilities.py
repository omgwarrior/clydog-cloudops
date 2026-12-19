"""Compare vulnerability findings from two Trivy reports."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any


class VulnerabilityReport:
    """Load and summarize Trivy vulnerability evidence."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.findings: list[dict[str, Any]] = []

    def load(self) -> None:
        report = json.loads(self.path.read_text())

        if not isinstance(report, dict):
            raise ValueError("Expected a JSON object")

        if report.get("SchemaVersion") != 2:
            raise ValueError("Unsupported report schema")

        if report.get("ArtifactType") != "container_image":
            raise ValueError("Expected container image report")

        results = report.get("Results")

        if not isinstance(results, list) or not results:
            raise ValueError("Missing scan results")

        findings: list[dict[str, Any]] = []

        for result in results:
            if not isinstance(result, dict):
                raise ValueError("Invalid scan target")

            records = result.get("Vulnerabilities")

            if records is None:
                records = []

            if not isinstance(records, list):
                raise ValueError("Invalid vulnerability records")

            for record in records:
                if not isinstance(record, dict):
                    raise ValueError("Invalid vulnerability record")

                for field in ("VulnerabilityID", "Severity"):
                    value = record.get(field)

                    if not isinstance(value, str) or not value.strip():
                        raise ValueError(f"Invalid {field}")

                if record["Severity"] not in {
                    "UNKNOWN",
                    "LOW",
                    "MEDIUM",
                    "HIGH",
                    "CRITICAL",
                }:
                    raise ValueError("Invalid severity")

                fixed = record.get("FixedVersion", "")

                if not isinstance(fixed, str):
                    raise ValueError("Invalid FixedVersion")

                findings.append(record)

        self.findings = findings

    @property
    def blocking_findings(self) -> list[dict[str, Any]]:
        return [
            item for item in self.findings if item["Severity"] in {"HIGH", "CRITICAL"}
        ]

    @property
    def cves(self) -> set[str]:
        return {item["VulnerabilityID"] for item in self.blocking_findings}

    def summarize(self) -> dict[str, Any]:
        findings = self.blocking_findings
        fixable = sum(bool(item.get("FixedVersion")) for item in findings)

        return {
            "total_findings": len(findings),
            "unique_cves": len(self.cves),
            "critical": sum(item["Severity"] == "CRITICAL" for item in findings),
            "high": sum(item["Severity"] == "HIGH" for item in findings),
            "fix_available": fixable,
            "no_fix_reported": len(findings) - fixable,
        }


class VulnerabilityComparison:
    """Compare blocking vulnerability findings."""

    def compare(
        self,
        baseline: VulnerabilityReport,
        candidate: VulnerabilityReport,
    ) -> dict[str, Any]:
        before = baseline.summarize()
        after = candidate.summarize()

        reduction = before["total_findings"] - after["total_findings"]

        percentage = (
            round(reduction / before["total_findings"] * 100, 2)
            if before["total_findings"]
            else None
        )

        return {
            "baseline": before,
            "candidate": after,
            "findings_reduction": reduction,
            "reduction_percent": percentage,
            "removed_cves": sorted(baseline.cves - candidate.cves),
            "added_cves": sorted(candidate.cves - baseline.cves),
            "unchanged_cves": sorted(baseline.cves & candidate.cves),
        }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare two Trivy vulnerability reports"
    )

    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)

    args = parser.parse_args()

    try:
        baseline = VulnerabilityReport(args.baseline)
        candidate = VulnerabilityReport(args.candidate)

        baseline.load()
        candidate.load()

        comparison = VulnerabilityComparison().compare(baseline, candidate)

    except (OSError, ValueError) as error:
        print(f"Comparison error: {error}", file=sys.stderr)
        return 2

    print(json.dumps(comparison, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
