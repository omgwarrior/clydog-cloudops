"""Evaluate container vulnerability reports."""

import argparse
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="CloudOps container security gate")
    parser.add_argument("report", type=Path)
    args = parser.parse_args()

    report = json.loads(args.report.read_text())
    results = report.get("Results")

    if not isinstance(results, list) or not results:
        raise ValueError("Missing or invalid scan results")

    findings = [
        vulnerability
        for result in results
        for vulnerability in (result.get("Vulnerabilities") or [])
    ]

    critical = [v for v in findings if v["Severity"] == "CRITICAL"]

    high = [v for v in findings if v["Severity"] == "HIGH"]

    fixable = [v for v in critical + high if v.get("FixedVersion")]

    summary = {
        "critical": len(critical),
        "high": len(high),
        "fix_available": len(fixable),
        "no_fix_reported": (len(critical) + len(high) - len(fixable)),
        "release_approved": not (critical or high),
    }

    print(json.dumps(summary, indent=2))

    return 1 if critical or high else 0


if __name__ == "__main__":
    raise SystemExit(main())
