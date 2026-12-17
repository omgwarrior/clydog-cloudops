import json
from pathlib import Path


def summarize(path):
    report = json.loads(Path(path).read_text())

    findings = [
        vuln
        for result in report.get("Results", [])
        for vuln in result.get("Vulnerabilities", [])
    ]

    return {
        "total_findings": len(findings),
        "unique_cves": len({v["VulnerabilityID"] for v in findings}),
        "critical": sum(v["Severity"] == "CRITICAL" for v in findings),
        "high": sum(v["Severity"] == "HIGH" for v in findings),
        "fix_available": sum(bool(v.get("FixedVersion")) for v in findings),
        "no_fix_reported": sum(not v.get("FixedVersion") for v in findings),
    }


baseline = summarize("artifacts/cloudops-image-vulnerabilities.json")

patched = summarize("artifacts/cloudops-patched-vulnerabilities.json")

print(
    json.dumps(
        {
            "baseline": baseline,
            "patched": patched,
            "findings_reduction": (
                baseline["total_findings"] - patched["total_findings"]
            ),
        },
        indent=2,
    )
)
