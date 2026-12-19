"""Regression tests for the vulnerability comparison CLI."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "compare_vulnerabilities.py"


def vulnerability(
    identifier="CVE-TEST-001",
    severity="HIGH",
    fixed_version="",
):
    return {
        "VulnerabilityID": identifier,
        "PkgName": "test-package",
        "InstalledVersion": "1.0",
        "Severity": severity,
        "FixedVersion": fixed_version,
    }


def report(findings):
    return {
        "SchemaVersion": 2,
        "ArtifactType": "container_image",
        "Results": [
            {
                "Target": "Python",
                "Class": "lang-pkgs",
                "Type": "python-pkg",
                "Vulnerabilities": findings,
            }
        ],
    }


def execute_comparison(tmp_path, baseline, candidate):
    before = tmp_path / "baseline.json"
    after = tmp_path / "candidate.json"

    before.write_text(json.dumps(baseline))
    after.write_text(json.dumps(candidate))

    return subprocess.run(
        [sys.executable, str(SCRIPT), str(before), str(after)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )


def test_complete_reduction(tmp_path):
    result = execute_comparison(
        tmp_path,
        report([vulnerability()]),
        report([]),
    )

    assert result.returncode == 0

    data = json.loads(result.stdout)

    assert data["findings_reduction"] == 1
    assert data["reduction_percent"] == 100.0
    assert data["removed_cves"] == ["CVE-TEST-001"]


def test_increased_findings(tmp_path):
    result = execute_comparison(
        tmp_path,
        report([vulnerability()]),
        report(
            [
                vulnerability(),
                vulnerability("CVE-TEST-002", "CRITICAL"),
            ]
        ),
    )

    assert result.returncode == 0

    data = json.loads(result.stdout)

    assert data["findings_reduction"] == -1
    assert data["reduction_percent"] == -100.0
    assert data["candidate"]["critical"] == 1
    assert data["added_cves"] == ["CVE-TEST-002"]
    assert data["unchanged_cves"] == ["CVE-TEST-001"]


def test_empty_baseline(tmp_path):
    result = execute_comparison(
        tmp_path,
        report([]),
        report([vulnerability()]),
    )

    assert result.returncode == 0

    data = json.loads(result.stdout)

    assert data["reduction_percent"] is None
    assert data["findings_reduction"] == -1


def test_duplicate_cve(tmp_path):
    result = execute_comparison(
        tmp_path,
        report([vulnerability(), vulnerability()]),
        report([]),
    )

    assert result.returncode == 0

    data = json.loads(result.stdout)

    assert data["baseline"]["total_findings"] == 2
    assert data["baseline"]["unique_cves"] == 1


@pytest.mark.parametrize("severity", ["LOW", "MEDIUM", "UNKNOWN"])
def test_non_blocking_findings(tmp_path, severity):
    result = execute_comparison(
        tmp_path,
        report([vulnerability(severity=severity)]),
        report([]),
    )

    assert result.returncode == 0
    assert json.loads(result.stdout)["baseline"]["total_findings"] == 0


def test_fix_available(tmp_path):
    result = execute_comparison(
        tmp_path,
        report([vulnerability(fixed_version="2.0")]),
        report([]),
    )

    assert result.returncode == 0

    data = json.loads(result.stdout)

    assert data["baseline"]["fix_available"] == 1
    assert data["baseline"]["no_fix_reported"] == 0


@pytest.mark.parametrize(
    "invalid",
    [
        [],
        {},
        {"SchemaVersion": 999},
        {"SchemaVersion": 2, "ArtifactType": "filesystem"},
        {
            "SchemaVersion": 2,
            "ArtifactType": "container_image",
            "Results": [],
        },
        report([None]),
        report([{}]),
        report([vulnerability(severity="INVALID")]),
        report([vulnerability(fixed_version=123)]),
        report("invalid"),
    ],
)
def test_invalid_report(tmp_path, invalid):
    result = execute_comparison(
        tmp_path,
        invalid,
        report([]),
    )

    assert result.returncode == 2
    assert "Comparison error" in result.stderr


def test_null_vulnerabilities(tmp_path):
    result = execute_comparison(
        tmp_path,
        report(None),
        report([]),
    )

    assert result.returncode == 0
    assert json.loads(result.stdout)["findings_reduction"] == 0


def test_invalid_scan_target(tmp_path):
    invalid = report([])
    invalid["Results"] = [None]

    result = execute_comparison(
        tmp_path,
        invalid,
        report([]),
    )

    assert result.returncode == 2
    assert "Invalid scan target" in result.stderr


def test_missing_report_file(tmp_path):
    missing = tmp_path / "missing.json"

    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(missing), str(missing)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )

    assert result.returncode == 2
    assert "Comparison error" in result.stderr


def test_invalid_json(tmp_path):
    invalid = tmp_path / "invalid.json"
    invalid.write_text("not valid JSON")

    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(invalid), str(invalid)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )

    assert result.returncode == 2
    assert "Comparison error" in result.stderr


def test_missing_arguments():
    result = subprocess.run(
        [sys.executable, str(SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )

    assert result.returncode == 2
    assert "required" in result.stderr
