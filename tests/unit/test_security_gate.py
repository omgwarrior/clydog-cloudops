"""Automated container security policy tests."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/security_gate.py"
EXPECTED_IMAGE_ID = "sha256:" + "a" * 64


@pytest.fixture
def report():
    return {
        "SchemaVersion": 2,
        "ArtifactType": "container_image",
        "Metadata": {
            "ImageID": "sha256:" + "a" * 64,
            "OS": {"Family": "debian", "Name": "13.8"},
        },
        "Results": [
            {
                "Target": "test-image (debian)",
                "Class": "os-pkgs",
                "Type": "debian",
                "Packages": [{"Name": "test-package", "Version": "1.0"}],
                "Vulnerabilities": [],
            },
            {
                "Target": "Python",
                "Class": "lang-pkgs",
                "Type": "python-pkg",
                "Packages": [{"Name": "fastapi", "Version": "1.0"}],
            },
        ],
    }


def execute_gate(tmp_path, report, expected_image_id=EXPECTED_IMAGE_ID):
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report))

    return subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            str(path),
            "--expected-image-id",
            expected_image_id,
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )


def test_clean_report(tmp_path, report):
    result = execute_gate(tmp_path, report)

    assert result.returncode == 0
    assert json.loads(result.stdout)["release_approved"] is True


@pytest.mark.parametrize("severity", ["HIGH", "CRITICAL", "UNKNOWN"])
@pytest.mark.parametrize("fixed_version", ["", "2.0"])
def test_blocking_vulnerability(tmp_path, report, severity, fixed_version):
    report["Results"][0]["Vulnerabilities"] = [
        {
            "VulnerabilityID": "TEST-001",
            "PkgName": "test-package",
            "InstalledVersion": "1.0",
            "Severity": severity,
            "FixedVersion": fixed_version,
        }
    ]

    result = execute_gate(tmp_path, report)
    summary = json.loads(result.stdout)

    assert result.returncode == 1
    assert summary["release_approved"] is False
    assert summary["fix_available"] == int(bool(fixed_version))


def test_missing_python_coverage(tmp_path, report):
    report["Results"].pop()

    result = execute_gate(tmp_path, report)

    assert result.returncode == 2


def test_missing_os_coverage(tmp_path, report):
    report["Results"].pop(0)

    result = execute_gate(tmp_path, report)

    assert result.returncode == 2


def test_missing_image_identity(tmp_path, report):
    report["Metadata"] = {}

    result = execute_gate(tmp_path, report)

    assert result.returncode == 2


def test_invalid_schema(tmp_path, report):
    report["SchemaVersion"] = 999

    result = execute_gate(tmp_path, report)

    assert result.returncode == 2


def test_malformed_vulnerability(tmp_path, report):
    report["Results"][0]["Vulnerabilities"] = [{"Severity": "HIGH"}]

    result = execute_gate(tmp_path, report)

    assert result.returncode == 2


def test_empty_report(tmp_path):
    result = execute_gate(tmp_path, {})

    assert result.returncode == 2


def test_invalid_json(tmp_path):
    path = tmp_path / "invalid.json"
    path.write_text("not valid JSON")

    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            str(path),
            "--expected-image-id",
            EXPECTED_IMAGE_ID,
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )

    assert result.returncode == 2


def test_missing_report(tmp_path):
    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            str(tmp_path / "missing.json"),
            "--expected-image-id",
            EXPECTED_IMAGE_ID,
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )

    assert result.returncode == 2
    assert json.loads(result.stdout)["release_approved"] is False


@pytest.mark.parametrize(
    "field,value",
    [
        ("ArtifactType", "filesystem"),
        ("Metadata", []),
        ("Results", []),
        ("Results", "invalid"),
        ("Results", [None]),
    ],
)
def test_invalid_report_structure(tmp_path, report, field, value):
    report[field] = value

    result = execute_gate(tmp_path, report)

    assert result.returncode == 2


@pytest.mark.parametrize(
    "field,value",
    [
        ("Target", ""),
        ("Class", None),
        ("Type", 123),
        ("Vulnerabilities", "invalid"),
        ("Vulnerabilities", [None]),
    ],
)
def test_invalid_scan_target(tmp_path, report, field, value):
    report["Results"][0][field] = value

    result = execute_gate(tmp_path, report)

    assert result.returncode == 2


@pytest.mark.parametrize(
    "field,value",
    [
        ("Severity", "INVALID"),
        ("FixedVersion", 123),
        ("FixedVersion", False),
        ("FixedVersion", 0),
        ("FixedVersion", []),
        ("FixedVersion", {}),
        ("FixedVersion", None),
        ("PkgName", ""),
        ("InstalledVersion", None),
    ],
)
def test_invalid_vulnerability_fields(tmp_path, report, field, value):
    vulnerability = {
        "VulnerabilityID": "TEST-002",
        "PkgName": "test-package",
        "InstalledVersion": "1.0",
        "Severity": "HIGH",
        "FixedVersion": "",
    }

    vulnerability[field] = value
    report["Results"][0]["Vulnerabilities"] = [vulnerability]

    result = execute_gate(tmp_path, report)

    assert result.returncode == 2


def test_invalid_image_digest(tmp_path, report):
    report["Metadata"]["ImageID"] = "sha256:invalid"

    result = execute_gate(tmp_path, report)

    assert result.returncode == 2


def test_non_object_report(tmp_path):
    result = execute_gate(tmp_path, [])

    assert result.returncode == 2


@pytest.mark.parametrize("severity", ["LOW", "MEDIUM"])
def test_non_blocking_vulnerability(tmp_path, report, severity):
    report["Results"][0]["Vulnerabilities"] = [
        {
            "VulnerabilityID": "TEST-003",
            "PkgName": "test-package",
            "InstalledVersion": "1.0",
            "Severity": severity,
            "FixedVersion": "",
        }
    ]

    result = execute_gate(tmp_path, report)

    assert result.returncode == 0
    assert json.loads(result.stdout)["release_approved"] is True


def test_matching_image_identity(tmp_path, report):
    result = execute_gate(tmp_path, report, EXPECTED_IMAGE_ID)

    assert result.returncode == 0
    assert json.loads(result.stdout)["image_id"] == EXPECTED_IMAGE_ID


def test_mismatched_image_identity(tmp_path, report):
    result = execute_gate(tmp_path, report, "sha256:" + "b" * 64)

    summary = json.loads(result.stdout)

    assert result.returncode == 2
    assert summary["release_approved"] is False
    assert "Image identity mismatch" in summary["error"]


def test_invalid_expected_image_identity(tmp_path, report):
    result = execute_gate(tmp_path, report, "invalid")

    assert result.returncode == 2
    assert json.loads(result.stdout)["release_approved"] is False


def test_missing_expected_image_identity(tmp_path, report):
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report))

    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(path)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )

    assert result.returncode == 2
    assert "--expected-image-id" in result.stderr


def test_clean_alpine_report(tmp_path, report):
    report["Metadata"]["OS"] = {
        "Family": "alpine",
        "Name": "3.25.1",
    }
    report["Results"][0]["Type"] = "alpine"
    report["Results"][0]["Target"] = "test-image (alpine 3.25.1)"

    result = execute_gate(tmp_path, report)
    summary = json.loads(result.stdout)

    assert result.returncode == 0
    assert summary["os_family"] == "alpine"
    assert summary["os_version"] == "3.25.1"
    assert summary["release_approved"] is True


@pytest.mark.parametrize("metadata", [None, [], "invalid"])
def test_invalid_os_metadata(tmp_path, report, metadata):
    report["Metadata"]["OS"] = metadata

    result = execute_gate(tmp_path, report)

    assert result.returncode == 2


@pytest.mark.parametrize(
    "family",
    ["ubuntu", "unknown", "", None, []],
)
def test_unsupported_os_family(tmp_path, report, family):
    report["Metadata"]["OS"]["Family"] = family

    result = execute_gate(tmp_path, report)

    assert result.returncode == 2


@pytest.mark.parametrize("version", ["", None, 123])
def test_invalid_os_version(tmp_path, report, version):
    report["Metadata"]["OS"]["Name"] = version

    result = execute_gate(tmp_path, report)

    assert result.returncode == 2


def test_inconsistent_os_scan_type(tmp_path, report):
    report["Metadata"]["OS"]["Family"] = "alpine"

    result = execute_gate(tmp_path, report)

    assert result.returncode == 2


@pytest.mark.parametrize("target", [0, 1])
@pytest.mark.parametrize(
    "packages",
    [None, [], "invalid", [None], [{}]],
)
def test_invalid_package_inventory(tmp_path, report, target, packages):
    report["Results"][target]["Packages"] = packages

    result = execute_gate(tmp_path, report)

    assert result.returncode == 2


@pytest.mark.parametrize("target", [0, 1])
def test_missing_package_inventory(tmp_path, report, target):
    del report["Results"][target]["Packages"]

    result = execute_gate(tmp_path, report)

    assert result.returncode == 2


def test_package_inventory_summary(tmp_path, report):
    result = execute_gate(tmp_path, report)
    summary = json.loads(result.stdout)

    assert result.returncode == 0
    assert summary["package_counts"] == {
        "os-pkgs": 1,
        "lang-pkgs": 1,
    }
    assert summary["total_findings"] == 0
    assert summary["unknown"] == 0
    assert summary["low"] == 0
    assert summary["medium"] == 0
