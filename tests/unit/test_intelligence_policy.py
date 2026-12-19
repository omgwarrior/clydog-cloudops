"""Regression tests for mandatory intelligence decisions."""

import json
import runpy
import sys
from copy import deepcopy
from pathlib import Path

import pytest

from cloudops.security.intelligence_policy import evaluate

IMAGE = "sha256:" + "a" * 64


def make_reports():
    header = {
        "schema_version": 1,
        "image": {"configuration_digest": IMAGE},
        "production_release_authorized": False,
    }

    advisory = {
        **deepcopy(header),
        "scope": "alpine_os_packages_only",
        "packages": [
            {
                "package": {
                    "name": "example",
                    "origin": "example",
                    "version": "1.0-r0",
                    "virtual": False,
                },
                "status": "published_fixes_met",
                "advisories": [
                    {
                        "requires_review": False,
                        "disposition": "published_fix_met",
                    }
                ],
            }
        ],
        "summary": {
            "package_statuses": {"published_fixes_met": 1},
            "installed_packages": 1,
            "assessed_packages": 1,
        },
    }

    source = {
        **deepcopy(header),
        "packages": [
            {
                "package": "example",
                "origin": "example",
                "installed_version": "1.0-r0",
                "source_version": "1.0-r0",
                "source_version_matches": True,
                "source_metadata_status": "secfixes_parsed",
                "source_only_records": [],
                "database_only_records": [],
            }
        ],
    }

    osv = {
        **deepcopy(header),
        "packages": [
            {
                "binary_packages": ["example"],
                "origin": "example",
                "installed_version": "1.0-r0",
                "status": "no_installed_version_matches",
                "installed_version_findings": [],
                "historical_advisory_count": 1,
            }
        ],
    }

    return advisory, source, osv


def assess(reports):
    return evaluate(
        *reports,
        expected_image_id=IMAGE,
        expected_package_count=1,
    )


def test_complete_evidence():
    result = assess(make_reports())

    assert result.intelligence_gate_passed
    assert not result.production_release_authorized


@pytest.mark.parametrize(
    ("index", "key", "value"),
    [
        (1, "schema_version", 2),
        (1, "image", {}),
        (2, "production_release_authorized", True),
        (1, "packages", []),
        (2, "packages", []),
    ],
)
def test_invalid_evidence(index, key, value):
    reports = make_reports()
    reports[index][key] = value

    with pytest.raises(ValueError):
        assess(reports)


@pytest.mark.parametrize("index", [1, 2])
def test_duplicate_evidence(index):
    reports = make_reports()
    reports[index]["packages"].append(deepcopy(reports[index]["packages"][0]))

    with pytest.raises(ValueError, match="Duplicate"):
        assess(reports)


@pytest.mark.parametrize(
    ("index", "key", "value"),
    [
        (1, "source_version_matches", False),
        (1, "source_version", "1.1-r0"),
        (1, "source_metadata_status", "no_secfixes_section"),
        (1, "source_only_records", ["unresolved"]),
        (1, "database_only_records", ["unresolved"]),
        (2, "status", "potentially_affected"),
        (2, "installed_version_findings", ["CVE-2026-12345"]),
        (2, "historical_advisory_count", 0),
        (2, "historical_advisory_count", True),
    ],
)
def test_blocked_evidence(index, key, value):
    reports = make_reports()
    reports[index]["packages"][0][key] = value

    result = assess(reports)

    assert not result.intelligence_gate_passed
    assert not result.production_release_authorized


def test_advisory_denial_remains_enforced():
    reports = make_reports()
    advisory = reports[0]

    advisory["packages"][0]["status"] = "no_advisory_entry"
    advisory["packages"][0]["advisories"] = []
    advisory["summary"]["package_statuses"] = {"no_advisory_entry": 1}

    result = assess(reports)

    assert not result.advisory_policy_passed
    assert not result.intelligence_gate_passed


def test_virtual_only_inventory():
    reports = make_reports()
    advisory = reports[0]

    advisory["packages"][0]["package"]["virtual"] = True
    advisory["packages"][0]["package"]["origin"] = None
    advisory["packages"][0]["status"] = "virtual_metapackage"
    advisory["packages"][0]["advisories"] = []
    advisory["summary"]["package_statuses"] = {"virtual_metapackage": 1}

    with pytest.raises(ValueError, match="Empty real"):
        assess(reports)


@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("pass", 0),
        ("denied", 1),
        ("missing_file", 2),
        ("invalid_json", 2),
        ("invalid_root", 2),
        ("entrypoint", 0),
    ],
)
def test_intelligence_cli(tmp_path, monkeypatch, capsys, mode, expected):
    root = Path(__file__).resolve().parents[2]
    monkeypatch.syspath_prepend(str(root))

    advisory, source, osv = make_reports()

    if mode == "denied":
        osv["packages"][0]["status"] = "potentially_affected"

    paths = []

    for name, report in (
        ("advisory", advisory),
        ("source", source),
        ("osv", osv),
    ):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(report))
        paths.append(path)

    if mode == "missing_file":
        paths[2].unlink()
    elif mode == "invalid_json":
        paths[2].write_text("invalid")
    elif mode == "invalid_root":
        paths[2].write_text("[]")

    arguments = [
        "--advisory",
        str(paths[0]),
        "--source",
        str(paths[1]),
        "--osv",
        str(paths[2]),
        "--expected-image-id",
        IMAGE,
        "--expected-package-count",
        "1",
    ]

    if mode == "entrypoint":
        monkeypatch.setattr(sys, "argv", ["intelligence_gate.py", *arguments])

        with pytest.raises(SystemExit) as error:
            runpy.run_module(
                "scripts.intelligence_gate",
                run_name="__main__",
            )

        assert error.value.code == expected

    else:
        module = runpy.run_module("scripts.intelligence_gate")

        assert module["main"](arguments) == expected

    result = json.loads(capsys.readouterr().out)

    assert result["production_release_authorized"] is False
    assert result["intelligence_gate_passed"] is (expected == 0)
