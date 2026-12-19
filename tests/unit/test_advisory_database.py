"""Unit tests for Alpine advisory normalization."""

import json

import pytest

from cloudops.security.advisory_database import AdvisoryDatabase
from cloudops.security.models import Advisory


def load_database(tmp_path, data):
    path = tmp_path / "secdb.json"
    path.write_text(json.dumps(data))

    return AdvisoryDatabase.from_file(
        path,
        release_branch="3.25",
        repository="main",
    )


@pytest.fixture
def database_data():
    return {
        "distroversion": "v3.25",
        "reponame": "main",
        "packages": [
            {
                "pkg": {
                    "name": "busybox",
                    "secfixes": {
                        "1.38.0-r13": ["CVE-TEST-001"],
                        "0": ["CVE-TEST-002"],
                    },
                }
            }
        ],
    }


def test_load_database(tmp_path, database_data):
    database = load_database(tmp_path, database_data)

    assert database.count == 2
    assert len(database.for_origin("busybox")) == 2


def test_special_version(tmp_path, database_data):
    database = load_database(tmp_path, database_data)

    entries = database.for_origin("busybox")

    assert not entries[0].requires_review
    assert entries[1].requires_review


def test_unknown_origin(tmp_path, database_data):
    database = load_database(tmp_path, database_data)

    assert database.for_origin("unknown") == ()


def test_deduplicate_advisories():
    advisory = Advisory("busybox", "main", "CVE-TEST-001", "1.0-r1")

    database = AdvisoryDatabase((advisory, advisory))

    assert database.count == 1


def test_merge_databases(tmp_path, database_data):
    database = load_database(tmp_path, database_data)

    merged = AdvisoryDatabase.merge(database, database)

    assert merged.count == 2


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("distroversion", "v3.24"),
        ("reponame", "community"),
        ("packages", []),
        ("packages", [None]),
        ("packages", [{"pkg": None}]),
        ("packages", [{"pkg": {"name": ""}}]),
        (
            "packages",
            [{"pkg": {"name": "test", "secfixes": []}}],
        ),
    ],
)
def test_invalid_database(tmp_path, database_data, field, value):
    database_data[field] = value

    with pytest.raises(ValueError):
        load_database(tmp_path, database_data)


@pytest.mark.parametrize(
    "fixes",
    [
        {"": ["CVE-TEST-001"]},
        {"1.0": "CVE-TEST-001"},
        {"1.0": []},
        {"1.0": [None]},
        {"1.0": [""]},
    ],
)
def test_invalid_security_fixes(tmp_path, database_data, fixes):
    database_data["packages"][0]["pkg"]["secfixes"] = fixes

    with pytest.raises(ValueError):
        load_database(tmp_path, database_data)


def test_invalid_json_root(tmp_path):
    with pytest.raises(ValueError):
        load_database(tmp_path, [])


def test_unsupported_repository(tmp_path):
    path = tmp_path / "secdb.json"
    path.write_text("{}")

    with pytest.raises(ValueError):
        AdvisoryDatabase.from_file(
            path,
            release_branch="3.25",
            repository="edge",
        )
