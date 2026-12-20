"""Test Docker archive configuration identity validation."""

import hashlib
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/image_identity.py"

CONFIG = json.dumps(
    {
        "architecture": "amd64",
        "os": "linux",
        "config": {"User": "10001:10001"},
    }
).encode()

DIGEST = hashlib.sha256(CONFIG).hexdigest()


def add_member(archive, name, data):
    member = tarfile.TarInfo(name)
    member.size = len(data)
    archive.addfile(member, io.BytesIO(data))


def create_archive(
    tmp_path,
    *,
    legacy=False,
    config_data=CONFIG,
    config_path=None,
    manifest=None,
    include_config=True,
    include_manifest=True,
):
    path = tmp_path / "image.tar"

    if config_path is None:
        config_path = f"{DIGEST}.json" if legacy else f"blobs/sha256/{DIGEST}"

    if manifest is None:
        manifest = [{"Config": config_path}]

    with tarfile.open(path, "w") as archive:
        if include_manifest:
            add_member(
                archive,
                "manifest.json",
                json.dumps(manifest).encode(),
            )

        if include_config:
            add_member(
                archive,
                config_path,
                config_data,
            )

    return path


def execute_identity(path):
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(path)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )


@pytest.mark.parametrize("legacy", [False, True])
def test_valid_configuration_digest(tmp_path, legacy):
    path = create_archive(tmp_path, legacy=legacy)

    result = execute_identity(path)

    assert result.returncode == 0
    assert result.stdout.strip() == f"sha256:{DIGEST}"


def test_tampered_configuration(tmp_path):
    path = create_archive(
        tmp_path,
        config_data=b'{"tampered": true}',
    )

    result = execute_identity(path)

    assert result.returncode == 2
    assert "Configuration digest mismatch" in result.stderr


def test_missing_configuration(tmp_path):
    path = create_archive(
        tmp_path,
        include_config=False,
    )

    assert execute_identity(path).returncode == 2


def test_missing_manifest(tmp_path):
    path = create_archive(
        tmp_path,
        include_manifest=False,
    )

    assert execute_identity(path).returncode == 2


@pytest.mark.parametrize(
    "manifest",
    [
        [],
        {},
        [None],
        [{}, {}],
        [{"Config": "../../invalid.json"}],
        [{"Config": None}],
    ],
)
def test_invalid_manifest(tmp_path, manifest):
    path = create_archive(
        tmp_path,
        manifest=manifest,
    )

    assert execute_identity(path).returncode == 2


@pytest.mark.parametrize(
    "config_data",
    [b"invalid-json", b"[]"],
)
def test_invalid_configuration(tmp_path, config_data):
    path = create_archive(
        tmp_path,
        config_data=config_data,
    )

    assert execute_identity(path).returncode == 2


def test_missing_archive(tmp_path):
    result = execute_identity(tmp_path / "missing.tar")

    assert result.returncode == 2


def test_corrupted_archive(tmp_path):
    path = tmp_path / "corrupted.tar"
    path.write_bytes(b"not a tar archive")

    assert execute_identity(path).returncode == 2


@pytest.mark.parametrize(
    "member_name",
    ["manifest.json", f"blobs/sha256/{DIGEST}"],
)
def test_duplicate_archive_member(tmp_path, member_name):
    path = create_archive(tmp_path)

    with tarfile.open(path, "a") as archive:
        add_member(archive, member_name, CONFIG)

    result = execute_identity(path)

    assert result.returncode == 2
    assert "Expected exactly one" in result.stderr


@pytest.mark.parametrize(
    "member_name",
    ["manifest.json", f"blobs/sha256/{DIGEST}"],
)
@pytest.mark.parametrize(
    "member_type",
    [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE],
)
def test_invalid_archive_member_type(tmp_path, member_name, member_type):
    path = create_archive(
        tmp_path,
        include_manifest=member_name != "manifest.json",
        include_config=member_name == "manifest.json",
    )

    with tarfile.open(path, "a") as archive:
        member = tarfile.TarInfo(member_name)
        member.type = member_type
        member.linkname = "unexpected-target"
        archive.addfile(member)

    result = execute_identity(path)

    assert result.returncode == 2
    assert "Invalid" in result.stderr
