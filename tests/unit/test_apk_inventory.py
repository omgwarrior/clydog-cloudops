"""Unit tests for Alpine package inventory."""

import pytest

from cloudops.security.apk_inventory import ApkInventory

PACKAGE = "P:busybox\nV:1.38.0-r13\nA:x86_64\no:busybox\n"

VIRTUAL = (
    "P:.python-rundeps\n"
    "V:1.0-r0\n"
    "A:noarch\n"
    "T:virtual meta package\n"
    "S:0\n"
    "I:0\n"
    "D:libssl3 libcrypto3\n"
)


def test_parse_package():
    package = ApkInventory.parse(PACKAGE)[0]

    assert package.name == "busybox"
    assert package.version == "1.38.0-r13"
    assert package.origin == "busybox"
    assert package.architecture == "x86_64"
    assert not package.virtual


def test_parse_virtual_package():
    package = ApkInventory.parse(VIRTUAL)[0]

    assert package.virtual
    assert package.origin is None
    assert package.dependencies == (
        "libssl3",
        "libcrypto3",
    )


def test_multiple_packages():
    packages = ApkInventory.parse(PACKAGE + "\n" + VIRTUAL)

    assert len(packages) == 2


def test_read_from_file(tmp_path):
    path = tmp_path / "installed"
    path.write_text(PACKAGE)

    assert len(ApkInventory.from_file(path)) == 1


def test_repeated_file_metadata():
    content = PACKAGE + "F:usr/bin\nR:one\nR:two\n"

    assert len(ApkInventory.parse(content)) == 1


def test_windows_line_endings():
    content = PACKAGE.replace("\n", "\r\n")

    assert len(ApkInventory.parse(content)) == 1


@pytest.mark.parametrize(
    "content",
    [
        "",
        "malformed",
        "P:busybox\nA:x86_64\n",
        "P:busybox\nV:1.0\nA:x86_64\n",
        PACKAGE + "\n" + PACKAGE,
        PACKAGE + "V:2.0\n",
        PACKAGE.replace("A:x86_64\n", ""),
        VIRTUAL.replace("S:0", "S:10"),
    ],
)
def test_invalid_inventory(content):
    with pytest.raises(ValueError):
        ApkInventory.parse(content)
