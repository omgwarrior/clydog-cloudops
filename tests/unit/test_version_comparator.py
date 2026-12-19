"""Tests for native APK version comparison."""

import subprocess
from unittest.mock import patch

import pytest

from cloudops.security.version_comparator import (
    ApkVersionComparator,
    VersionComparisonError,
    VersionRelation,
)


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("<\n", VersionRelation.LESS),
        ("=\n", VersionRelation.EQUAL),
        (">\n", VersionRelation.GREATER),
    ],
)
def test_comparison(output, expected):
    comparator = ApkVersionComparator()

    with patch("cloudops.security.version_comparator.subprocess.run") as run:
        run.return_value.stdout = output

        assert comparator.compare("1.0-r0", "1.0-r1") == expected

        assert run.call_count == 2
        assert run.call_args_list[0].args[0] == [
            "/sbin/apk",
            "version",
            "-c",
            "1.0-r0",
            "1.0-r1",
        ]
        run.assert_called_with(
            ["/sbin/apk", "version", "-t", "1.0-r0", "1.0-r1"],
            shell=False,
            capture_output=True,
            text=True,
            check=True,
            timeout=10.0,
        )


def test_docker_command():
    comparator = ApkVersionComparator(
        ("/usr/bin/docker", "exec", "a" * 64, "/sbin/apk")
    )

    with patch("cloudops.security.version_comparator.subprocess.run") as run:
        run.return_value.stdout = ">"

        comparator.compare("2.0", "1.0")

        assert run.call_args.args[0] == [
            "/usr/bin/docker",
            "exec",
            "a" * 64,
            "/sbin/apk",
            "version",
            "-t",
            "2.0",
            "1.0",
        ]


def test_cached_comparison():
    comparator = ApkVersionComparator()

    with patch("cloudops.security.version_comparator.subprocess.run") as run:
        run.return_value.stdout = "="

        comparator.compare("1.0", "1.0")
        comparator.compare("1.0", "1.0")

        assert run.call_count == 2


@pytest.mark.parametrize(
    ("installed", "fixed"),
    [
        ("", "1.0"),
        ("1.0", ""),
        ("1.0", "0"),
        ("-1", "1.0"),
        ("1.0", "--help"),
        ("1.0 r1", "1.0"),
        ("1.0", "1.0\n"),
        ("1.0\x00", "1.0"),
    ],
)
def test_invalid_versions(installed, fixed):
    comparator = ApkVersionComparator()

    with patch("cloudops.security.version_comparator.subprocess.run") as run:
        with pytest.raises(ValueError):
            comparator.compare(installed, fixed)

        run.assert_not_called()


@pytest.mark.parametrize(
    "error",
    [
        FileNotFoundError("apk"),
        subprocess.TimeoutExpired("apk", 10),
        subprocess.CalledProcessError(1, "apk"),
    ],
)
def test_execution_failure(error):
    comparator = ApkVersionComparator()

    with patch(
        "cloudops.security.version_comparator.subprocess.run",
        side_effect=error,
    ):
        with pytest.raises(VersionComparisonError):
            comparator.compare("1.0", "2.0")


@pytest.mark.parametrize("output", ["", "invalid", "<>"])
def test_unexpected_output(output):
    comparator = ApkVersionComparator()

    with patch("cloudops.security.version_comparator.subprocess.run") as run:
        run.return_value.stdout = output

        with pytest.raises(VersionComparisonError):
            comparator.compare("1.0", "2.0")


@pytest.mark.parametrize(
    ("command", "timeout"),
    [
        ((), 10),
        (("/sbin/apk",), 0),
        (("/sbin/apk",), -1),
        (("/sbin/apk",), float("inf")),
        (("/sbin/apk",), float("-inf")),
        (("/sbin/apk",), float("nan")),
    ],
)
def test_invalid_configuration(command, timeout):
    with pytest.raises(ValueError):
        ApkVersionComparator(command, timeout)


def test_cache_isolation():
    first = ApkVersionComparator()
    second = ApkVersionComparator()

    with patch("cloudops.security.version_comparator.subprocess.run") as run:
        run.return_value.stdout = "="

        first.compare("1.0", "1.0")
        second.compare("1.0", "1.0")

        assert run.call_count == 4


def test_cache_eviction():
    comparator = ApkVersionComparator(cache_size=2)

    with patch("cloudops.security.version_comparator.subprocess.run") as run:
        run.return_value.stdout = ">"

        comparator.compare("2.0", "1.0")
        comparator.compare("3.0", "1.0")
        comparator.compare("4.0", "1.0")

        comparator.compare("2.0", "1.0")

        assert run.call_count == 8


def test_cache_recently_used():
    comparator = ApkVersionComparator(cache_size=2)

    with patch("cloudops.security.version_comparator.subprocess.run") as run:
        run.return_value.stdout = ">"

        comparator.compare("2.0", "1.0")
        comparator.compare("3.0", "1.0")
        comparator.compare("2.0", "1.0")
        comparator.compare("4.0", "1.0")
        comparator.compare("2.0", "1.0")

        assert run.call_count == 6

        comparator.compare("3.0", "1.0")

        assert run.call_count == 8


@pytest.mark.parametrize("cache_size", [0, -1])
def test_invalid_cache_size(cache_size):
    with pytest.raises(ValueError):
        ApkVersionComparator(cache_size=cache_size)


def test_failed_comparison_not_cached():
    comparator = ApkVersionComparator()

    with patch("cloudops.security.version_comparator.subprocess.run") as run:
        run.side_effect = subprocess.TimeoutExpired("apk", 10)

        with pytest.raises(VersionComparisonError):
            comparator.compare("1.0", "2.0")

        run.side_effect = None
        run.return_value.stdout = "<"

        assert comparator.compare("1.0", "2.0") == VersionRelation.LESS

        assert run.call_count == 3


@pytest.mark.parametrize(
    "command",
    [
        ("apk",),
        ("docker", "exec", "rc4", "/sbin/apk"),
        ("/usr/bin/docker", "exec", "rc4", "apk"),
        ("/usr/bin/docker", "exec", "--privileged", "/sbin/apk"),
        ("/usr/bin/docker", "exec", "rc4;whoami", "/sbin/apk"),
        ("/usr/bin/docker", "exec", "rc4 name", "/sbin/apk"),
        ("/usr/bin/docker", "exec", "rc4", "/sbin/apk", "--help"),
        ("/tmp/docker", "exec", "rc4", "/sbin/apk"),
        ("bash",),
        ("sh", "-c"),
        ("python",),
        ("docker", "run", "alpine", "apk"),
        ("docker", "exec", "rc4", "sh"),
        ("docker", "exec", "--privileged", "apk"),
        ("docker", "exec", "rc4;whoami", "apk"),
        ("docker", "exec", "rc4 name", "apk"),
        ("docker", "exec", "rc4", "apk", "--help"),
        ("/tmp/docker", "exec", "rc4", "apk"),
    ],
)
def test_reject_unsupported_commands(command):
    with pytest.raises(ValueError):
        ApkVersionComparator(command)


@pytest.mark.parametrize(
    "command",
    [
        ("/sbin/apk",),
        ("/usr/bin/docker", "exec", "a" * 64, "/sbin/apk"),
    ],
)
def test_accept_supported_commands(command):
    comparator = ApkVersionComparator(command)

    with patch("cloudops.security.version_comparator.subprocess.run") as run:
        run.return_value.stdout = "="

        assert comparator.compare("1.0", "1.0") == VersionRelation.EQUAL

        assert run.call_args.args[0] == [
            *command,
            "version",
            "-t",
            "1.0",
            "1.0",
        ]

        assert run.call_args.kwargs["shell"] is False


@pytest.mark.parametrize(
    "container_id",
    [
        "cloudops-alpine-rc4",
        "a" * 12,
        "a" * 63,
        "a" * 65,
        "A" * 64,
        "g" * 64,
        "sha256:" + "a" * 64,
        "",
    ],
)
def test_reject_invalid_container_identity(container_id: str) -> None:
    with pytest.raises(
        ValueError,
        match="Unsupported APK execution command",
    ):
        ApkVersionComparator(
            command=(
                "/usr/bin/docker",
                "exec",
                container_id,
                "/sbin/apk",
            )
        )


def test_native_validation_failure() -> None:
    comparator = ApkVersionComparator()

    with patch("cloudops.security.version_comparator.subprocess.run") as run:
        run.side_effect = subprocess.CalledProcessError(1, "apk")

        with pytest.raises(
            VersionComparisonError,
            match="Native APK version validation failed",
        ):
            comparator.compare("not-a-version", "1.0")

        assert run.call_count == 1
        assert run.call_args.args[0] == [
            "/sbin/apk",
            "version",
            "-c",
            "not-a-version",
            "1.0",
        ]


def test_native_comparison_failure() -> None:
    comparator = ApkVersionComparator()

    with patch("cloudops.security.version_comparator.subprocess.run") as run:
        run.side_effect = [
            subprocess.CompletedProcess(args=[], returncode=0, stdout=""),
            subprocess.CalledProcessError(1, "apk"),
        ]

        with pytest.raises(
            VersionComparisonError,
            match="Native APK comparison failed",
        ):
            comparator.compare("1.0", "2.0")

        assert run.call_count == 2
        assert run.call_args.args[0] == [
            "/sbin/apk",
            "version",
            "-t",
            "1.0",
            "2.0",
        ]
