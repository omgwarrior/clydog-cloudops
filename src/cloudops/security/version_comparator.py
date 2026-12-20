"""Native Alpine package version comparison."""

import math
import re
import subprocess  # nosec B404
from collections import OrderedDict
from enum import StrEnum
from typing import Literal, Protocol


class VersionRelation(StrEnum):
    """Relationship between two APK versions."""

    LESS = "<"
    EQUAL = "="
    GREATER = ">"


class VersionComparisonError(RuntimeError):
    """Native version comparison failed."""


class VersionComparator(Protocol):
    """Interface for package version comparators."""

    def compare(
        self,
        installed: str,
        fixed: str,
    ) -> VersionRelation:
        """Compare installed and fixed versions."""
        ...


class ApkVersionComparator:
    """Compare versions using the native APK utility."""

    def __init__(
        self,
        command: tuple[str, ...] = ("/sbin/apk",),
        timeout: float = 10.0,
        cache_size: int = 4096,
    ) -> None:
        if not command or not math.isfinite(timeout) or timeout <= 0 or cache_size <= 0:
            raise ValueError("Invalid comparator configuration")

        native_command = command == ("/sbin/apk",)

        docker_command = (
            len(command) == 4
            and command[0] == "/usr/bin/docker"
            and command[1] == "exec"
            and re.fullmatch(
                r"[a-f0-9]{64}",
                command[2],
            )
            is not None
            and command[3] == "/sbin/apk"
        )

        if not native_command and not docker_command:
            raise ValueError("Unsupported APK execution command")

        self._command = command
        self._timeout = timeout
        self._cache_size = cache_size

        self._cache: OrderedDict[tuple[str, str], VersionRelation] = OrderedDict()

    def compare(
        self,
        installed: str,
        fixed: str,
    ) -> VersionRelation:
        """Return the native APK version relationship."""

        for version in (installed, fixed):
            if (
                not version
                or version.startswith("-")
                or any(char.isspace() for char in version)
                or "\x00" in version
            ):
                raise ValueError("Invalid APK version")

        if fixed == "0":
            raise ValueError("Special advisory version requires review")

        key = (installed, fixed)

        if key in self._cache:
            self._cache.move_to_end(key)
            return self._cache[key]

        self._run_version_command("-c", installed, fixed)
        output = self._run_version_command("-t", installed, fixed)

        try:
            relation = VersionRelation(output)
        except ValueError as exc:
            raise VersionComparisonError("Unexpected APK comparison result") from exc

        self._cache[key] = relation

        if len(self._cache) > self._cache_size:
            self._cache.popitem(last=False)

        return relation

    def _run_version_command(
        self,
        mode: Literal["-c", "-t"],
        installed: str,
        fixed: str,
    ) -> str:
        """Execute a native APK version operation."""
        try:
            result = subprocess.run(
                [
                    *self._command,
                    "version",
                    mode,
                    installed,
                    fixed,
                ],
                shell=False,  # nosec B603
                capture_output=True,
                text=True,
                check=True,
                timeout=self._timeout,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            message = (
                "Native APK version validation failed"
                if mode == "-c"
                else "Native APK comparison failed"
            )
            raise VersionComparisonError(message) from exc

        return result.stdout.strip()
