"""Load and normalize Alpine security advisory databases."""

import json
from collections import defaultdict
from pathlib import Path

from cloudops.security.models import Advisory


class AdvisoryDatabase:
    """Validated upstream security advisory collection."""

    def __init__(self, advisories: tuple[Advisory, ...]) -> None:
        index: dict[str, list[Advisory]] = defaultdict(list)

        for advisory in dict.fromkeys(advisories):
            index[advisory.origin].append(advisory)

        self._index = {origin: tuple(entries) for origin, entries in index.items()}

    @classmethod
    def from_file(
        cls,
        path: Path,
        *,
        release_branch: str,
        repository: str,
    ) -> "AdvisoryDatabase":
        """Load and validate a JSON advisory database."""

        data = json.loads(path.read_text(encoding="utf-8"))

        if not isinstance(data, dict):
            raise ValueError("Invalid advisory database")

        if repository not in {"main", "community"}:
            raise ValueError("Unsupported repository")

        if data.get("distroversion") != f"v{release_branch}":
            raise ValueError("Unexpected distribution")

        if data.get("reponame") != repository:
            raise ValueError("Unexpected repository")

        packages = data.get("packages")

        if not isinstance(packages, list) or not packages:
            raise ValueError("Missing advisory packages")

        advisories: list[Advisory] = []

        for entry in packages:
            if not isinstance(entry, dict):
                raise ValueError("Invalid package entry")

            package = entry.get("pkg")

            if not isinstance(package, dict):
                raise ValueError("Invalid package metadata")

            origin = package.get("name")

            if not isinstance(origin, str) or not origin.strip():
                raise ValueError("Missing package origin")

            fixes = package.get("secfixes", {})

            if not isinstance(fixes, dict):
                raise ValueError("Invalid security fixes")

            for version, identifiers in fixes.items():
                if not isinstance(version, str) or not version.strip():
                    raise ValueError("Invalid fixed version")

                if not isinstance(identifiers, list) or not identifiers:
                    raise ValueError("Invalid advisory identifiers")

                for identifier in identifiers:
                    if not isinstance(identifier, str) or not identifier.strip():
                        raise ValueError("Invalid advisory identifier")

                    advisories.append(
                        Advisory(
                            origin=origin,
                            repository=repository,
                            identifier=identifier,
                            fixed_version=version,
                        )
                    )

        return cls(tuple(advisories))

    def for_origin(self, origin: str) -> tuple[Advisory, ...]:
        """Return advisories associated with a source package."""
        return self._index.get(origin, ())

    @property
    def count(self) -> int:
        """Return the number of normalized advisories."""
        return sum(len(entries) for entries in self._index.values())

    @classmethod
    def merge(cls, *databases: "AdvisoryDatabase") -> "AdvisoryDatabase":
        """Combine independently validated databases."""

        return cls(
            tuple(
                advisory
                for database in databases
                for entries in database._index.values()
                for advisory in entries
            )
        )
