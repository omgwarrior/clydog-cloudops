"""Parse and validate Alpine installed package inventory."""

from pathlib import Path

from cloudops.security.models import InstalledPackage


class ApkInventory:
    """Load installed packages from an APK database."""

    _metadata_fields = {"P", "V", "o", "A", "T", "S", "I", "D"}

    @classmethod
    def from_file(cls, path: Path) -> tuple[InstalledPackage, ...]:
        """Read an installed package database."""
        return cls.parse(path.read_text(encoding="utf-8"))

    @classmethod
    def parse(cls, content: str) -> tuple[InstalledPackage, ...]:
        """Parse package records and validate metadata."""

        packages: list[InstalledPackage] = []
        names: set[str] = set()

        normalized = content.replace("\r\n", "\n")

        for block in normalized.split("\n\n"):
            if not block.strip():
                continue

            fields: dict[str, str] = {}

            for line in block.splitlines():
                key, separator, value = line.partition(":")

                if not separator:
                    raise ValueError("Malformed APK record")

                if key not in cls._metadata_fields:
                    continue

                if key in fields:
                    raise ValueError(f"Duplicate APK metadata field: {key}")

                fields[key] = value.strip()

            for key in ("P", "V", "A"):
                if not fields.get(key):
                    raise ValueError(f"Missing APK metadata field: {key}")

            name = fields["P"]

            if name in names:
                raise ValueError(f"Duplicate APK package: {name}")

            origin = fields.get("o") or None

            virtual = (
                name.startswith(".")
                and fields.get("T") == "virtual meta package"
                and fields.get("S") == "0"
                and fields.get("I") == "0"
                and origin is None
            )

            if origin is None and not virtual:
                raise ValueError(f"Missing source origin: {name}")

            packages.append(
                InstalledPackage(
                    name=name,
                    version=fields["V"],
                    origin=origin,
                    architecture=fields["A"],
                    virtual=virtual,
                    dependencies=tuple(fields.get("D", "").split()),
                )
            )

            names.add(name)

        if not packages:
            raise ValueError("Empty APK inventory")

        return tuple(packages)
