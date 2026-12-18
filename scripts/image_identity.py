"""Calculate the configuration identity of a Docker image archive."""

import argparse
import hashlib
import json
import re
import sys
import tarfile
from pathlib import Path


class DockerArchive:
    """Read and validate Docker image archive metadata."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def configuration_digest(self) -> str:
        with tarfile.open(self.path, "r:*") as archive:
            manifest_members = [
                member
                for member in archive.getmembers()
                if member.name == "manifest.json"
            ]

            if len(manifest_members) != 1:
                raise ValueError("Expected exactly one manifest member")

            manifest_member = manifest_members[0]

            if not manifest_member.isfile():
                raise ValueError("Invalid manifest archive member")

            manifest_file = archive.extractfile(manifest_member)

            if manifest_file is None:
                raise ValueError("Missing Docker archive manifest")

            manifest = json.load(manifest_file)

            if not isinstance(manifest, list) or len(manifest) != 1:
                raise ValueError("Expected exactly one image manifest")

            entry = manifest[0]

            if not isinstance(entry, dict):
                raise ValueError("Invalid image manifest")

            config_path = entry.get("Config")

            if not isinstance(config_path, str) or not re.fullmatch(
                r"(?:blobs/sha256/[a-f0-9]{64}|[a-f0-9]{64}\.json)",
                config_path,
            ):
                raise ValueError("Invalid image configuration path")

            config_members = [
                member for member in archive.getmembers() if member.name == config_path
            ]

            if len(config_members) != 1:
                raise ValueError("Expected exactly one configuration member")

            member = config_members[0]

            if not member.isfile():
                raise ValueError("Invalid configuration archive member")

            config_file = archive.extractfile(member)

            if config_file is None:
                raise ValueError("Missing image configuration")

            config_data = config_file.read()
            configuration = json.loads(config_data)

            if not isinstance(configuration, dict):
                raise ValueError("Invalid image configuration")

            digest = hashlib.sha256(config_data).hexdigest()

            declared_digest = Path(config_path).stem

            if digest != declared_digest:
                raise ValueError("Configuration digest mismatch")

            return f"sha256:{digest}"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Calculate Docker archive configuration identity"
    )
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()

    try:
        print(DockerArchive(args.archive).configuration_digest())
    except (OSError, ValueError, KeyError, tarfile.TarError) as error:
        print(f"Image identity error: {error}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
