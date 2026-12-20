"""Generate and enforce Alpine advisory security evidence."""

import argparse
import hashlib
import json
import re
import sys
import tarfile
from collections import Counter
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cloudops.security.advisory_database import AdvisoryDatabase
from cloudops.security.advisory_policy import AdvisoryPolicy
from cloudops.security.advisory_reconciler import AdvisoryReconciler
from cloudops.security.apk_inventory import ApkInventory
from cloudops.security.evidence_serialization import normalize_evidence
from cloudops.security.version_comparator import ApkVersionComparator


def digest(path: Path) -> str:
    """Calculate an artifact SHA-256 digest."""

    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_blob(
    archive: tarfile.TarFile,
    identity: str,
) -> dict[str, Any]:
    """Read and verify OCI metadata."""

    if not re.fullmatch(r"sha256:[a-f0-9]{64}", identity):
        raise ValueError("Invalid OCI digest")

    path = "blobs/sha256/" + identity.split(":")[1]

    members = [member for member in archive.getmembers() if member.name == path]

    if len(members) != 1 or not members[0].isfile():
        raise ValueError("Invalid OCI metadata member")

    stream = archive.extractfile(members[0])

    if stream is None:
        raise ValueError("Missing OCI metadata")

    raw = stream.read()

    if "sha256:" + hashlib.sha256(raw).hexdigest() != identity:
        raise ValueError("OCI metadata digest mismatch")

    data = json.loads(raw)

    if not isinstance(data, dict):
        raise ValueError("Invalid OCI metadata")

    return data


def verify_runtime(
    archive_path: Path,
    runtime_id: str,
    expected: str,
) -> None:
    """Bind the running image to the archived configuration."""

    if runtime_id == expected:
        return

    with tarfile.open(archive_path, "r:*") as archive:
        descriptor = read_blob(archive, runtime_id)

        if "manifests" in descriptor:
            manifests = [
                entry
                for entry in descriptor["manifests"]
                if entry.get("platform", {}).get("os") == "linux"
                and entry.get("platform", {}).get("architecture") == "amd64"
            ]

            if len(manifests) != 1:
                raise ValueError("Unexpected OCI platform")

            descriptor = read_blob(
                archive,
                manifests[0]["digest"],
            )

        if descriptor["config"]["digest"] != expected:
            raise ValueError("Runtime configuration identity mismatch")


def evaluate(args: argparse.Namespace) -> int:
    """Generate evidence and enforce the advisory policy."""

    root = args.evidence_dir

    verify_runtime(
        args.archive,
        args.runtime_image_id,
        args.expected_image_id,
    )

    scan = json.loads(args.scan_report.read_text())

    if (
        scan["Metadata"]["ImageID"] != args.expected_image_id
        or scan["Metadata"]["OS"]["Family"] != "alpine"
        or not scan["Metadata"]["OS"]["Name"].startswith("3.25.")
    ):
        raise ValueError("Unsupported image or scan identity mismatch")

    packages = ApkInventory.from_file(root / "apk-installed.db")

    databases = []
    snapshots = []

    for repository in ("main", "community"):
        path = root / f"alpine-{repository}-secdb.json"

        database = AdvisoryDatabase.from_file(
            path,
            release_branch="3.25",
            repository=repository,
        )

        databases.append(database)

        snapshots.append(
            {
                "repository": repository,
                "sha256": digest(path),
                "normalized_advisories": database.count,
            }
        )

    database = AdvisoryDatabase.merge(*databases)

    comparator = ApkVersionComparator(
        command=(
            "/usr/bin/docker",
            "exec",
            args.container_id,
            "/sbin/apk",
        )
    )

    results = AdvisoryReconciler(database, comparator).reconcile(packages)

    assessments = [assessment for result in results for assessment in result.advisories]

    report = {
        "schema_version": 1,
        "generated_at": datetime.now(UTC).isoformat(),
        "scope": "alpine_os_packages_only",
        "image": {
            "configuration_digest": args.expected_image_id,
            "runtime_image_id": args.runtime_image_id,
            "archive_sha256": digest(args.archive),
        },
        "inventory_sha256": digest(root / "apk-installed.db"),
        "trivy_report_sha256": digest(args.scan_report),
        "advisory_snapshots": snapshots,
        "summary": {
            "installed_packages": len(packages),
            "assessed_packages": len(results),
            "package_statuses": dict(
                Counter(result.status.value for result in results)
            ),
            "advisory_dispositions": dict(
                Counter(entry.disposition.value for entry in assessments)
            ),
            "advisory_assessments": len(assessments),
        },
        "packages": [asdict(result) for result in results],
        "production_release_authorized": False,
    }

    decision = AdvisoryPolicy.evaluate(
        normalize_evidence(report),
        expected_image_id=args.expected_image_id,
        expected_package_count=len(packages),
    )

    report["policy_decision"] = asdict(decision)

    output = root / "advisory-reconciliation.json"

    with output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")

    print(json.dumps(asdict(decision), indent=2))

    return 0 if decision.advisory_policy_passed else 1


def main() -> int:
    """Execute the mandatory Alpine advisory gate."""

    parser = argparse.ArgumentParser()

    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--scan-report", type=Path, required=True)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--container-id", required=True)
    parser.add_argument("--runtime-image-id", required=True)
    parser.add_argument("--expected-image-id", required=True)

    try:
        return evaluate(parser.parse_args())
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as exc:
        print(f"Advisory gate error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
