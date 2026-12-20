"""Automated image-specific vulnerability intelligence collection."""

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

import httpx

from cloudops.security.advisory_policy import AdvisoryPolicy
from cloudops.security.apk_inventory import ApkInventory
from cloudops.security.vulnerability_intelligence import parse_apkbuild

GITHUB = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
OSV = "https://api.osv.dev/v1/querybatch"

MAX_RESPONSE = 16 * 1024 * 1024
MAX_PAGES = 20
BATCH_SIZE = 100


def save_json(path: Path, value: object) -> None:
    path.write_text(
        json.dumps(value, indent=2, allow_nan=False) + "\n",
        encoding="utf-8",
    )


def fetch(
    client: httpx.Client,
    url: str,
    path: Path,
    *,
    payload: dict[str, Any] | None = None,
    allow_missing: bool = False,
) -> bytes | None:
    method = "POST" if payload is not None else "GET"

    with client.stream(
        method,
        url,
        json=payload,
        follow_redirects=False,
        timeout=30.0,
    ) as response:
        if response.status_code == 404 and allow_missing:
            path.with_suffix(".missing").write_text("HTTP 404\n")
            return None

        response.raise_for_status()

        content = bytearray()

        for chunk in response.iter_bytes():
            content.extend(chunk)

            if len(content) > MAX_RESPONSE:
                raise ValueError("Upstream response exceeds size limit")

    result = bytes(content)
    path.write_bytes(result)

    return result


def source_metadata(
    content: str,
    origin: str,
) -> tuple[str, str, set[tuple[str, str]]]:
    if re.search(r"^#[ \t]*secfixes:[ \t]*$", content, re.MULTILINE):
        parsed = parse_apkbuild(content)

        if parsed.origin != origin:
            raise ValueError("Source package identity mismatch")

        return parsed.version, "secfixes_parsed", set(parsed.records)

    fields = {}

    for key in ("pkgname", "pkgver", "pkgrel"):
        values = re.findall(
            rf"^{key}=([A-Za-z0-9_.+-]+)$",
            content,
            re.MULTILINE,
        )

        if len(values) != 1:
            raise ValueError(f"Unresolved source metadata: {key}")

        fields[key] = values[0]

    if fields["pkgname"] != origin:
        raise ValueError("Source package identity mismatch")

    return (
        f"{fields['pkgver']}-r{fields['pkgrel']}",
        "no_secfixes_section",
        set(),
    )


def collect_osv(
    client: httpx.Client,
    queries: list[dict[str, Any]],
    directory: Path,
) -> list[set[str]]:
    findings: list[set[str]] = [set() for _ in queries]
    tokens: set[tuple[int, str]] = set()
    page = 0

    for start in range(0, len(queries), BATCH_SIZE):
        pending = list(
            enumerate(
                queries[start : start + BATCH_SIZE],
                start=start,
            )
        )

        for _ in range(MAX_PAGES):
            if not pending:
                break

            page += 1

            payload = {
                "queries": [query for _, query in pending],
            }

            save_json(
                directory / f"osv-request-{page}.json",
                payload,
            )

            raw = fetch(
                client,
                OSV,
                directory / f"osv-response-{page}.json",
                payload=payload,
            )

            document = json.loads(raw or b"")
            results = document.get("results")

            if not isinstance(results, list) or len(results) != len(pending):
                raise ValueError("Invalid OSV response cardinality")

            following = []

            for (index, _query), result in zip(
                pending,
                results,
                strict=True,
            ):
                vulnerabilities = result.get("vulns", [])

                if not isinstance(vulnerabilities, list):
                    raise ValueError("Invalid OSV vulnerability records")

                for vulnerability in vulnerabilities:
                    identifier = vulnerability["id"]

                    if not isinstance(identifier, str) or not identifier:
                        raise ValueError("Invalid OSV identifier")

                    findings[index].add(identifier)

                token = result.get("next_page_token")

                if token is not None:
                    if not isinstance(token, str) or not token:
                        raise ValueError("Invalid OSV pagination token")

                    if (index, token) in tokens:
                        raise ValueError("Repeated OSV pagination token")

                    tokens.add((index, token))

                    following.append(
                        (
                            index,
                            {**queries[index], "page_token": token},
                        )
                    )

            pending = following

        if pending:
            raise ValueError("OSV pagination limit exceeded")

    return findings


def collect(
    client: httpx.Client,
    directory: Path,
    branch: str,
    expected_image_id: str,
) -> None:
    if not re.fullmatch(r"[0-9]+\.[0-9]+", branch):
        raise ValueError("Invalid Alpine release branch")

    advisory = json.loads((directory / "advisory-reconciliation.json").read_text())

    inventory = ApkInventory.from_file(directory / "apk-installed.db")

    AdvisoryPolicy.evaluate(
        advisory,
        expected_image_id=expected_image_id,
        expected_package_count=len(inventory),
    )

    actual = {(p.name, p.origin, p.version, p.virtual) for p in inventory}

    reported = {
        (
            item["package"]["name"],
            item["package"]["origin"],
            item["package"]["version"],
            item["package"]["virtual"],
        )
        for item in advisory["packages"]
    }

    if actual != reported:
        raise ValueError("Advisory inventory differs from runtime inventory")

    packages = [item for item in advisory["packages"] if not item["package"]["virtual"]]

    origins = sorted({item["package"]["origin"] for item in packages})

    if not origins or not all(
        isinstance(origin, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]*", origin)
        for origin in origins
    ):
        raise ValueError("Invalid source package inventory")

    ref = f"refs/heads/{branch}-stable"

    raw = fetch(
        client,
        f"{GITHUB}/repos/alpinelinux/aports/git/ref/heads/{branch}-stable",
        directory / "aports-reference.json",
    )

    reference = json.loads(raw or b"")
    revision = reference["object"]["sha"]

    if (
        reference["ref"] != ref
        or reference["object"]["type"] != "commit"
        or not re.fullmatch(r"[0-9a-f]{40}", revision)
    ):
        raise ValueError("Invalid upstream source revision")

    sources = {}

    for origin in origins:
        candidates = []

        for repository in ("main", "community"):
            content = fetch(
                client,
                f"{RAW}/alpinelinux/aports/{revision}/{repository}/{origin}/APKBUILD",
                directory / f"{repository}-{origin}.APKBUILD",
                allow_missing=True,
            )

            if content is not None:
                candidates.append(
                    (
                        repository,
                        source_metadata(content.decode("utf-8"), origin),
                    )
                )

        if len(candidates) != 1:
            raise ValueError(f"Unresolved source repository: {origin}")

        sources[origin] = candidates[0]

    source_results = []
    groups: dict[tuple[str, str], list[str]] = defaultdict(list)

    for item in packages:
        package = item["package"]
        name = package["name"]
        origin = package["origin"]
        version = package["version"]

        repository, source_details = sources[origin]
        source_version, status, records = source_details

        database = {
            (
                entry["advisory"]["fixed_version"],
                entry["advisory"]["identifier"],
            )
            for entry in item["advisories"]
        }

        if any(
            entry["advisory"]["repository"] != repository
            for entry in item["advisories"]
        ):
            raise ValueError("Advisory source repository mismatch")

        source_results.append(
            {
                "package": name,
                "origin": origin,
                "repository": repository,
                "installed_version": version,
                "source_version": source_version,
                "source_version_matches": source_version == version,
                "source_metadata_status": status,
                "source_only_records": sorted(records - database),
                "database_only_records": sorted(database - records),
            }
        )

        groups[(origin, version)].append(name)

    metadata: dict[str, Any] = {
        "schema_version": 1,
        "image": advisory["image"],
        "production_release_authorized": False,
    }

    save_json(
        directory / "source-reconciliation.json",
        {
            **metadata,
            "source_revision": revision,
            "packages": source_results,
        },
    )

    keys = sorted(groups)
    queries: list[dict[str, Any]] = []

    for origin, version in keys:
        package_query = {
            "name": origin,
            "ecosystem": f"Alpine:v{branch}",
        }

        queries.extend(
            [
                {"package": package_query, "version": version},
                {"package": package_query},
            ]
        )

    findings = collect_osv(client, queries, directory)
    osv_results = []

    for index, (origin, version) in enumerate(keys):
        installed = findings[index * 2]
        historical = findings[index * 2 + 1]

        if not installed.issubset(historical):
            status = "inconsistent_osv_results"
        elif installed:
            status = "potentially_affected"
        elif not historical:
            status = "no_historical_osv_records"
        else:
            status = "no_installed_version_matches"

        osv_results.append(
            {
                "origin": origin,
                "installed_version": version,
                "binary_packages": sorted(groups[(origin, version)]),
                "status": status,
                "installed_version_findings": sorted(installed),
                "historical_advisory_count": len(historical),
            }
        )

    save_json(
        directory / "osv-assessment.json",
        {
            **metadata,
            "packages": osv_results,
        },
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--release-branch", required=True)
    parser.add_argument("--expected-image-id", required=True)
    args = parser.parse_args()

    try:
        with httpx.Client(
            timeout=30.0,
            follow_redirects=False,
            trust_env=False,
        ) as client:
            collect(
                client,
                args.evidence_dir,
                args.release_branch,
                args.expected_image_id,
            )
    except (OSError, ValueError, KeyError, TypeError, httpx.HTTPError) as error:
        print(f"INTELLIGENCE COLLECTION FAILED: {error}", file=sys.stderr)
        return 2

    print("PASS: Image-specific intelligence evidence generated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
