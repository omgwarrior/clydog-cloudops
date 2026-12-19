"""Regression tests for automated vulnerability intelligence."""

import json
import sys
from types import SimpleNamespace

import httpx
import pytest

from cloudops.security import intelligence_collection as collector
from cloudops.security.intelligence_policy import evaluate

IMAGE = "sha256:" + "a" * 64
REVISION = "b" * 40
CVE = "CVE-2026-12345"

SOURCE = "pkgname=example\npkgver=1.0\npkgrel=0\n"

SECURITY_SOURCE = SOURCE + "# secfixes:\n" + "#   1.0-r0:\n" + f"#     - {CVE}\n"


def make_report():
    return {
        "schema_version": 1,
        "scope": "alpine_os_packages_only",
        "production_release_authorized": False,
        "image": {"configuration_digest": IMAGE},
        "packages": [
            {
                "package": {
                    "name": "example",
                    "origin": "example",
                    "version": "1.0-r0",
                    "virtual": False,
                },
                "status": "published_fixes_met",
                "advisories": [
                    {
                        "advisory": {
                            "identifier": CVE,
                            "repository": "main",
                            "fixed_version": "1.0-r0",
                        },
                        "requires_review": False,
                        "disposition": "published_fix_met",
                    }
                ],
            }
        ],
        "summary": {
            "package_statuses": {"published_fixes_met": 1},
            "installed_packages": 1,
            "assessed_packages": 1,
        },
    }


@pytest.mark.parametrize(
    ("mode", "passed"),
    [
        ("clean", True),
        ("affected", False),
        ("no_history", False),
        ("inconsistent", False),
        ("source_drift", False),
        ("no_secfixes", False),
    ],
)
def test_end_to_end_collection(tmp_path, monkeypatch, mode, passed):
    report = make_report()

    collector.save_json(
        tmp_path / "advisory-reconciliation.json",
        report,
    )

    inventory = (
        SimpleNamespace(
            name="example",
            origin="example",
            version="1.0-r0",
            virtual=False,
        ),
    )

    monkeypatch.setattr(
        collector.ApkInventory,
        "from_file",
        lambda path: inventory,
    )

    def handler(request):
        if request.url.host == "api.github.com":
            return httpx.Response(
                200,
                json={
                    "ref": "refs/heads/3.25-stable",
                    "object": {
                        "type": "commit",
                        "sha": REVISION,
                    },
                },
            )

        if request.url.host == "raw.githubusercontent.com":
            assert REVISION in request.url.path

            if "/community/" in request.url.path:
                return httpx.Response(404)

            content = SECURITY_SOURCE

            if mode == "source_drift":
                content = content.replace("pkgver=1.0", "pkgver=1.1")
            elif mode == "no_secfixes":
                content = SOURCE

            return httpx.Response(200, text=content)

        assert request.url.host == "api.osv.dev"

        queries = json.loads(request.content)["queries"]
        results = []

        for query in queries:
            versioned = "version" in query

            include = (
                mode in {"affected", "inconsistent"}
                if versioned
                else mode not in {"no_history", "inconsistent"}
            )

            results.append(
                {
                    "vulns": [{"id": CVE}] if include else [],
                }
            )

        return httpx.Response(200, json={"results": results})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        collector.collect(
            client,
            tmp_path,
            "3.25",
            IMAGE,
        )

    source = json.loads((tmp_path / "source-reconciliation.json").read_text())

    osv = json.loads((tmp_path / "osv-assessment.json").read_text())

    result = evaluate(
        report,
        source,
        osv,
        expected_image_id=IMAGE,
        expected_package_count=1,
    )

    assert result.intelligence_gate_passed is passed
    assert result.production_release_authorized is False


def test_osv_pagination(tmp_path):
    def handler(request):
        queries = json.loads(request.content)["queries"]

        if "page_token" in queries[0]:
            assert queries[0]["page_token"] == "next"

            return httpx.Response(
                200,
                json={
                    "results": [{"vulns": [{"id": "CVE-2026-22222"}]}],
                },
            )

        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "vulns": [{"id": CVE}],
                        "next_page_token": "next",
                    }
                ],
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = collector.collect_osv(
            client,
            [{"package": {"name": "example"}}],
            tmp_path,
        )

    assert result == [{CVE, "CVE-2026-22222"}]
    assert (tmp_path / "osv-response-2.json").is_file()


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ({"results": []}, "cardinality"),
        ({"results": [{"vulns": None}]}, "records"),
        ({"results": [{"vulns": [{"id": ""}]}]}, "identifier"),
        ({"results": [{"next_page_token": 123}]}, "token"),
        ({"results": [{"next_page_token": "repeat"}]}, "Repeated"),
    ],
)
def test_invalid_osv_response(tmp_path, document, message):
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=document))

    with httpx.Client(transport=transport) as client:
        with pytest.raises(ValueError, match=message):
            collector.collect_osv(
                client,
                [{"package": {"name": "example"}}],
                tmp_path,
            )


def test_response_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(collector, "MAX_RESPONSE", 2)

    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, content=b"large")
    )

    with httpx.Client(transport=transport) as client:
        with pytest.raises(ValueError, match="size limit"):
            collector.fetch(
                client,
                collector.OSV,
                tmp_path / "response.json",
            )


def test_upstream_http_failure(tmp_path):
    transport = httpx.MockTransport(lambda request: httpx.Response(503))

    with httpx.Client(transport=transport) as client:
        with pytest.raises(httpx.HTTPStatusError):
            collector.fetch(
                client,
                collector.OSV,
                tmp_path / "response.json",
            )


@pytest.mark.parametrize("content", ["", SOURCE, SECURITY_SOURCE])
def test_invalid_source(content):
    with pytest.raises(ValueError):
        collector.source_metadata(content, "different-package")


@pytest.mark.parametrize("failed", [False, True])
def test_cli(tmp_path, monkeypatch, failed):
    def run(*args):
        if failed:
            raise ValueError("Evidence unavailable")

    monkeypatch.setattr(collector, "collect", run)

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "intelligence_collection.py",
            "--evidence-dir",
            str(tmp_path),
            "--release-branch",
            "3.25",
            "--expected-image-id",
            IMAGE,
        ],
    )

    assert collector.main() == (2 if failed else 0)


def test_osv_pagination_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(collector, "MAX_PAGES", 1)

    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={
                "results": [{"next_page_token": "next"}],
            },
        )
    )

    with httpx.Client(transport=transport) as client:
        with pytest.raises(ValueError, match="pagination limit"):
            collector.collect_osv(client, [{}], tmp_path)


def test_osv_multiple_batches(tmp_path, monkeypatch):
    monkeypatch.setattr(collector, "BATCH_SIZE", 1)

    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={
                "results": [{"vulns": [{"id": CVE}]}],
            },
        )
    )

    with httpx.Client(transport=transport) as client:
        result = collector.collect_osv(
            client,
            [{}, {}],
            tmp_path,
        )

    assert result == [{CVE}, {CVE}]
    assert (tmp_path / "osv-response-2.json").is_file()


@pytest.mark.parametrize(
    ("mode", "message"),
    [
        ("branch", "Invalid Alpine release branch"),
        ("inventory", "inventory differs"),
        ("origin", "Invalid source package inventory"),
        ("revision", "Invalid upstream source revision"),
        ("missing", "Unresolved source repository"),
        ("ambiguous", "Unresolved source repository"),
        ("repository", "Advisory source repository mismatch"),
    ],
)
def test_collection_rejected(tmp_path, monkeypatch, mode, message):
    report = make_report()

    if mode == "origin":
        report["packages"][0]["package"]["origin"] = "../invalid"

    collector.save_json(
        tmp_path / "advisory-reconciliation.json",
        report,
    )

    package = report["packages"][0]["package"]

    inventory = (
        SimpleNamespace(
            name=package["name"],
            origin=package["origin"],
            version=("99.0-r0" if mode == "inventory" else package["version"]),
            virtual=False,
        ),
    )

    monkeypatch.setattr(
        collector.ApkInventory,
        "from_file",
        lambda path: inventory,
    )

    def handler(request):
        if request.url.host == "api.github.com":
            return httpx.Response(
                200,
                json={
                    "ref": "refs/heads/3.25-stable",
                    "object": {
                        "type": "commit",
                        "sha": ("invalid" if mode == "revision" else REVISION),
                    },
                },
            )

        assert request.url.host == "raw.githubusercontent.com"

        if mode == "missing":
            return httpx.Response(404)

        if mode == "repository":
            if "/main/" in request.url.path:
                return httpx.Response(404)
        elif mode != "ambiguous":
            if "/community/" in request.url.path:
                return httpx.Response(404)

        return httpx.Response(200, text=SECURITY_SOURCE)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(ValueError, match=message):
            collector.collect(
                client,
                tmp_path,
                "invalid" if mode == "branch" else "3.25",
                IMAGE,
            )


def test_module_entrypoint(tmp_path, monkeypatch):
    import runpy

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "intelligence_collection.py",
            "--evidence-dir",
            str(tmp_path),
            "--release-branch",
            "3.25",
            "--expected-image-id",
            IMAGE,
        ],
    )

    with pytest.raises(SystemExit) as error:
        runpy.run_module(
            "cloudops.security.intelligence_collection",
            run_name="__main__",
        )

    assert error.value.code == 2
