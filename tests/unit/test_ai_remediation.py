"""Tests for AI remediation guardrails."""

import json

import httpx
import pytest

from cloudops.security.ai_remediation import (
    prioritize,
    validate_selection,
)


def test_valid_selection():
    assert validate_selection(
        {"priority_ids": ["R002", "R001"]},
        {"R001", "R002"},
        2,
    ) == ["R002", "R001"]


@pytest.mark.parametrize(
    "document",
    [
        None,
        {},
        {"priority_ids": ["invented"]},
        {"priority_ids": [123]},
        {"priority_ids": ["R001", "R001"]},
        {"priority_ids": []},
        {"priority_ids": ["R002"]},
        {
            "priority_ids": ["R001"],
            "production_release_authorized": True,
        },
    ],
)
def test_invalid_selection(document):
    with pytest.raises(ValueError):
        validate_selection(document, {"R001"}, 1)


def test_local_model_prioritization():
    def handler(request):
        payload = json.loads(request.content)

        assert request.url.path == "/api/chat"
        assert payload["stream"] is False

        return httpx.Response(
            200,
            json={
                "message": {
                    "content": '{"priority_ids":["R001"]}',
                },
            },
        )

    with httpx.Client(
        base_url="http://127.0.0.1:11434",
        transport=httpx.MockTransport(handler),
    ) as client:
        assert prioritize(
            client,
            [{"candidate_id": "R001"}],
            "qwen3:8b",
        ) == ["R001"]


@pytest.mark.parametrize(
    "mode",
    ["valid", "unknown_tool", "invented_id", "invalid_final"],
)
def test_agent_tool_workflow(mode):
    from cloudops.security.ai_remediation import prioritize_with_tool

    candidates = [
        {
            "candidate_id": "R001",
            "origin": "example",
            "actions": ["review"],
        }
    ]

    def handler(request):
        payload = json.loads(request.content)

        if "tools" in payload:
            return httpx.Response(
                200,
                json={
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "function": {
                                    "name": (
                                        "execute_shell"
                                        if mode == "unknown_tool"
                                        else "inspect_candidates"
                                    ),
                                    "arguments": {
                                        "candidate_ids": [
                                            "invented"
                                            if mode == "invented_id"
                                            else "R001"
                                        ],
                                    },
                                },
                            }
                        ],
                    },
                },
            )

        assert any(message["role"] == "tool" for message in payload["messages"])

        return httpx.Response(
            200,
            json={
                "message": {
                    "content": json.dumps(
                        {
                            "priority_ids": [
                                "invented" if mode == "invalid_final" else "R001"
                            ],
                        }
                    ),
                },
            },
        )

    with httpx.Client(
        base_url="http://127.0.0.1:11434",
        transport=httpx.MockTransport(handler),
    ) as client:
        if mode == "valid":
            priorities, trace = prioritize_with_tool(client, candidates, "qwen3:8b")

            assert priorities == ["R001"]
            assert trace[0]["tool"] == "inspect_candidates"
            assert trace[0]["execution_authorized"] is False
        else:
            with pytest.raises(ValueError):
                prioritize_with_tool(client, candidates, "qwen3:8b")


def test_mandatory_priority_override():
    from cloudops.security.ai_remediation import (
        enforce_required_priorities,
    )

    candidates = [
        {"candidate_id": "R001", "actions": ["review"]},
        {
            "candidate_id": "R002",
            "actions": ["overlapping_fix_records"],
        },
    ]

    result, required = enforce_required_priorities(["R001"], candidates)

    assert result == ["R002"]
    assert required == ["R002"]


def test_complete_local_workflow(tmp_path, monkeypatch):
    import hashlib
    import sys
    from dataclasses import asdict
    from types import SimpleNamespace

    from cloudops.security import ai_remediation as ai
    from cloudops.security.intelligence_policy import evaluate

    image = "sha256:" + "a" * 64

    metadata = {
        "schema_version": 1,
        "image": {"configuration_digest": image},
        "production_release_authorized": False,
    }

    package = {
        "name": "example",
        "version": "1.0-r0",
        "origin": "example",
        "virtual": False,
    }

    advisory = {
        **metadata,
        "scope": "alpine_os_packages_only",
        "packages": [
            {
                "package": package,
                "status": "no_advisory_entry",
                "advisories": [],
            }
        ],
        "summary": {
            "package_statuses": {"no_advisory_entry": 1},
            "installed_packages": 1,
            "assessed_packages": 1,
        },
    }

    source = {
        **metadata,
        "packages": [
            {
                "package": "example",
                "origin": "example",
                "installed_version": "1.0-r0",
                "source_version": "1.0-r0",
                "source_version_matches": True,
                "source_metadata_status": "no_secfixes_section",
                "source_only_records": [],
                "database_only_records": [],
            }
        ],
    }

    osv = {
        **metadata,
        "packages": [
            {
                "origin": "example",
                "installed_version": "1.0-r0",
                "binary_packages": ["example"],
                "status": "no_historical_osv_records",
                "installed_version_findings": [],
                "historical_advisory_count": 0,
            }
        ],
    }

    decision = evaluate(
        advisory,
        source,
        osv,
        expected_image_id=image,
        expected_package_count=1,
    )

    documents = {
        "advisory-reconciliation.json": advisory,
        "source-reconciliation.json": source,
        "osv-assessment.json": osv,
        "intelligence-decision.json": asdict(decision),
        "release-gate.json": {
            "security_gate_passed": False,
            "production_release_authorized": False,
        },
    }

    for name, document in documents.items():
        (tmp_path / name).write_text(json.dumps(document))

    (tmp_path / "apk-installed.db").write_text("fixture")

    manifest = []

    for path in sorted(tmp_path.iterdir()):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        manifest.append(f"{digest}  {path.name}")

    (tmp_path / "evidence.sha256").write_text("\n".join(manifest) + "\n")

    monkeypatch.setattr(
        ai.ApkInventory,
        "from_file",
        lambda path: (SimpleNamespace(**package),),
    )

    monkeypatch.setattr(
        ai,
        "prioritize_with_tool",
        lambda *args: (
            ["R001"],
            [{"tool": "inspect_candidates"}],
        ),
    )

    output = tmp_path / "review.json"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ai_remediation",
            "--evidence-dir",
            str(tmp_path),
            "--expected-image-id",
            image,
            "--output",
            str(output),
            "--agent",
        ],
    )

    assert ai.main() == 0

    result = json.loads(output.read_text())

    assert result["agent_mode"] is True
    assert result["execution_authorized"] is False
    assert result["production_release_authorized"] is False

    (tmp_path / "apk-installed.db").write_text("tampered")

    with pytest.raises(ValueError, match="checksum mismatch"):
        ai.verify_evidence(tmp_path)
