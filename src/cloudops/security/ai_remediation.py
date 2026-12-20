"""Governed AI-assisted security remediation."""

import argparse
import hashlib
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

import httpx

from cloudops.security.apk_inventory import ApkInventory
from cloudops.security.intelligence_policy import evaluate


def verify_evidence(directory: Path) -> set[str]:
    """Verify the security evidence manifest."""

    verified: set[str] = set()

    for line in (directory / "evidence.sha256").read_text().splitlines():
        digest, filename = line.split("  ", 1)

        name = Path(filename).name
        path = directory / name

        if name in verified or path.is_symlink():
            raise ValueError("Invalid evidence identity")

        with path.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()

        if actual != digest:
            raise ValueError(f"Evidence checksum mismatch: {name}")

        verified.add(name)

    required = {
        "advisory-reconciliation.json",
        "source-reconciliation.json",
        "osv-assessment.json",
        "intelligence-decision.json",
        "release-gate.json",
        "apk-installed.db",
    }

    if not required.issubset(verified):
        raise ValueError("Incomplete security evidence")

    return verified


def build_candidates(
    advisory: dict[str, Any],
    source: dict[str, Any],
    osv: dict[str, Any],
    source_blocked: set[str],
    osv_blocked: set[str],
) -> list[dict[str, Any]]:
    """Create evidence-grounded remediation candidates."""

    sources = {item["package"]: item for item in source["packages"]}

    osv_packages = {
        name: item for item in osv["packages"] for name in item["binary_packages"]
    }

    groups: dict[tuple[str, str], dict[str, Any]] = {}

    for item in advisory["packages"]:
        package = item["package"]

        if package["virtual"]:
            continue

        name = package["name"]
        origin = package["origin"]
        version = package["version"]

        blocked = (
            item["status"]
            in {
                "requires_review",
                "no_advisory_entry",
            }
            or name in source_blocked
            or name in osv_blocked
        )

        if not blocked:
            continue

        record = groups.setdefault(
            (origin, version),
            {
                "origin": origin,
                "version": version,
                "packages": set(),
                "actions": set(),
                "advisories": set(),
                "osv_findings": set(),
            },
        )

        record["packages"].add(name)

        if item["status"] == "no_advisory_entry":
            record["actions"].add("investigate_coverage_gap")

        for entry in item["advisories"]:
            if entry["requires_review"]:
                finding = entry["advisory"]

                record["advisories"].add(
                    (
                        finding["identifier"],
                        finding["fixed_version"],
                        entry["disposition"],
                    )
                )

                record["actions"].add(entry["disposition"])

        if name in source_blocked:
            record["actions"].add(
                "review_source_evidence:" + sources[name]["source_metadata_status"]
            )

        if name in osv_blocked:
            record["actions"].add("review_osv:" + osv_packages[name]["status"])

        record["osv_findings"].update(osv_packages[name]["installed_version_findings"])

    return [
        {
            "candidate_id": f"R{index:03d}",
            **{
                key: sorted(value) if isinstance(value, set) else value
                for key, value in record.items()
            },
        }
        for index, (_, record) in enumerate(sorted(groups.items()), start=1)
    ]


def validate_selection(
    document: object,
    allowed: set[str],
    count: int,
) -> list[str]:
    """Reject AI selections outside the verified candidate catalog."""

    if not isinstance(document, dict):
        raise ValueError("Invalid AI response")

    if set(document) != {"priority_ids"}:
        raise ValueError("Unexpected AI response fields")

    priorities = document["priority_ids"]

    if (
        not isinstance(priorities, list)
        or len(priorities) != count
        or not all(isinstance(item, str) for item in priorities)
        or len(set(priorities)) != count
        or not set(priorities).issubset(allowed)
    ):
        raise ValueError("Invalid AI candidate selection")

    return priorities


def prioritize(
    client: httpx.Client,
    candidates: list[dict[str, Any]],
    model: str,
) -> list[str]:
    """Request structured prioritization from a local model."""

    if not candidates:
        raise ValueError("No remediation candidates available")

    allowed = {item["candidate_id"] for item in candidates}

    count = min(5, len(allowed))

    schema = {
        "type": "object",
        "properties": {
            "priority_ids": {
                "type": "array",
                "items": {
                    "type": "string",
                    "enum": sorted(allowed),
                },
                "minItems": count,
                "maxItems": count,
                "uniqueItems": True,
            },
        },
        "required": ["priority_ids"],
        "additionalProperties": False,
    }

    response = client.post(
        "/api/chat",
        json={
            "model": model,
            "stream": False,
            "think": False,
            "format": schema,
            "options": {
                "temperature": 0,
                "num_predict": 256,
            },
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Rank remediation candidates using only supplied evidence. "
                        "Prioritize conflicting records and published fixes. "
                        "Return only candidate IDs. "
                        "Do not invent findings or authorize changes."
                    ),
                },
                {
                    "role": "user",
                    "content": json.dumps(candidates),
                },
            ],
        },
    )

    response.raise_for_status()

    document = json.loads(response.json()["message"]["content"])

    return validate_selection(document, allowed, count)


def enforce_required_priorities(
    priorities: list[str],
    candidates: list[dict[str, Any]],
) -> tuple[list[str], list[str]]:
    """Prevent AI ranking from hiding mandatory review items."""

    mandatory_actions = {
        "below_published_fix",
        "overlapping_fix_records",
        "comparison_failed",
        "review_osv:potentially_affected",
        "review_osv:inconsistent_osv_results",
    }

    required = sorted(
        item["candidate_id"]
        for item in candidates
        if mandatory_actions.intersection(item.get("actions", []))
    )

    if len(required) > len(priorities):
        raise ValueError("Mandatory reviews exceed shortlist capacity")

    optional = [identifier for identifier in priorities if identifier not in required]

    result = required + optional[: len(priorities) - len(required)]

    return result, required


def prioritize_with_tool(
    client: httpx.Client,
    candidates: list[dict[str, Any]],
    model: str,
) -> tuple[list[str], list[dict[str, Any]]]:
    """Run a bounded, read-only agent workflow."""

    if not candidates:
        raise ValueError("Empty candidate catalog")

    catalog = {item["candidate_id"]: item for item in candidates}

    allowed = set(catalog)
    count = min(5, len(allowed))

    selection = {
        "type": "array",
        "items": {
            "type": "string",
            "enum": sorted(allowed),
        },
        "minItems": count,
        "maxItems": count,
        "uniqueItems": True,
    }

    tool = {
        "type": "function",
        "function": {
            "name": "inspect_candidates",
            "description": "Read verified details for selected candidates.",
            "parameters": {
                "type": "object",
                "properties": {"candidate_ids": selection},
                "required": ["candidate_ids"],
                "additionalProperties": False,
            },
        },
    }

    overview = [
        {
            "candidate_id": item["candidate_id"],
            "origin": item["origin"],
            "actions": item["actions"],
        }
        for item in candidates
    ]

    messages: list[dict[str, Any]] = [
        {
            "role": "system",
            "content": (
                "You are a read-only security investigation agent. "
                "Call inspect_candidates exactly once with the "
                f"{count} highest-priority candidate IDs. "
                "Prioritize conflicting records and published fixes. "
                "Never execute remediation."
            ),
        },
        {
            "role": "user",
            "content": json.dumps(overview),
        },
    ]

    response = client.post(
        "/api/chat",
        json={
            "model": model,
            "stream": False,
            "think": False,
            "tools": [tool],
            "messages": messages,
            "options": {"temperature": 0},
        },
    )

    response.raise_for_status()

    message = response.json()["message"]
    calls = message.get("tool_calls", [])

    if not isinstance(calls, list) or len(calls) != 1:
        raise ValueError("Expected exactly one inspection tool call")

    function = calls[0]["function"]

    if function["name"] != "inspect_candidates":
        raise ValueError("Unauthorized agent tool")

    arguments = function["arguments"]

    if not isinstance(arguments, dict):
        raise ValueError("Invalid tool arguments")

    if set(arguments) != {"candidate_ids"}:
        raise ValueError("Invalid tool arguments")

    requested = validate_selection(
        {"priority_ids": arguments["candidate_ids"]},
        allowed,
        count,
    )

    inspected, required = enforce_required_priorities(requested, candidates)

    evidence = [catalog[item] for item in inspected]

    messages.append(message)

    messages.append(
        {
            "role": "tool",
            "tool_name": "inspect_candidates",
            "content": json.dumps(
                {
                    "requested_ids": requested,
                    "policy_required_ids": required,
                    "inspected_candidates": evidence,
                }
            ),
        }
    )

    messages.append(
        {
            "role": "user",
            "content": (
                "Rank the inspected candidates. Return only the "
                "priority_ids JSON object using inspected IDs."
            ),
        }
    )

    response = client.post(
        "/api/chat",
        json={
            "model": model,
            "stream": False,
            "think": False,
            "format": {
                "type": "object",
                "properties": {
                    "priority_ids": {
                        **selection,
                        "items": {
                            "type": "string",
                            "enum": inspected,
                        },
                    },
                },
                "required": ["priority_ids"],
                "additionalProperties": False,
            },
            "messages": messages,
            "options": {"temperature": 0, "num_predict": 256},
        },
    )

    response.raise_for_status()

    result = json.loads(response.json()["message"]["content"])

    model_order = validate_selection(result, set(inspected), count)

    priorities, _ = enforce_required_priorities(model_order, candidates)

    return priorities, [
        {
            "tool": "inspect_candidates",
            "candidate_ids": inspected,
            "model_requested_ids": requested,
            "mandatory_priority_ids": required,
            "model_ranked_ids": model_order,
            "result_count": len(evidence),
            "execution_authorized": False,
        }
    ]


def main() -> int:
    parser = argparse.ArgumentParser()

    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--expected-image-id", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--model", default="qwen3:8b")
    parser.add_argument("--agent", action="store_true")

    args = parser.parse_args()

    directory = args.evidence_dir

    verified = verify_evidence(directory)

    print("Verified evidence files:", len(verified))

    advisory = json.loads((directory / "advisory-reconciliation.json").read_text())

    source = json.loads((directory / "source-reconciliation.json").read_text())

    osv = json.loads((directory / "osv-assessment.json").read_text())

    inventory = ApkInventory.from_file(directory / "apk-installed.db")

    decision = evaluate(
        advisory,
        source,
        osv,
        expected_image_id=args.expected_image_id,
        expected_package_count=len(inventory),
    )

    expected = {(p.name, p.origin, p.version, p.virtual) for p in inventory}

    reported = {
        (
            item["package"]["name"],
            item["package"]["origin"],
            item["package"]["version"],
            item["package"]["virtual"],
        )
        for item in advisory["packages"]
    }

    if expected != reported:
        raise ValueError("Runtime inventory mismatch")

    normalized = json.loads(json.dumps(asdict(decision)))

    stored = json.loads((directory / "intelligence-decision.json").read_text())

    if normalized != stored:
        raise ValueError("Security decision mismatch")

    if decision.intelligence_gate_passed:
        raise ValueError("Expected a blocked security decision")

    candidates = build_candidates(
        advisory,
        source,
        osv,
        set(decision.source_blocked_packages),
        set(decision.osv_blocked_packages),
    )

    print("Verified remediation candidates:", len(candidates))

    with httpx.Client(
        base_url="http://127.0.0.1:11434",
        timeout=120,
        trust_env=False,
        follow_redirects=False,
    ) as client:
        if args.agent:
            priorities, trace = prioritize_with_tool(client, candidates, args.model)
        else:
            priorities = prioritize(client, candidates, args.model)
            trace = []

    indexed = {item["candidate_id"]: item for item in candidates}

    report = {
        "schema_version": 1,
        "model": args.model,
        "agent_mode": args.agent,
        "tool_trace": trace,
        "image": advisory["image"],
        "security_decision": normalized,
        "candidates": candidates,
        "prioritized_review": [indexed[identifier] for identifier in priorities],
        "execution_authorized": False,
        "production_release_authorized": False,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)

    args.output.write_text(json.dumps(report, indent=2) + "\n")

    print("\n=== Verified AI Remediation Priorities ===")

    for identifier in priorities:
        item = indexed[identifier]

        print(
            identifier,
            item["origin"],
            item["version"],
            ",".join(item["actions"]),
        )

    print("\nEvidence:", args.output)
    print("Execution authorized: False")
    print("Production release authorized: False")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
