"""Governed AI-assisted synthetic incident triage."""

import hashlib
import json
from pathlib import Path

import httpx


def review():
    source = Path("artifacts/sre-lab/assessment.json")
    baseline = json.loads(source.read_text())

    if baseline["assessment_passed"] is not True:
        raise ValueError("Baseline assessment requires review")

    simulated = {
        "scope": "simulated_incident",
        "nodes": 3,
        "ready_nodes": 2,
        "successful_requests": 16,
        "requests": 20,
        "availability_percent": 80.0,
        "p95_latency_ms": 750,
    }

    findings = [
        {
            "id": "SRE001",
            "finding": "Kubernetes node readiness degraded",
            "action": "Inspect node conditions and events",
        },
        {
            "id": "SRE002",
            "finding": "Synthetic request success degraded",
            "action": "Inspect HTTP error telemetry",
        },
        {
            "id": "SRE003",
            "finding": "Synthetic latency increased",
            "action": "Inspect request latency and resource metrics",
        },
    ]

    allowed = [item["id"] for item in findings]

    schema = {
        "type": "object",
        "properties": {
            "prioritized_ids": {
                "type": "array",
                "items": {
                    "type": "string",
                    "enum": allowed,
                },
                "minItems": len(allowed),
                "maxItems": len(allowed),
                "uniqueItems": True,
            },
        },
        "required": ["prioritized_ids"],
        "additionalProperties": False,
    }

    with httpx.Client(
        base_url="http://127.0.0.1:11434",
        timeout=120,
        trust_env=False,
        follow_redirects=False,
    ) as client:
        response = client.post(
            "/api/chat",
            json={
                "model": "qwen3:8b",
                "stream": False,
                "think": False,
                "format": schema,
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "You are a read-only SRE incident analyst. "
                            "Rank all supplied finding IDs. "
                            "Do not execute or invent actions. "
                            "Never authorize production changes."
                        ),
                    },
                    {
                        "role": "user",
                        "content": json.dumps(
                            {
                                "incident": simulated,
                                "findings": findings,
                            }
                        ),
                    },
                ],
                "options": {"temperature": 0},
            },
        )

        response.raise_for_status()

    decision = json.loads(response.json()["message"]["content"])

    ranked = decision["prioritized_ids"]

    if (
        set(decision) != {"prioritized_ids"}
        or not isinstance(ranked, list)
        or len(ranked) != len(allowed)
        or not all(isinstance(item, str) for item in ranked)
        or set(ranked) != set(allowed)
    ):
        raise ValueError("Unauthorized AI output")

    catalog = {item["id"]: item for item in findings}

    report = {
        "model": "qwen3:8b",
        "baseline_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "observed_baseline": baseline,
        "simulated_incident": simulated,
        "prioritized_findings": [catalog[item] for item in ranked],
        "execution_authorized": False,
        "production_release_authorized": False,
    }

    output = Path("artifacts/sre-lab/incident-review.json")
    output.write_text(json.dumps(report, indent=2) + "\n")

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    review()
