"""Local synthetic SRE telemetry assessment."""

import json
import math
import time
from pathlib import Path

from fastapi.testclient import TestClient
from prometheus_client.parser import text_string_to_metric_families

from cloudops.api.main import app


def request_count(client):
    response = client.get("/metrics")
    response.raise_for_status()

    return sum(
        sample.value
        for family in text_string_to_metric_families(response.text)
        for sample in family.samples
        if sample.name == "cloudops_http_requests_total"
    )


def assess():
    destination = Path("artifacts/sre-lab")
    cluster = json.loads((destination / "cluster.json").read_text())

    durations = []
    successful = 0

    with TestClient(app) as client:
        before = request_count(client)

        for _ in range(20):
            start = time.perf_counter()
            response = client.get("/health")
            durations.append((time.perf_counter() - start) * 1000)

            if (
                response.status_code == 200
                and response.json().get("status") == "healthy"
            ):
                successful += 1

        after = request_count(client)

    ordered = sorted(durations)
    p95 = ordered[math.ceil(len(ordered) * 0.95) - 1]

    report = {
        "scope": "local_synthetic_assessment",
        "cluster": cluster,
        "requests": len(durations),
        "successful_requests": successful,
        "synthetic_availability_percent": round(successful / len(durations) * 100, 2),
        "synthetic_p95_latency_ms": round(p95, 3),
        "prometheus_request_counter_delta": after - before,
        "telemetry_verified": after - before >= len(durations),
        "production_release_authorized": False,
    }

    report["assessment_passed"] = (
        cluster["nodes"] > 0
        and cluster["ready_nodes"] == cluster["nodes"]
        and successful == len(durations)
        and report["telemetry_verified"]
    )

    (destination / "assessment.json").write_text(json.dumps(report, indent=2) + "\n")

    print(json.dumps(report, indent=2))

    if not report["assessment_passed"]:
        raise SystemExit("SRE assessment requires review")


if __name__ == "__main__":
    assess()
