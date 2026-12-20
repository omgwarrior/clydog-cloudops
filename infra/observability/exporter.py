"""Continuous local SRE monitoring exporter."""

import json
import subprocess
import sys
import time

from fastapi.testclient import TestClient
from prometheus_client import Counter, Gauge, Histogram, start_http_server

from cloudops.api.main import app

NODES = Gauge("clydog_sre_nodes", "Kubernetes nodes")
READY = Gauge("clydog_sre_nodes_ready", "Ready Kubernetes nodes")
COLLECTION = Gauge(
    "clydog_sre_collection_success",
    "Successful Kubernetes inventory collection",
)

PROBES = Counter(
    "clydog_sre_probe",
    "Synthetic application probes",
    ["result"],
)

LATENCY = Histogram(
    "clydog_sre_probe_duration_seconds",
    "Synthetic health request duration",
)


def monitor():
    PROBES.labels("success")
    PROBES.labels("failure")

    start_http_server(18010, addr=sys.argv[1])

    with TestClient(app, raise_server_exceptions=False) as client:
        while True:
            try:
                result = subprocess.run(
                    [
                        "kubectl",
                        "--context",
                        "k3d-clydog-lab",
                        "--request-timeout=8s",
                        "get",
                        "nodes",
                        "-o",
                        "json",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=True,
                )

                nodes = json.loads(result.stdout)["items"]

                ready = sum(
                    any(
                        condition["type"] == "Ready" and condition["status"] == "True"
                        for condition in node["status"]["conditions"]
                    )
                    for node in nodes
                )

                NODES.set(len(nodes))
                READY.set(ready)
                COLLECTION.set(1)

            except (subprocess.SubprocessError, ValueError, KeyError):
                COLLECTION.set(0)

            try:
                with LATENCY.time():
                    response = client.get("/health")

                healthy = (
                    response.status_code == 200
                    and response.json().get("status") == "healthy"
                )

                PROBES.labels("success" if healthy else "failure").inc()

            except Exception:
                PROBES.labels("failure").inc()

            time.sleep(5)


if __name__ == "__main__":
    monitor()
