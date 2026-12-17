from fastapi.testclient import TestClient

from cloudops.api.main import app

client = TestClient(app)


def test_root():
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["application"] == "ClyDog CloudOps"


def test_health():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "healthy"}


def test_linux_inventory():
    response = client.get("/api/v1/inventory/linux")

    assert response.status_code == 200

    inventory = response.json()

    assert inventory["hostname"]
    assert inventory["operating_system"] == "Linux"
    assert inventory["logical_cpus"] >= 1
    assert inventory["memory_total_gib"] > 0
    assert 0 <= inventory["memory_usage_percent"] <= 100


def test_prometheus_metrics():
    client.get("/health")
    response = client.get("/metrics")

    assert response.status_code == 200
    assert "cloudops_http_requests_total" in response.text
    assert "cloudops_http_request_duration_seconds" in response.text


def test_unknown_endpoint():
    response = client.get("/not-found")

    assert response.status_code == 404
