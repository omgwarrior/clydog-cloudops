#!/usr/bin/env bash
set -euo pipefail
umask 077

cd "$(git rev-parse --show-toplevel)"

ROOT="$PWD"
DIR="$ROOT/infra/observability"
OUT="$ROOT/artifacts/monitoring-lab"
NET="clydog-monitoring"
LABEL="com.clydog.lab=monitoring"

mkdir -p "$OUT"

stop_lab() {
    for name in clydog-prometheus clydog-grafana; do
        if docker container inspect "$name" >/dev/null 2>&1; then
            owner=$(docker inspect "$name" \
                --format '{{index .Config.Labels "com.clydog.lab"}}')

            if [ "$owner" = monitoring ]; then
                docker rm -f "$name" >/dev/null
            fi
        fi
    done

    if [ -f "$OUT/exporter.pid" ]; then
        pid=$(cat "$OUT/exporter.pid")

        if [[ "$pid" =~ ^[0-9]+$ ]] &&
            [ -f "/proc/$pid/cmdline" ] &&
            tr '\0' ' ' < "/proc/$pid/cmdline" |
            grep -Fq "$DIR/exporter.py"
        then
            kill "$pid"
        fi

        rm -f "$OUT/exporter.pid"
    fi

    if docker network inspect "$NET" >/dev/null 2>&1; then
        owner=$(docker network inspect "$NET" \
            --format '{{index .Labels "com.clydog.lab"}}')

        if [ "$owner" = monitoring ]; then
            docker network rm "$NET" >/dev/null
        fi
    fi
}

if [ "${1:-}" = down ]; then
    stop_lab
    echo "Monitoring lab stopped"
    exit 0
fi

test "${1:-}" = up

git check-ignore -q "$OUT/grafana-password"

for name in clydog-prometheus clydog-grafana; do
    if docker container inspect "$name" >/dev/null 2>&1; then
        echo "STOP: $name already exists"
        exit 1
    fi
done

TMP=$(mktemp -d)
STARTED=false

cleanup() {
    rm -rf -- "$TMP"

    if [ "$STARTED" = true ]; then
        stop_lab
    fi
}

trap cleanup EXIT

TRIVY="aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"

PROM_TAG=$(gh api repos/prometheus/prometheus/releases/latest \
    --jq .tag_name)

GRAFANA_TAG=$(gh api repos/grafana/grafana/releases/latest \
    --jq .tag_name)

[[ "$PROM_TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
[[ "$GRAFANA_TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]

GRAFANA_TAG="${GRAFANA_TAG#v}"

prepare_image() {
    local image="$1"
    local name="$2"
    local ref

    docker pull "$image" >&2

    ref=$(docker image inspect "$image" \
        --format '{{index .RepoDigests 0}}')

    [[ "$ref" =~ @sha256:[0-9a-f]{64}$ ]]

    docker save "$ref" -o "$TMP/image.tar"

    docker run --rm \
        -v "$TMP:/scan:ro" \
        -v clydog-monitoring-trivy-cache:/root/.cache/trivy \
        "$TRIVY" image \
        --input /scan/image.tar \
        --scanners vuln \
        --severity HIGH,CRITICAL \
        --exit-code 1 \
        --format json \
        > "$OUT/$name-scan.json" || return 1

    expected=$(python scripts/image_identity.py "$TMP/image.tar")

    jq -e --arg image "$expected" '
        .Metadata.ImageID == $image
        and ([.Results[]? | .Vulnerabilities[]?] | length) == 0
    ' "$OUT/$name-scan.json" >/dev/null

    rm -f "$TMP/image.tar"

    printf '%s\n' "$ref"
}

echo "=== Scan Monitoring Images Before Execution ==="

PROM_IMAGE=$(prepare_image "prom/prometheus:$PROM_TAG" prometheus)
GRAFANA_IMAGE=$(prepare_image "grafana/grafana:$GRAFANA_TAG" grafana)

printf '%s\n%s\n' "$PROM_IMAGE" "$GRAFANA_IMAGE" \
    > "$OUT/image-digests.txt"

echo "PASS: Both monitoring images passed lab vulnerability policy"

echo "=== Start Isolated Monitoring Network ==="

docker network create --internal --label "$LABEL" "$NET" >/dev/null

STARTED=true

GATEWAY=$(docker network inspect "$NET" \
    --format '{{(index .IPAM.Config 0).Gateway}}')

cat > "$OUT/prometheus.yml" <<YAML
global:
  scrape_interval: 5s
  evaluation_interval: 5s

rule_files:
  - /etc/prometheus/alerts.yml

scrape_configs:
  - job_name: clydog-sre
    static_configs:
      - targets: ["$GATEWAY:18010"]
YAML

chmod 644 "$OUT/prometheus.yml" "$DIR/alerts.yml" \
    "$DIR/grafana/"*

echo "=== Validate Prometheus Configuration ==="

docker run --rm \
    --network none \
    --entrypoint /bin/promtool \
    -v "$OUT/prometheus.yml:/etc/prometheus/prometheus.yml:ro" \
    -v "$DIR/alerts.yml:/etc/prometheus/alerts.yml:ro" \
    "$PROM_IMAGE" \
    check config /etc/prometheus/prometheus.yml

echo "=== Start Continuous Telemetry Collector ==="

nohup python "$DIR/exporter.py" "$GATEWAY" \
    > "$OUT/exporter.log" 2>&1 &

echo "$!" > "$OUT/exporter.pid"

echo "=== Start Prometheus ==="

docker run -d \
    --name clydog-prometheus \
    --label "$LABEL" \
    --network "$NET" \
    -p 127.0.0.1:19090:9090 \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --memory 512m --cpus 1 \
    -v "$OUT/prometheus.yml:/etc/prometheus/prometheus.yml:ro" \
    -v "$DIR/alerts.yml:/etc/prometheus/alerts.yml:ro" \
    "$PROM_IMAGE" >/dev/null

echo "=== Start Grafana ==="

python -c 'import secrets; print(secrets.token_urlsafe(24))' \
    > "$OUT/grafana-password"

chmod 444 "$OUT/grafana-password"

docker run -d \
    --name clydog-grafana \
    --label "$LABEL" \
    --network "$NET" \
    -p 127.0.0.1:13000:3000 \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --memory 768m --cpus 1 \
    -e GF_SECURITY_ADMIN_PASSWORD__FILE=/run/secrets/admin_password \
    -e GF_AUTH_ANONYMOUS_ENABLED=false \
    -e GF_USERS_ALLOW_SIGN_UP=false \
    -v "$OUT/grafana-password:/run/secrets/admin_password:ro" \
    -v "$DIR/grafana/datasource.yml:/etc/grafana/provisioning/datasources/clydog.yml:ro" \
    -v "$DIR/grafana/provider.yml:/etc/grafana/provisioning/dashboards/clydog.yml:ro" \
    -v "$DIR/grafana/dashboard.json:/etc/grafana/dashboards/clydog.json:ro" \
    "$GRAFANA_IMAGE" >/dev/null

echo "=== Verify Live Monitoring ==="

python - <<'PY'
import time
from pathlib import Path

import httpx

password = Path(
    "artifacts/monitoring-lab/grafana-password"
).read_text().strip()

with httpx.Client(timeout=5, trust_env=False) as client:
    for _ in range(60):
        try:
            prom = client.get(
                "http://127.0.0.1:19090/api/v1/query",
                params={"query": 'up{job="clydog-sre"}'},
            )

            prom.raise_for_status()
            series = prom.json()["data"]["result"]

            grafana = client.get(
                "http://127.0.0.1:13000/api/dashboards/uid/clydog-sre",
                auth=("admin", password),
            )

            if (
                series
                and all(item["value"][1] == "1" for item in series)
                and grafana.status_code == 200
            ):
                print("PASS: Prometheus scraping live telemetry")
                print("PASS: Grafana dashboard provisioned")
                break

        except (httpx.HTTPError, ValueError, KeyError):
            pass

        time.sleep(2)

    else:
        raise SystemExit("Monitoring readiness verification failed")
PY

STARTED=false

echo "Prometheus: http://localhost:19090"
echo "Grafana: http://localhost:13000/d/clydog-sre"
echo "Grafana username: admin"
echo "Password stored in: $OUT/grafana-password"
echo "Production release authorized: False"
