#!/usr/bin/env bash

set -euo pipefail

if [ "$#" -ne 5 ]; then
    echo "Usage: image container archive scan-report evidence-dir"
    exit 2
fi

IMAGE_REF="$1"
CONTAINER_NAME="$2"
ARCHIVE="$3"
SCAN_REPORT="$4"
EVIDENCE_DIR="$5"

export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"

mkdir -p "$(dirname "$EVIDENCE_DIR")"
mkdir "$EVIDENCE_DIR"

EXPECTED_IMAGE_ID=$(python scripts/image_identity.py "$ARCHIVE")

CONTAINER_ID=$(docker inspect \
    --format '{{.Id}}' "$CONTAINER_NAME")

RUNTIME_IMAGE_ID=$(docker inspect \
    --format '{{.Image}}' "$CONTAINER_ID")

LOCAL_IMAGE_ID=$(docker image inspect \
    --format '{{.Id}}' "$IMAGE_REF")

test "$RUNTIME_IMAGE_ID" = "$LOCAL_IMAGE_ID"

docker exec "$CONTAINER_ID" \
    /bin/cat /lib/apk/db/installed \
    > "$EVIDENCE_DIR/apk-installed.db"

echo "=== Download Current Alpine Security Advisories ==="

for repository in main community; do
    curl \
        --fail \
        --silent \
        --show-error \
        --location \
        --proto '=https' \
        --proto-redir '=https' \
        --retry 3 \
        --max-time 90 \
        "https://secdb.alpinelinux.org/v3.25/${repository}.json" \
        --output "$EVIDENCE_DIR/alpine-${repository}-secdb.json"
done

echo "=== Mandatory Trivy Gate ==="

TRIVY_STATUS=0

python scripts/security_gate.py \
    "$SCAN_REPORT" \
    --expected-image-id "$EXPECTED_IMAGE_ID" \
    || TRIVY_STATUS=$?

echo "=== Mandatory Alpine Advisory Gate ==="

ADVISORY_STATUS=0

python scripts/alpine_advisory_gate.py \
    --archive "$ARCHIVE" \
    --scan-report "$SCAN_REPORT" \
    --evidence-dir "$EVIDENCE_DIR" \
    --container-id "$CONTAINER_ID" \
    --runtime-image-id "$RUNTIME_IMAGE_ID" \
    --expected-image-id "$EXPECTED_IMAGE_ID" \
    || ADVISORY_STATUS=$?

PASSED=false

if [ "$TRIVY_STATUS" -eq 0 ] && \
   [ "$ADVISORY_STATUS" -eq 0 ]; then
    PASSED=true
fi

printf '{"trivy_exit_code":%d,"advisory_exit_code":%d,"security_gate_passed":%s,"production_release_authorized":false}\n' \
    "$TRIVY_STATUS" \
    "$ADVISORY_STATUS" \
    "$PASSED" \
    > "$EVIDENCE_DIR/release-gate.json"

cat "$EVIDENCE_DIR/release-gate.json"

find "$EVIDENCE_DIR" \
    -maxdepth 1 \
    -type f \
    ! -name evidence.sha256 \
    -exec sha256sum {} + \
    > "$EVIDENCE_DIR/evidence.sha256"

if [ "$PASSED" != true ]; then
    echo "RELEASE BLOCKED: Mandatory security policy failed"
    exit 1
fi

echo "Security gates passed; production approval still required"
