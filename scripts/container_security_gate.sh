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

ALPINE_RELEASE=$(docker exec "$CONTAINER_ID" \
    /bin/cat /etc/alpine-release)

if ! [[ "$ALPINE_RELEASE" =~ ^3\.25\.[0-9]+$ ]]; then
    echo "RELEASE BLOCKED: Unsupported Alpine release"
    exit 2
fi

ALPINE_BRANCH="${ALPINE_RELEASE%.*}"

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
        "https://secdb.alpinelinux.org/v${ALPINE_BRANCH}/${repository}.json" \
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

echo "=== Mandatory Intelligence Collection ==="

COLLECTION_STATUS=2
INTELLIGENCE_STATUS=2

if [ "$ADVISORY_STATUS" -le 1 ] && \
   [ -s "$EVIDENCE_DIR/advisory-reconciliation.json" ]; then

    COLLECTION_STATUS=0

    python -m cloudops.security.intelligence_collection \
        --evidence-dir "$EVIDENCE_DIR" \
        --release-branch "$ALPINE_BRANCH" \
        --expected-image-id "$EXPECTED_IMAGE_ID" \
        || COLLECTION_STATUS=$?

    if [ "$COLLECTION_STATUS" -eq 0 ]; then

        PACKAGE_COUNT=$(python - "$EVIDENCE_DIR/apk-installed.db" <<'COUNT'
import sys
from pathlib import Path
from cloudops.security.apk_inventory import ApkInventory

print(len(ApkInventory.from_file(Path(sys.argv[1]))))
COUNT
)

        echo "=== Mandatory Intelligence Policy ==="

        INTELLIGENCE_STATUS=0

        python scripts/intelligence_gate.py \
            --advisory "$EVIDENCE_DIR/advisory-reconciliation.json" \
            --source "$EVIDENCE_DIR/source-reconciliation.json" \
            --osv "$EVIDENCE_DIR/osv-assessment.json" \
            --expected-image-id "$EXPECTED_IMAGE_ID" \
            --expected-package-count "$PACKAGE_COUNT" \
            > "$EVIDENCE_DIR/intelligence-decision.json" \
            || INTELLIGENCE_STATUS=$?
    fi
fi

PASSED=false

if [ "$TRIVY_STATUS" -eq 0 ] && \
   [ "$ADVISORY_STATUS" -eq 0 ] && \
   [ "$COLLECTION_STATUS" -eq 0 ] && \
   [ "$INTELLIGENCE_STATUS" -eq 0 ]; then
    PASSED=true
fi

jq -n \
    --argjson trivy "$TRIVY_STATUS" \
    --argjson advisory "$ADVISORY_STATUS" \
    --argjson collection "$COLLECTION_STATUS" \
    --argjson intelligence "$INTELLIGENCE_STATUS" \
    --argjson passed "$PASSED" \
    '{
        trivy_exit_code: $trivy,
        advisory_exit_code: $advisory,
        intelligence_collection_exit_code: $collection,
        intelligence_exit_code: $intelligence,
        security_gate_passed: $passed,
        production_release_authorized: false
    }' > "$EVIDENCE_DIR/release-gate.json"

python -m json.tool "$EVIDENCE_DIR/release-gate.json" >/dev/null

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
