#!/usr/bin/env bash
set -euo pipefail
umask 077

cd "$(git rev-parse --show-toplevel)"

mkdir -p artifacts/sre-lab

git check-ignore -q artifacts/sre-lab/assessment.json

kubectl --context k3d-clydog-lab \
    --request-timeout=15s get nodes -o json |
jq '{
    nodes: (.items | length),
    ready_nodes: (
        [.items[] |
         select(any(.status.conditions[]?;
           .type == "Ready" and .status == "True"))]
        | length
    )
}' > artifacts/sre-lab/cluster.json

python infra/observability/lab.py

sha256sum artifacts/sre-lab/*.json \
    > artifacts/sre-lab/evidence.sha256

sha256sum -c artifacts/sre-lab/evidence.sha256
