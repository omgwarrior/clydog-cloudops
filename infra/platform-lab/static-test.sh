#!/usr/bin/env bash
set -euo pipefail
umask 077

cd "$(git rev-parse --show-toplevel)"

export TF_DATA_DIR
TF_DATA_DIR=$(mktemp -d)

trap 'rm -rf -- "$TF_DATA_DIR"' EXIT

export TF_IN_AUTOMATION=1
export CHECKPOINT_DISABLE=1

terraform -chdir=infra/platform-lab fmt -check

terraform -chdir=infra/platform-lab init \
    -backend=false \
    -input=false \
    -lockfile=readonly

terraform -chdir=infra/platform-lab validate

ansible-playbook \
    -i localhost, \
    infra/platform-lab/inventory.yml \
    --syntax-check

bash -n infra/platform-lab/run.sh
bash -n infra/platform-lab/verify.sh

ruff check infra/vault/lab.py
ruff format --check infra/vault/lab.py

echo "PASS: Enterprise infrastructure static validation"
