#!/usr/bin/env bash
set -euo pipefail
umask 077

cd "$(git rev-parse --show-toplevel)"

ROOT="$PWD"
DIR="$ROOT/infra/platform-lab"
OUT="$ROOT/artifacts/platform-lab"
CONTEXT="k3d-clydog-lab"

mkdir -p "$OUT"

git check-ignore -q "$OUT/terraform.tfstate"
git check-ignore -q "$OUT/terraform.tfplan"
git check-ignore -q "$OUT/host-inventory.json"

export TF_DATA_DIR="$OUT/.terraform"
export TF_IN_AUTOMATION=1
export CHECKPOINT_DISABLE=1
export TF_VAR_kubeconfig="${KUBECONFIG:-$HOME/.kube/config}"

test -f "$TF_VAR_kubeconfig"

tf() {
    terraform -chdir="$DIR" "$@"
}

cluster_identity() {
    kubectl --context "$CONTEXT" \
        --request-timeout=10s \
        get namespace kube-system \
        -o jsonpath='{.metadata.uid}'
}

validate_plan() {
    tf show -json "$OUT/terraform.tfplan" |
    jq -e '
        [.resource_changes[].address] | sort ==
        [
          "kubernetes_namespace_v1.lab",
          "kubernetes_network_policy_v1.default_deny",
          "kubernetes_resource_quota_v1.lab"
        ]
    ' >/dev/null

    tf show -json "$OUT/terraform.tfplan" |
    jq -e '
        all(.resource_changes[];
            .change.actions == ["create"]
            or .change.actions == ["no-op"]
        )
    ' >/dev/null
}

case "${1:-}" in
    plan)
        rm -f "$OUT/terraform.tfplan" "$OUT/plan.sha256"

        echo "=== Ansible Syntax Validation ==="
        ansible-playbook -i localhost, \
            "$DIR/inventory.yml" --syntax-check

        echo "=== Linux and Windows Inventory ==="
        ansible-playbook -i localhost, \
            "$DIR/inventory.yml" \
            -e "inventory_out=$OUT/host-inventory.json"

        jq . "$OUT/host-inventory.json"

        echo "=== Terraform Initialization ==="
        tf init -input=false \
            -backend-config="path=$OUT/terraform.tfstate"

        tf validate

        echo "=== Verify Lab Cluster Identity ==="
        cluster_identity > "$OUT/cluster.uid"
        test -s "$OUT/cluster.uid"

        echo "=== Generate Infrastructure Plan ==="
        tf plan -input=false -out="$OUT/terraform.tfplan"

        validate_plan

        sha256sum \
            "$OUT/terraform.tfplan" \
            "$OUT/cluster.uid" \
            > "$OUT/plan.sha256"

        echo "PASS: Infrastructure plan validated"
        echo "No infrastructure changes applied."
        ;;

    apply)
        sha256sum -c "$OUT/plan.sha256"

        test "$(cluster_identity)" = \
            "$(cat "$OUT/cluster.uid")"

        validate_plan

        tf apply -input=false "$OUT/terraform.tfplan"

        kubectl --context "$CONTEXT" \
            get namespace clydog-platform-lab --show-labels

        kubectl --context "$CONTEXT" \
            -n clydog-platform-lab \
            get resourcequota,networkpolicy

        echo "PASS: Lab infrastructure provisioned"
        ;;

    *)
        echo "Usage: $0 plan|apply"
        exit 2
        ;;
esac

echo "Production release authorized: False"
