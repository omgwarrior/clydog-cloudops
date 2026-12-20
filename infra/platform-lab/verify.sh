#!/usr/bin/env bash
set -euo pipefail
umask 077

cd "$(git rev-parse --show-toplevel)"

NS="clydog-platform-lab"
OUT="artifacts/platform-lab"

mkdir -p "$OUT"

git check-ignore -q "$OUT/policy-verification.json"

TMP=$(mktemp -d)
trap 'rm -rf -- "$TMP"' EXIT

kube() {
    kubectl --context k3d-clydog-lab \
        --request-timeout=15s "$@"
}

echo "=== Verify Restricted Namespace ==="

kube get namespace "$NS" -o json |
jq -e '
    .metadata.labels["pod-security.kubernetes.io/enforce"]
    == "restricted"
' >/dev/null

echo "PASS: Restricted namespace configured"

echo "=== Verify Default-Deny Network Policy ==="

kube -n "$NS" get networkpolicy default-deny -o json |
jq -e '
    .spec.podSelector == {}
    and (.spec.policyTypes | sort) == ["Egress", "Ingress"]
    and (.spec.ingress // []) == []
    and (.spec.egress // []) == []
' >/dev/null

echo "PASS: Default-deny policy configuration verified"

echo "=== Verify Resource Quota ==="

kube -n "$NS" get resourcequota \
    platform-resource-quota -o json |
jq -e '
    .spec.hard.pods == "10"
    and .spec.hard["limits.cpu"] == "4"
    and .spec.hard["limits.memory"] == "4Gi"
' >/dev/null

echo "PASS: Resource quota verified"

cat > "$TMP/restricted.json" <<'JSON'
{
  "apiVersion": "v1",
  "kind": "Pod",
  "metadata": {
    "name": "clydog-policy-probe",
    "namespace": "clydog-platform-lab"
  },
  "spec": {
    "automountServiceAccountToken": false,
    "securityContext": {
      "runAsNonRoot": true,
      "runAsUser": 10001,
      "seccompProfile": {
        "type": "RuntimeDefault"
      }
    },
    "containers": [
      {
        "name": "validation",
        "image": "example.invalid/clydog/policy-probe:dry-run",
        "securityContext": {
          "allowPrivilegeEscalation": false,
          "readOnlyRootFilesystem": true,
          "capabilities": {
            "drop": ["ALL"]
          }
        },
        "resources": {
          "requests": {
            "cpu": "10m",
            "memory": "16Mi"
          },
          "limits": {
            "cpu": "50m",
            "memory": "32Mi"
          }
        }
      }
    ]
  }
}
JSON

echo "=== Positive Admission Test ==="

kube create \
    --dry-run=server \
    -f "$TMP/restricted.json"

echo "PASS: Restricted workload specification accepted"

echo "=== Negative Admission Test ==="

jq '
    .spec.containers[0].securityContext.privileged = true
    | .spec.containers[0].securityContext.allowPrivilegeEscalation = true
' \
    "$TMP/restricted.json" \
    > "$TMP/privileged.json"

if kube create \
    --dry-run=server \
    -f "$TMP/privileged.json" \
    > "$TMP/denied.log" 2>&1
then
    echo "FAIL: Privileged workload was accepted"
    exit 1
fi

cat "$TMP/denied.log"
grep -qi 'violates PodSecurity' "$TMP/denied.log"
grep -qi 'privileged' "$TMP/denied.log"

echo "PASS: Privileged workload rejected by Pod Security"

kube -n "$NS" get pods -o json |
jq -e '.items | length == 0' >/dev/null

echo "PASS: No workload deployed"

jq -n '{
    restricted_namespace_verified: true,
    resource_quota_verified: true,
    default_deny_configuration_verified: true,
    network_traffic_enforcement_tested: false,
    restricted_workload_accepted: true,
    privileged_workload_denied: true,
    workload_deployed: false,
    production_release_authorized: false
}' > "$OUT/policy-verification.json"

sha256sum "$OUT/policy-verification.json" \
    > "$OUT/policy-verification.sha256"

jq . "$OUT/policy-verification.json"
