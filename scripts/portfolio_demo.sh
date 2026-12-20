#!/usr/bin/env bash

set -euo pipefail

umask 077

cd "$(git rev-parse --show-toplevel)"

REPO="omgwarrior/clydog-cloudops"
BRANCH=$(git branch --show-current)
COMMIT=$(git rev-parse HEAD)

mkdir -p artifacts/portfolio-demo

DEST=$(mktemp -d "artifacts/portfolio-demo/${COMMIT:0:12}-XXXXXX")

echo "=== Project Quality and Security Gates ==="

if ! make check > "$DEST/quality-validation.log" 2>&1; then
    tail -n 40 "$DEST/quality-validation.log"
    exit 1
fi

echo "PASS: Complete local project validation"

echo "=== Verify Remote Repository Identity ==="

test "$(gh repo view --json nameWithOwner --jq '.nameWithOwner')" = "$REPO"

REMOTE=$(git ls-remote --heads origin "refs/heads/$BRANCH" | cut -f1)

test "$COMMIT" = "$REMOTE"

if [ -n "$(git status --porcelain)" ]; then
    echo "NOTICE: Local working tree contains changes."
    echo "Remote evidence belongs to committed source."
fi

echo "=== Discover Active Pull Request ==="

PR=$(gh pr list \
    --repo "$REPO" \
    --head "$BRANCH" \
    --base main \
    --state open \
    --json number,headRefOid |
    jq -er --arg commit "$COMMIT" '
        [.[] | select(.headRefOid == $commit)]
        | if length == 1 then .[0].number else error("Missing PR") end
    ')

echo "Pull request: $PR"

echo "=== Discover Matching Remote CI Run ==="

RUN=""

for attempt in $(seq 1 30); do

    RUN=$(gh run list \
        --repo "$REPO" \
        --workflow container-ci.yml \
        --branch "$BRANCH" \
        --limit 30 \
        --json databaseId,headSha,event |
        jq -r --arg commit "$COMMIT" '
            [
                .[]
                | select(
                    .headSha == $commit
                    and .event == "pull_request"
                )
            ][0].databaseId // empty
        ')

    [ -z "$RUN" ] || break

    sleep 5

done

test -n "$RUN"

echo "Workflow run: $RUN"

echo "=== Monitor Remote Security Enforcement ==="

for attempt in $(seq 1 100); do

    RESULT=$(gh run view "$RUN" \
        --repo "$REPO" \
        --json status,conclusion,headSha)

    if jq -e '.status == "completed"' <<< "$RESULT" >/dev/null; then
        break
    fi

    echo "Waiting for remote CI: attempt $attempt"

    sleep 15

done

jq -e --arg commit "$COMMIT" '
    .headSha == $commit
    and .status == "completed"
    and .conclusion == "failure"
' <<< "$RESULT"

echo "=== Download Current Security Evidence ==="

gh run download "$RUN" \
    --repo "$REPO" \
    --name container-security-reports \
    --dir "$DEST/remote-evidence"

mapfile -t GATES < <(
    find "$DEST/remote-evidence" \
        -name release-gate.json -type f
)

mapfile -t IDENTITIES < <(
    find "$DEST/remote-evidence" \
        -name image-identity.txt -type f
)

test "${#GATES[@]}" -eq 1
test "${#IDENTITIES[@]}" -eq 1

GATE="${GATES[0]}"
EVIDENCE_DIR=$(dirname "$GATE")
IMAGE_ID=$(cat "${IDENTITIES[0]}")

echo "=== Verify Expected Security Denial ==="

jq -e '
    .intelligence_collection_exit_code == 0
    and .intelligence_exit_code == 1
    and .security_gate_passed == false
    and .production_release_authorized == false
' "$GATE"

echo "=== Execute Governed Agentic AI ==="

python -m cloudops.security.ai_remediation \
    --agent \
    --evidence-dir "$EVIDENCE_DIR" \
    --expected-image-id "$IMAGE_ID" \
    --output "$DEST/ai-review.json"

echo "=== Verify Protected Pull Request ==="

for attempt in $(seq 1 30); do

    gh pr view "$PR" \
        --repo "$REPO" \
        --json state,headRefOid,mergeStateStatus,statusCheckRollup,url \
        > "$DEST/pull-request.json"

    if jq -e --arg commit "$COMMIT" '
        .state == "OPEN"
        and .headRefOid == $commit
        and .mergeStateStatus == "BLOCKED"
        and any(
            .statusCheckRollup[];
            .name == "Container Build and Security Gates"
            and .conclusion == "FAILURE"
        )
        and any(
            .statusCheckRollup[];
            .name == "Python Quality and Security Gates"
            and .conclusion == "SUCCESS"
        )
    ' "$DEST/pull-request.json" >/dev/null; then
        break
    fi

    sleep 10

done

jq -e --arg commit "$COMMIT" '
    .state == "OPEN"
    and .headRefOid == $commit
    and .mergeStateStatus == "BLOCKED"
    and any(
        .statusCheckRollup[];
        .name == "Container Build and Security Gates"
        and .conclusion == "FAILURE"
    )
    and any(
        .statusCheckRollup[];
        .name == "Python Quality and Security Gates"
        and .conclusion == "SUCCESS"
    )
' "$DEST/pull-request.json"

echo "=== Generate Automated Portfolio Summary ==="

jq -n \
    --arg project "ClyDog CloudOps" \
    --arg commit "$COMMIT" \
    --arg branch "$BRANCH" \
    --arg run "$RUN" \
    --slurpfile gate "$GATE" \
    --slurpfile ai "$DEST/ai-review.json" \
    --slurpfile pr "$DEST/pull-request.json" \
    '{
        project: $project,
        commit: $commit,
        branch: $branch,
        workflow_run: $run,
        local_quality_gate_passed: true,
        remote_security_decision: $gate[0],
        model: $ai[0].model,
        agent_mode: $ai[0].agent_mode,
        remediation_candidates: ($ai[0].candidates | length),
        prioritized_candidates: ($ai[0].prioritized_review | length),
        tool_trace: $ai[0].tool_trace,
        pull_request: $pr[0].url,
        merge_status: $pr[0].mergeStateStatus,
        execution_authorized: false,
        production_release_authorized: false
    }' > "$DEST/portfolio-summary.json"

jq . "$DEST/portfolio-summary.json"

echo "=== Automated Portfolio Demonstration Complete ==="
echo "Evidence directory: $DEST"
