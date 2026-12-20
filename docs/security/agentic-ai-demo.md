# ClyDog CloudOps — Governed Agentic AI

An evidence-grounded security investigation workflow using
Python, GitHub Actions, Docker, Alpine, Trivy, OSV, and local
Ollama/Qwen models.

## Architecture

1. Verify evidence checksums and image identity.
2. Independently recompute the vulnerability intelligence policy.
3. Generate verified remediation candidates.
4. Let the model choose a read-only evidence inspection tool.
5. Validate tool name and all arguments.
6. Return verified evidence to the model.
7. Validate its structured prioritization.
8. Generate an auditable remediation report.

## Security controls

- No arbitrary shell tools.
- No automatic package upgrades or infrastructure modifications.
- No invented candidate IDs.
- No AI authorization of production releases.
- Deterministic security gates remain mandatory.

## Validated milestones

- Remote GitHub Actions security enforcement.
- Protected pull request blocked by security policy.
- 100% branch and statement coverage for the intelligence collector.
- 67 remote evidence files verified.
- 17 source/version remediation candidates.
- Local Qwen3 model with controlled tool calling.

## Commands

Run the AI regression suite with `make ai-test`.

Run the AI review with `make ai-review`, supplying
EVIDENCE_DIR, IMAGE_ID and OUTPUT.
