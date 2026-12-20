.RECIPEPREFIX := >

.PHONY: install format lint typecheck test security audit check run

install:
>python -m pip install -e '.[dev]'

format:
>ruff format src tests scripts

lint:
>ruff format --check src tests scripts
>ruff check src tests scripts

typecheck:
>mypy src/cloudops scripts/security_gate.py scripts/image_identity.py scripts/compare_vulnerabilities.py scripts/alpine_advisory_gate.py scripts/intelligence_gate.py

test:
>pytest --cov=cloudops --cov-report=term-missing --cov-report=xml --cov-fail-under=90


security-test:
>mkdir -p artifacts/coverage
>COVERAGE_FILE="$(CURDIR)/artifacts/coverage/.coverage.security" python -m pytest tests/unit/test_security_gate.py tests/unit/test_image_identity.py --cov --cov-config=configs/coverage/security.coveragerc --cov-report=term-missing --cov-report=xml:artifacts/coverage/security-coverage.xml --cov-fail-under=90

security:
>bandit -r src scripts

audit:
>pip-audit

check: lint typecheck test security-test comparison-test security audit advisory-test intelligence-test intelligence-policy-test intelligence-collection-test

run:
>python -m uvicorn cloudops.api.main:app --host 127.0.0.1 --port 8010 --reload

.PHONY: security-test

.PHONY: comparison-test

comparison-test:
>mkdir -p artifacts/coverage
>COVERAGE_FILE="$(CURDIR)/artifacts/coverage/.coverage.comparison" python -m pytest tests/unit/test_compare_vulnerabilities.py --cov --cov-config=configs/coverage/comparison.coveragerc --cov-report=term-missing --cov-report=xml:artifacts/coverage/comparison-coverage.xml --cov-fail-under=90

.PHONY: container-security-gate

container-security-gate:
>bash scripts/container_security_gate.sh "$(IMAGE_REF)" "$(CONTAINER_NAME)" "$(ARCHIVE)" "$(SCAN_REPORT)" "$(EVIDENCE_DIR)"

.PHONY: advisory-test

advisory-test:
>mkdir -p artifacts/coverage
>COVERAGE_FILE="$(CURDIR)/artifacts/coverage/.coverage.advisory" python -m pytest -o addopts='' -q tests/unit/test_advisory_policy.py tests/unit/test_alpine_advisory_gate.py --cov=cloudops.security.advisory_policy --cov-branch --cov-report=term-missing --cov-report=xml:artifacts/coverage/advisory-coverage.xml --cov-fail-under=100

.PHONY: intelligence-test

intelligence-test:
>mkdir -p artifacts/coverage
>COVERAGE_FILE="$(CURDIR)/artifacts/coverage/.coverage.intelligence" python -m pytest -o addopts='' -q tests/unit/test_vulnerability_intelligence.py --cov=cloudops.security.vulnerability_intelligence --cov-branch --cov-report=term-missing --cov-report=xml:artifacts/coverage/intelligence-coverage.xml --cov-fail-under=100

.PHONY: intelligence-policy-test

intelligence-policy-test:
>mkdir -p artifacts/coverage
>COVERAGE_FILE="$(CURDIR)/artifacts/coverage/.coverage.intelligence-policy" python -m pytest -o addopts='' -q tests/unit/test_intelligence_policy.py --cov=cloudops.security.intelligence_policy --cov=scripts.intelligence_gate --cov-branch --cov-report=term-missing --cov-report=xml:artifacts/coverage/intelligence-policy-coverage.xml --cov-fail-under=100

.PHONY: intelligence-collection-test

intelligence-collection-test:
>mkdir -p artifacts/coverage
>COVERAGE_FILE="$(CURDIR)/artifacts/coverage/.coverage.intelligence-collection" python -m pytest -o addopts='' -q tests/unit/test_intelligence_collection.py --cov=cloudops.security.intelligence_collection --cov-branch --cov-report=term-missing --cov-report=xml:artifacts/coverage/intelligence-collection-coverage.xml --cov-fail-under=100

.PHONY: ai-review ai-test

ai-test:
>python -m pytest -o addopts='' -q tests/unit/test_ai_remediation.py

ai-review:
>python -m cloudops.security.ai_remediation --agent --evidence-dir "$(EVIDENCE_DIR)" --expected-image-id "$(IMAGE_ID)" --output "$(OUTPUT)"

.PHONY: portfolio-demo

portfolio-demo:
>bash scripts/portfolio_demo.sh

.PHONY: platform-lab-plan platform-lab-apply

platform-lab-plan:
>bash infra/platform-lab/run.sh plan

platform-lab-apply:
>bash infra/platform-lab/run.sh apply

.PHONY: vault-lab

vault-lab:
>python infra/vault/lab.py

.PHONY: platform-verify platform-static-test enterprise-lab

platform-verify:
>bash infra/platform-lab/verify.sh

platform-static-test:
>bash infra/platform-lab/static-test.sh

enterprise-lab: platform-static-test platform-verify vault-lab

.PHONY: sre-lab

sre-lab:
>bash infra/observability/run.sh

.PHONY: sre-incident-demo

sre-incident-demo:
>sha256sum -c artifacts/sre-lab/evidence.sha256
>python infra/observability/incident.py

.PHONY: monitoring-up monitoring-down

monitoring-up:
>bash infra/observability/monitoring.sh up

monitoring-down:
>bash infra/observability/monitoring.sh down

.PHONY: showcase

showcase:
>cat docs/portfolio/SHOWCASE.md
>sha256sum -c artifacts/sre-lab/evidence.sha256
>gh pr view 2 --json url,state,mergeStateStatus

.PHONY: showcase-live

showcase-live:
>$(MAKE) portfolio-demo
>$(MAKE) platform-static-test platform-verify
>python infra/vault/lab.py
>$(MAKE) sre-lab sre-incident-demo
>$(MAKE) showcase
