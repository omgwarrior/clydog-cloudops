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
>mypy src/cloudops scripts/security_gate.py scripts/image_identity.py

test:
>pytest --cov=cloudops --cov-report=term-missing --cov-report=xml --cov-fail-under=90


security-test:
>mkdir -p artifacts/coverage
>COVERAGE_FILE="$(CURDIR)/artifacts/coverage/.coverage.security" python -m pytest tests/unit/test_security_gate.py tests/unit/test_image_identity.py --cov --cov-config=configs/coverage/security.coveragerc --cov-report=term-missing --cov-report=xml:artifacts/coverage/security-coverage.xml --cov-fail-under=90

security:
>bandit -r src scripts

audit:
>pip-audit

check: lint typecheck test security-test security audit

run:
>python -m uvicorn cloudops.api.main:app --host 127.0.0.1 --port 8010 --reload

.PHONY: security-test
