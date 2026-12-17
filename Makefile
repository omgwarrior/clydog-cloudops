.RECIPEPREFIX := >

.PHONY: install format lint typecheck test security audit check run

install:
>python -m pip install -e '.[dev]'

format:
>ruff format src tests

lint:
>ruff format --check src tests
>ruff check src tests

typecheck:
>mypy src/cloudops

test:
>pytest --cov=cloudops --cov-report=term-missing --cov-report=xml --cov-fail-under=90

security:
>bandit -r src

audit:
>pip-audit

check: lint typecheck test security audit

run:
>python -m uvicorn cloudops.api.main:app --host 127.0.0.1 --port 8010 --reload
