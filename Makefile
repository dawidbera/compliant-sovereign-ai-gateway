PYTHON := $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)
RUFF := $(if $(wildcard .venv/bin/ruff),.venv/bin/ruff,ruff)
MYPY := $(if $(wildcard .venv/bin/mypy),.venv/bin/mypy,mypy)
PYTEST := $(if $(wildcard .venv/bin/pytest),.venv/bin/pytest,pytest)

.PHONY: help lint typecheck test verify run

help:
	@echo "Targets: lint, typecheck, test, verify, run"

lint:
	$(RUFF) check services tests

typecheck:
	$(MYPY) --strict services

test:
	$(PYTEST)

verify: lint typecheck test

run:
	$(PYTHON) -m uvicorn services.gateway.main:app --host 0.0.0.0 --port 8000
