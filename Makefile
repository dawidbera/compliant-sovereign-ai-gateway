PYTHON := $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)
RUFF := $(if $(wildcard .venv/bin/ruff),.venv/bin/ruff,ruff)
MYPY := $(if $(wildcard .venv/bin/mypy),.venv/bin/mypy,mypy)
PYTEST := $(if $(wildcard .venv/bin/pytest),.venv/bin/pytest,pytest)

.PHONY: help lint typecheck test benchmark compliance-matrix verify run

help:
	@echo "Targets: lint, typecheck, test, benchmark, compliance-matrix, verify, run"

lint:
	$(RUFF) check services tests benchmarks scripts

typecheck:
	$(MYPY) --strict services

test:
	$(PYTEST)

benchmark:
	$(PYTHON) -m benchmarks.run_benchmark --dry-run

compliance-matrix:
	$(PYTHON) -m scripts.generate_compliance_matrix

verify: lint typecheck test

run:
	$(PYTHON) -m uvicorn services.gateway.main:app --host 0.0.0.0 --port 8000
