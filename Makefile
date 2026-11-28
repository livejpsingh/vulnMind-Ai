.PHONY: test lint scan clean

PYTHON ?= python

test:
	$(PYTHON) -m pytest

lint:
	$(PYTHON) -m ruff check .

scan:
	$(PYTHON) -m core.cli scan ./tests/benchmark/sample_vuln_app --mode passive --format sarif

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} +
