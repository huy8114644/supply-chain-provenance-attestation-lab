PYTHON ?= python3

.PHONY: help setup check lint test demo tamper-test verify-cosign clean

help:
	@printf '%s\n' \
	  'make setup       install package and test dependencies' \
	  'make lint        compile source and run Ruff when available' \
	  'make test        run deterministic policy tests' \
	  'make demo        create local signed evidence under evidence/local/' \
	  'make tamper-test prove digest and provenance tampering is rejected' \
	  'make verify-cosign verify a real Cosign bundle when cosign is installed' \
	  'make clean       remove generated local evidence'

setup:
	$(PYTHON) -m pip install -e '.[test]'

check: lint test demo tamper-test

lint:
	$(PYTHON) -m compileall -q supply_chain_lab scripts tests
	@if command -v ruff >/dev/null 2>&1; then ruff check supply_chain_lab scripts tests; else echo 'ruff not installed; compile check passed'; fi

test:
	$(PYTHON) -m pytest

demo:
	PYTHONPATH=. $(PYTHON) scripts/demo.py

tamper-test:
	PYTHONPATH=. $(PYTHON) scripts/tamper_test.py

verify-cosign:
	@if ! command -v cosign >/dev/null 2>&1; then echo 'cosign is required for this target' >&2; exit 2; fi
	cosign verify-blob --bundle evidence/local/cosign.bundle.json --certificate-identity-regexp '.*' --certificate-oidc-issuer-regexp '.*' fixtures/artifact.txt

clean:
	rm -rf evidence/local .pytest_cache .ruff_cache supply_chain_lab/__pycache__ scripts/__pycache__ tests/__pycache__
