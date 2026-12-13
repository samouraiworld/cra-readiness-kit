.PHONY: help verify lint clean

help:
	@echo "Targets:"
	@echo "  make verify  - Run lint, mypy --strict, and full CRA/SPDX/OpenVEX/RFC9116 test suite"
	@echo "  make lint    - Run ruff check and mypy --strict"
	@echo "  make clean   - Remove temporary test artifacts"

verify: lint
	uv run pytest -v

lint:
	uv run ruff check actions/cra-sbom-vex/scripts tests
	uv run mypy actions/cra-sbom-vex/scripts tests

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache __pycache__
