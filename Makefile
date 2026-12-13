.PHONY: help verify formal lint clean

help:
	@echo "Targets:"
	@echo "  make verify  - Run lint, mypy --strict, Z3 SMT proofs, pytest+Hypothesis, and security mutation gate"
	@echo "  make formal  - Run Z3 SMT policy proofs and security mutation verification gate"
	@echo "  make lint    - Run ruff check and mypy --strict"
	@echo "  make clean   - Remove temporary test artifacts"

verify: lint formal
	uv run pytest -v

formal:
	uv run python formal/verify_policy.py
	uv run python scripts/mutation_check.py

lint:
	uv run ruff check actions/cra-sbom-vex/scripts tests formal scripts
	uv run mypy actions/cra-sbom-vex/scripts tests formal scripts

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache __pycache__
