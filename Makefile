.PHONY: help verify lint clean

help:
	@echo "Targets:"
	@echo "  make verify  - Run automated action, SBOM/OpenVEX validator, and template tests"
	@echo "  make lint    - Run workflow, shell, and Python lint checks"
	@echo "  make clean   - Remove temporary test artifacts"

verify:
	@echo "Phase 1 scaffolding active: specification and implementation plan are ready in spec/v0.1.md and PLAN.md."
	@test -f spec/v0.1.md && test -f PLAN.md

lint:
	@echo "Lint checks will be wired in Milestone M1 (actionlint + shellcheck + ruff)."

clean:
	rm -rf .pytest_cache .ruff_cache __pycache__
