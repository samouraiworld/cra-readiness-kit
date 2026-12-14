"""Deterministic security mutation verification gate for cra-readiness-kit.

Applies targeted mutations to critical validation predicates inside an isolated
temporary copy of ``actions/cra-sbom-vex/`` (never mutating the working tree):
  1. Verifies that an unmutated isolated copy imports from ``tmp_scripts`` (no shadowing)
     and passes all targeted test modules cleanly (exit code 0).
  2. Applies each security mutant and requires pytest exit code 1 (``TESTS_FAILED``).
     Collection, usage, or infrastructure errors (exit code >= 2) fail the gate rather
     than counting as kills.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ACTION_DIR = ROOT / "actions" / "cra-sbom-vex"

PYTEST_EXIT_OK = 0
PYTEST_EXIT_TESTS_FAILED = 1


@dataclass(frozen=True)
class SecurityMutant:
    name: str
    rel_path: str
    original: str
    mutated: str
    target_tests: tuple[str, ...]


MUTANTS: tuple[SecurityMutant, ...] = (
    SecurityMutant(
        name="spdx_none_noassertion_bypass",
        rel_path="scripts/spdx_parser.py",
        original='if cur.license_id in {"NONE", "NOASSERTION"}:',
        mutated='if False and cur.license_id in {"NONE", "NOASSERTION"}:',
        target_tests=("tests/test_spdx_parser.py", "tests/test_properties.py"),
    ),
    SecurityMutant(
        name="spdx_deny_override_bypass",
        rel_path="scripts/spdx_parser.py",
        original=(
            "if unit_l in deny_lower or (\n"
            "                cur.exception_id is None and cur.license_id.lower() in deny_lower\n"
            "            ):"
        ),
        mutated="if False:",
        target_tests=("tests/test_spdx_parser.py", "tests/test_properties.py"),
    ),
    SecurityMutant(
        name="purl_parent_traversal_bypass",
        rel_path="scripts/validate_cra_bundle.py",
        original='if decoded == ".." or "/" in decoded or "\\\\" in decoded:',
        mutated='if False and (decoded == ".." or "/" in decoded or "\\\\" in decoded):',
        target_tests=("tests/test_validate_cra_bundle.py", "tests/test_properties.py"),
    ),
    SecurityMutant(
        name="cdx15_crypto_asset_type_bypass",
        rel_path="scripts/validate_cra_bundle.py",
        original='VALID_CDX_COMPONENT_TYPES if spec_ver == "1.6" else VALID_CDX_15_COMPONENT_TYPES',
        mutated="VALID_CDX_COMPONENT_TYPES",
        target_tests=("tests/test_validate_cra_bundle.py",),
    ),
    SecurityMutant(
        name="openvex_empty_statements_bypass",
        rel_path="scripts/validate_cra_bundle.py",
        original="if not isinstance(statements, list) or len(statements) == 0:",
        mutated="if not isinstance(statements, list):",
        target_tests=("tests/test_validate_cra_bundle.py", "tests/test_properties.py"),
    ),
    SecurityMutant(
        name="rfc9116_duplicate_lang_bypass",
        rel_path="scripts/validate_cra_bundle.py",
        original="if preferred_lang_count > 1:",
        mutated="if False and preferred_lang_count > 1:",
        target_tests=("tests/test_validate_cra_bundle.py", "tests/test_properties.py"),
    ),
    SecurityMutant(
        name="json_null_policy_fail_closed_bypass",
        rel_path="scripts/validate_cra_bundle.py",
        original="if policy_data is not _LOAD_ERROR and not isinstance(policy_data, dict):",
        mutated="if False:",
        target_tests=("tests/test_validate_cra_bundle.py", "tests/test_properties.py"),
    ),
    SecurityMutant(
        name="rust_char_literal_unsafe_evasion",
        rel_path="scripts/ecosystem_sbom.py",
        original='elif ch == "\'" or (ch == "b" and nxt == "\'"):',
        mutated="elif False:",
        target_tests=("tests/test_ecosystem_sbom.py",),
    ),
    SecurityMutant(
        name="go_local_replace_upstream_spoof",
        rel_path="scripts/ecosystem_sbom.py",
        original="is_local_replace = ver is None",
        mutated="is_local_replace = False; ver = ver or orig_ver",
        target_tests=("tests/test_ecosystem_sbom.py",),
    ),
    SecurityMutant(
        name="cargo_symlink_refusal_bypass",
        rel_path="scripts/ecosystem_sbom.py",
        original="if not cargo_lock_path.is_file() or cargo_lock_path.is_symlink():",
        mutated="if not cargo_lock_path.is_file():",
        target_tests=("tests/test_ecosystem_sbom.py",),
    ),
    SecurityMutant(
        name="go_sum_symlink_refusal_bypass",
        rel_path="scripts/ecosystem_sbom.py",
        original="if go_sum_path.is_symlink():",
        mutated="if False and go_sum_path.is_symlink():",
        target_tests=("tests/test_ecosystem_sbom.py",),
    ),
    SecurityMutant(
        name="purl_canonical_reencode_bypass",
        rel_path="scripts/validate_cra_bundle.py",
        original="encoded_segs = [quote(seg, safe=\"-_.\") for seg in [*namespace_segs, name]]",
        mutated="encoded_segs = [*namespace_segs, name]",
        target_tests=("tests/test_properties.py",),
    ),
    SecurityMutant(
        name="json_duplicate_key_bypass",
        rel_path="scripts/validate_cra_bundle.py",
        original="if key in out:",
        mutated="if False and key in out:",
        target_tests=("tests/test_properties.py",),
    ),
    SecurityMutant(
        name="openvex_invalid_orphan_mode_bypass",
        rel_path="scripts/validate_cra_bundle.py",
        original='if orphan_mode not in {"fail", "warn"}:',
        mutated='if False and orphan_mode not in {"fail", "warn"}:',
        target_tests=("tests/test_properties.py",),
    ),
)


def _run_pytest_against(
    tmp_scripts: Path, test_paths: tuple[str, ...]
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(tmp_scripts)
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-x",
            "--no-header",
            "-o",
            f"pythonpath={tmp_scripts}",
            *test_paths,
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def verify_isolated_baseline() -> None:
    """Confirm isolated copy imports from tmp_scripts (not ROOT) and passes clean baseline."""
    all_tests = tuple(sorted({t for m in MUTANTS for t in m.target_tests}))
    with tempfile.TemporaryDirectory(prefix="cra-baseline-") as tmp:
        tmp_action = Path(tmp) / "cra-sbom-vex"
        shutil.copytree(ACTION_DIR, tmp_action)
        tmp_scripts = tmp_action / "scripts"

        env = dict(os.environ)
        env["PYTHONPATH"] = str(tmp_scripts)
        probe = subprocess.run(
            [
                sys.executable,
                "-c",
                "import ecosystem_sbom, spdx_parser, validate_cra_bundle; "
                "print(ecosystem_sbom.__file__); print(spdx_parser.__file__); "
                "print(validate_cra_bundle.__file__)",
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        loaded_paths = [line.strip() for line in probe.stdout.splitlines() if line.strip()]
        if (
            probe.returncode != 0
            or len(loaded_paths) != 3
            or not all(
                Path(p).resolve().is_relative_to(tmp_scripts.resolve()) for p in loaded_paths
            )
        ):
            raise RuntimeError(
                f"Isolation check failed: expected imports under {tmp_scripts}, "
                f"got {loaded_paths!r} (rc={probe.returncode}, stderr={probe.stderr!r})."
            )

        baseline = _run_pytest_against(tmp_scripts, all_tests)
        if baseline.returncode != PYTEST_EXIT_OK:
            raise RuntimeError(
                f"Clean baseline failed (rc={baseline.returncode}):\n"
                f"{baseline.stdout}\n{baseline.stderr}"
            )


def run_mutant(mutant: SecurityMutant) -> tuple[str, str]:
    """Return ('KILLED' | 'SURVIVED' | 'ERROR', detail)."""
    with tempfile.TemporaryDirectory(prefix="cra-mutant-") as tmp:
        tmp_action = Path(tmp) / "cra-sbom-vex"
        shutil.copytree(ACTION_DIR, tmp_action)
        target_file = tmp_action / mutant.rel_path
        content = target_file.read_text(encoding="utf-8")
        count = content.count(mutant.original)
        if count != 1:
            return (
                "ERROR",
                f"expected 1 occurrence in {mutant.rel_path}, found {count}",
            )
        target_file.write_text(
            content.replace(mutant.original, mutant.mutated, 1),
            encoding="utf-8",
        )
        proc = _run_pytest_against(tmp_action / "scripts", mutant.target_tests)
        if proc.returncode == PYTEST_EXIT_TESTS_FAILED:
            return ("KILLED", "pytest exit 1 (assertion/test failure)")
        if proc.returncode == PYTEST_EXIT_OK:
            return ("SURVIVED", "tests passed despite mutation")
        snippet = (proc.stderr or proc.stdout).strip().splitlines()
        tail = snippet[-1] if snippet else ""
        return ("ERROR", f"unexpected pytest exit {proc.returncode}: {tail}")


def main() -> int:
    verify_isolated_baseline()
    print("[BASELINE] Clean isolated copy verified (import isolated, tests PASS).")

    failed: list[str] = []
    for mutant in MUTANTS:
        status, detail = run_mutant(mutant)
        print(f"[{status}] {mutant.name} ({mutant.rel_path}) — {detail}")
        if status != "KILLED":
            failed.append(mutant.name)
    total = len(MUTANTS)
    print(f"Summary: {total - len(failed)}/{total} security mutants killed.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
