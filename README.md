# CRA Readiness Kit

Reusable GitHub Actions workflows, CycloneDX 1.6 SBOM and OpenVEX verification composite action, SPDX license policy gate, and coordinated vulnerability disclosure templates for European Cyber Resilience Act (CRA) readiness.

Initial contribution by **Samouraï Coop**, engineered to complement existing CVE and workflow scanners (such as Trivy and Zizmor in `suitenumerique/ci`) without duplication.

## Problem Statement

Under the EU Cyber Resilience Act (Regulation (EU) 2024/2847), vulnerability reporting obligations took effect on 11 September 2026 and full compliance obligations take effect on 11 December 2027. Many European open-source workspace repositories already run vulnerability scanners, yet lack automated CI gates for:

- Producing and validating non-empty, structurally compliant **CycloneDX 1.6** SBOMs.
- Enforcing an explicit **SPDX license allowlist** before release to prevent accidental strong-copyleft or non-OSI contamination (the `default-permissive` preset allows standard permissive licenses plus file-scoped weak-copyleft `MPL-2.0`; customize or remove `MPL-2.0` for strict permissive-only policies).
- Validating machine-readable **OpenVEX** exploitability statements alongside SBOM artifacts.
- Maintaining standardized RFC 9116 `security.txt` and coordinated vulnerability disclosure playbooks.

## What This Repository Provides

- **[Specification (`spec/v0.1.md`)](./spec/v0.1.md)**: exact composite action interface (`actions/cra-sbom-vex`), reusable workflow contract (`.github/workflows/_cra-readiness.yml`), validation rules, and CRA traceability matrix.
- **[Implementation Plan (`PLAN.md`)](./PLAN.md)**: milestone plan for the validator scripts, GitHub composite action, reusable workflow, CRA disclosure templates, and local automated `bats` + `pytest` suite.
- **Rust (Cargo) & Go Ecosystem Support (`v0.2`)**:
  - **[Zero-dependency SBOM generator (`actions/cra-sbom-vex/scripts/ecosystem_sbom.py`)](./actions/cra-sbom-vex/scripts/ecosystem_sbom.py)**: converts `Cargo.lock`/`Cargo.toml` (with static `unsafe` / `extern` FFI / `build.rs` audit properties) and `go.mod`/`go.sum` directly into validated CycloneDX 1.6 SBOMs, verified in CI on [`examples/rust-crate`](./examples/rust-crate) and [`examples/go-module`](./examples/go-module).
  - **[Reference `cargo-deny` template (`templates/cra-kit/deny.toml`)](./templates/cra-kit/deny.toml)**: aligned with the `default-permissive` policy preset.
- **Formal & Deterministic Verification** (dev/CI only; runtime scripts remain zero-dependency Python stdlib):
  - **[Z3 SMT proofs (`formal/verify_policy.py`)](./formal/verify_policy.py)**: non-vacuous UNSAT proofs for SPDX deny-overrides-allow & boolean algebra soundness, monotonic SBOM error aggregation, OpenVEX v0.2.0 triage/orphan strictness, and RFC 9116 expiry/URI guards.
  - **Deterministic property-based tests (`tests/test_properties.py`)**: fixed-seed (`derandomize=True`) Hypothesis tests over the vendored SPDX 3.25.0 catalog, PURL/PEP 503 canonicalization, OpenVEX, RFC 9116, and fail-closed JSON `null` handling.
  - **Security mutation gate (`scripts/mutation_check.py`)**: isolated baseline + 100% kill-rate verification over 7 critical validation guards.

## Quickstart

```bash
make help
make verify
```

## Licensing & Governance

- Workflows, actions, scripts, and templates: [MIT License](./LICENSE).
- Specification documents under `spec/`: [CC-BY-4.0](./LICENSE-SPEC).
- Contributions follow the [Developer Certificate of Origin](./CONTRIBUTING.md).
- Security disclosures follow [SECURITY.md](./SECURITY.md).
