# Implementation Plan — `cra-readiness-kit`

Status: Spec Hardened — Ready for Milestone M1  
Target Stack: Python 3.12+ stdlib policy validator + pinned CycloneDX JSON Schema validator, Bash + `bats` for action tests, GitHub Actions YAML with **mandatory** `actionlint` and `zizmor` CI gates.

## Repository Layout (Target)

```text
cra-readiness-kit/
├── spec/v0.1.md                          # Hardened normative specification (CC-BY-4.0)
├── actions/cra-sbom-vex/
│   ├── action.yml                        # Composite action (SHA-pinned, env:-only inputs)
│   ├── README.md                         # Usage docs matching suitenumerique/ci style
│   ├── scripts/
│   │   ├── validate_cra_bundle.py        # Zero-dep stdlib policy/SPDX/OpenVEX/RFC9116 engine
│   │   └── spdx_parser.py                # Recursive-descent SPDX 2.2/3.0 parser (+ > WITH > AND > OR)
│   ├── data/
│   │   ├── spdx-licenses.json            # Vendored pinned SPDX license & exception IDs
│   │   └── cyclonedx-1.6.schema.json     # Vendored pinned official CycloneDX 1.6 JSON Schema
│   └── policies/
│       ├── default-permissive.json       # MIT/Apache-2.0/BSD/ISC allowlist
│       └── default-copyleft-ok.json      # Includes AGPL/GPL/MPL/LGPL for copyleft repos
├── .github/workflows/
│   ├── _cra-readiness.yml                # Reusable workflow (permissions: {}, base-ref policy loading)
│   └── ci.yml                            # Self-test workflow (pytest + bats + actionlint + zizmor)
├── templates/cra-kit/
│   ├── SECURITY.md                       # Public CVD policy only
│   ├── CRA_REPORTING_RUNBOOK.md          # Internal Art. 14 / Art. 24 ENISA reporting & role tree
│   ├── security.txt                      # RFC 9116 starter template
│   ├── openvex.example.json              # Valid OpenVEX v0.2.0 example
│   └── CRA_CHECKLIST.md                  # Automated CI vs release archival vs legal duties
└── tests/
    ├── fixtures/                         # Positive + negative matrix for every normative error code
    ├── test_spdx_parser.py               # Precedence, WITH, LicenseRef, +, parentheses
    ├── test_validate_cra_bundle.py       # Full mutation matrix (SBOM, OpenVEX, RFC 9116, --now clock)
    └── action.bats                       # Shell quoting, env: isolation, end-to-end action test
```

## Milestones

### M1 — SPDX Parser, Policy Validator & Full Mutation Matrix (2 days)
- Implement `spdx_parser.py` (`+` > `WITH` > `AND` > `OR`, parentheses, `LicenseRef-*`, vendored SPDX list) and `validate_cra_bundle.py` (recursive `bom-ref`, library `purl`, OpenVEX v0.2.0 `products[]`/`subcomponents[]`/`component_not_present`, RFC 9116 Net-Unicode + PGP cleartext + `--now`).
- Vendor pinned official CycloneDX 1.5/1.6 schemas and wire schema validation cleanly separate from policy checks.
- Build positive and negative fixtures for every single error code in `spec/v0.1.md` §3.
- **Gate:** `pytest`, `ruff check`, `mypy --strict` 100 % green.

### M2 — Hardened Composite Action, Reusable Workflow & CRA Templates (2 days)
- Author `actions/cra-sbom-vex/action.yml` with strict `env:` input binding (zero `${{ inputs.* }}` inside `run:`), default `sbom-source: existing` (Trivy/build output), and `.github/workflows/_cra-readiness.yml` enforcing trusted base-ref policy provenance and `permissions: {}`.
- Author separated `SECURITY.md`, `CRA_REPORTING_RUNBOOK.md`, `security.txt`, `openvex.example.json`, and `CRA_CHECKLIST.md`.
- Write `tests/action.bats` exercising shell quoting, adversarial input strings, and end-to-end summary output.
- **Gate:** `make verify` passes locally; `actionlint` and `zizmor` pass with 0 findings.

### M3 — Multi-Model Adversarial Audit & Hardening (1 day)
- Run blind multi-family audit on SPDX parser edge cases, OpenVEX product/subcomponent matching, PR policy-tampering vectors, and CRA legal accuracy.
- Remediate all confirmed P0/P1 findings and pass OSS hygiene gates.
