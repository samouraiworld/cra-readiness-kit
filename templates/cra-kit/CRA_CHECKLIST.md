# CRA Readiness Checklist (Automated CI vs Organizational Duties)

## Automated by This Kit (CI Checks)
- [ ] CycloneDX 1.5/1.6 SBOM structural validation (`sbom-schema-valid`).
- [ ] Recursive global `bom-ref` uniqueness and canonical `purl` verification on libraries (`policy-checks-passed`).
- [ ] Supply-chain hygiene (outside statutory CRA): SPDX license expression policy evaluation (`+` > `WITH` > `AND` > `OR`) with expiring component-scoped exceptions.
- [ ] Optional OpenVEX v0.2.0 format and product/subcomponent cross-verification.
- [ ] Optional RFC 9116 `security.txt` syntax and freshness verification.

## Required Outside CI (Release & Organizational Obligations)
- [ ] Classify legal role under Regulation (EU) 2024/2847 (Manufacturer vs Art. 24 Open Source Steward vs non-commercial FOSS).
- [ ] Attach SBOM and release summary to immutable versioned releases and archive for at least 10 years or the support period, whichever is longer (Art. 13(13)).
- [ ] Maintain private CVD intake (`SECURITY.md`) and ENISA Art. 14 notification runbook (`CRA_REPORTING_RUNBOOK.md`).
- [ ] Perform risk assessment, conformity assessment, and security update lifecycle management.
