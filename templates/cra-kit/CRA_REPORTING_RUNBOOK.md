# Internal CRA Regulatory Notification Runbook (Template)

This internal operational runbook separates statutory EU Cyber Resilience Act (Regulation (EU) 2024/2847) notifications from public Coordinated Vulnerability Disclosure (`SECURITY.md`).

## 1. Role Decision Tree (Verify With Legal Counsel)

1. **Non-commercial open-source software (Article 2 / Recital 18):** Developed and supplied outside commercial activity -> outside CRA manufacturer obligations.
2. **Open Source Software Steward (Article 24):** Legal entity systematically supporting open-source projects intended for commercial activities -> subject to tailored steward cybersecurity policy and Article 24(3) reporting obligations.
3. **Manufacturer (Article 13 & Article 14):** Entity placing a product with digital elements on the EU market in the course of a commercial activity -> full manufacturer obligations.

## 2. Article 24(3) Operational Branch — Open-Source Software Stewards

When legal counsel classifies the organization as an **Open-Source Software Steward** (and NOT a Manufacturer for the product in question):

- **Designated Owner:** Security Steward Lead (`steward-security@example.org`) + Legal Counsel.
- **Trigger & Qualification Criteria (CRA Article 24(3)):**
  1. For an **actively exploited vulnerability** in open-source software intended for commercial activities: confirm the steward is **involved in the development** of that open-source software.
  2. For a **severe incident** having an impact on the security of the open-source software: confirm it impacts **information systems provided by the open-source software steward for the development** of that software (per Article 24(3)).
  3. Record awareness timestamp in UTC and cross-check affected release tags against the archived CycloneDX SBOM and OpenVEX history.
- **Escalation & Notification Pathway (Article 24(3) -> Article 14(1), (3), and (8) mutatis mutandis):**
  1. Immediately notify the Steward Security Lead and Legal Counsel to verify Article 24(3) applicability.
  2. Follow the ENISA Single Reporting Platform timeline below (24h early warning / 72h notification / final report) scoped to the steward's direct knowledge and involvement.
  3. Coordinate remediation and public disclosure with downstream commercial manufacturers via `SECURITY.md` CVD channels without exposing unpatched exploit details prematurely.

## 3. Article 14 Reporting Timelines (Manufacturers, Effective 11 September 2026)

Submitted via the ENISA Single Reporting Platform upon awareness of an **actively exploited vulnerability** or **severe incident**:

| Stage | Deadline | Content |
| :--- | :--- | :--- |
| Early Warning | Within 24 hours of awareness | Member States potentially affected and initial indication of exploitation or incident |
| Vulnerability / Incident Notification | Within 72 hours of awareness | General information, nature of exploit/incident, and corrective or mitigating measures |
| Final Report (Actively Exploited Vulnerability) | Within 14 days after a corrective or mitigating measure is available | Vulnerability details, root cause, and remediation |
| Final Report (Severe Incident) | Within 1 month after the 72-hour notification | Full severity assessment, root cause, and applied mitigations |

## 4. Release Archival (Article 13(13) — 10-Year or Support-Period Retention)

Ephemeral CI artifacts are NOT compliant technical documentation. Attach the validated CycloneDX SBOM, OpenVEX document, and release summary to every immutable release tag and archive them for **at least 10 years after the product is placed on the market or for the duration of the support period, whichever is longer** (CRA Article 13(13)).
