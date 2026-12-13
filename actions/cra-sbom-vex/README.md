# `cra-sbom-vex` Composite Action

Validates CycloneDX 1.5/1.6 SBOMs, SPDX 2.2/3.0 license policies, OpenVEX v0.2.0 exploitability documents, and RFC 9116 `security.txt` files using zero external Python dependencies.

## Usage

```yaml
- name: Validate CRA & supply-chain bundle
  uses: samouraiworld/cra-readiness-kit/actions/cra-sbom-vex@<40-char-commit-sha>
  with:
    sbom-path: dist/sbom-cyclonedx.json
    vex-path: security/openvex.json
    security-txt-path: public/.well-known/security.txt
```

> Never run `uses: ./actions/cra-sbom-vex` on untrusted `pull_request` events — a pull request could otherwise modify the action, built-in presets, or validator script in its own head commit. Always pin a trusted commit SHA (or call the reusable workflow `.github/workflows/_cra-readiness.yml@<sha>`).

All inputs are forwarded exclusively through quoted `env:` variables (no inline `${{ inputs.* }}` shell interpolation). On pull requests, always supply `license-policy` from the trusted base branch or use the built-in action policy rather than an unreviewed PR file.
