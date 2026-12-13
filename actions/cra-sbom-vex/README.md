# `cra-sbom-vex` Composite Action

Validates CycloneDX 1.5/1.6 SBOMs, SPDX 2.2/3.0 license policies, OpenVEX v0.2.0 exploitability documents, and RFC 9116 `security.txt` files using zero external Python dependencies.

## Usage

```yaml
- name: Validate CRA & supply-chain bundle
  uses: ./actions/cra-sbom-vex
  with:
    sbom-path: dist/sbom-cyclonedx.json
    vex-path: security/openvex.json
    security-txt-path: public/.well-known/security.txt
```

All inputs are forwarded exclusively through quoted `env:` variables (no inline `${{ inputs.* }}` shell interpolation). On pull requests, always supply `license-policy` from the trusted base branch or use the built-in action policy rather than an unreviewed PR file.
