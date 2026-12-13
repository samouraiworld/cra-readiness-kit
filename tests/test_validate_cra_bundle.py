"""Full positive and negative mutation matrix for validate_cra_bundle.py."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from spdx_parser import SpdxCatalog
from validate_cra_bundle import (
    SbomIdentityIndex,
    ValidationReport,
    main,
    parse_purl,
    render_markdown_summary,
    validate_openvex,
    validate_sbom_and_licenses,
    validate_security_txt,
)

UTC = timezone.utc  # noqa: UP017
NOW = datetime(2026, 12, 13, 12, 0, 0, tzinfo=UTC)


def _valid_sbom() -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "app-root",
                "name": "example-app",
                "version": "1.0.0",
                "purl": "pkg:pypi/example-app@1.0.0",
                "licenses": [{"license": {"id": "MIT"}}],
            }
        },
        "components": [
            {
                "type": "library",
                "bom-ref": "lib-1",
                "name": "example-lib",
                "version": "2.1.0",
                "purl": "pkg:pypi/example-lib@2.1.0",
                "licenses": [{"expression": "MIT OR Apache-2.0"}],
            },
            {
                "type": "file",
                "bom-ref": "file-1",
                "name": "config/defaults.yaml",
                "licenses": [{"license": {"id": "MIT"}}],
            },
        ],
    }


def _permissive_policy() -> dict[str, Any]:
    return {
        "allowed_spdx": ["MIT", "Apache-2.0"],
        "denied_spdx": ["GPL-3.0-only"],
        "exceptions": [],
    }


def test_valid_sbom_vex_and_security_txt_pass_cli(tmp_path: Path) -> None:
    sbom_p = tmp_path / "sbom.json"
    pol_p = tmp_path / "policy.json"
    vex_p = tmp_path / "vex.json"
    sec_p = tmp_path / "security.txt"
    sum_p = tmp_path / "summary.md"
    js_p = tmp_path / "report.json"
    out_p = tmp_path / "github_output.txt"

    sbom_p.write_text(json.dumps(_valid_sbom()), encoding="utf-8")
    pol_p.write_text(json.dumps(_permissive_policy()), encoding="utf-8")
    vex_p.write_text(
        Path("templates/cra-kit/openvex.example.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    sec_p.write_text(
        Path("templates/cra-kit/security.txt").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    rc = main(
        [
            "--sbom",
            str(sbom_p),
            "--policy",
            str(pol_p),
            "--vex",
            str(vex_p),
            "--security-txt",
            str(sec_p),
            "--now",
            "2026-12-13T12:00:00Z",
            "--fail-on-unlicensed",
            "--summary-out",
            str(sum_p),
            "--json-out",
            str(js_p),
            "--github-output",
            str(out_p),
        ]
    )
    assert rc == 0
    summary = sum_p.read_text(encoding="utf-8")
    assert "CRA Statutory-Aligned Inputs" in summary
    assert "Kit Policy & Hygiene Checks" in summary
    assert "Out-of-CI Organizational Obligations" in summary

    rep = json.loads(js_p.read_text(encoding="utf-8"))
    assert rep["sbom_schema_valid"] is True
    assert rep["policy_checks_passed"] is True
    assert rep["component_count"] == 2
    assert rep["vex_statements"] == 1

    gh_out = out_p.read_text(encoding="utf-8")
    assert "sbom-schema-valid=true" in gh_out
    assert "vex-statements=1" in gh_out


def test_sbom_schema_vs_policy_and_recursive_inventory() -> None:
    cat = SpdxCatalog.load_default()
    pol = _permissive_policy()

    # 1. Unsupported CycloneDX 1.7 -> exit 2, SBOM_UNSUPPORTED_VERSION
    s17 = _valid_sbom()
    s17["specVersion"] = "1.7"
    r1 = ValidationReport()
    validate_sbom_and_licenses(
        s17, policy=pol, catalog=cat, fail_on_unlicensed=False, now=NOW, report=r1
    )
    assert r1.sbom_schema_valid is False
    assert r1.exit_code() == 2
    assert any(f.code == "SBOM_UNSUPPORTED_VERSION" for f in r1.findings)

    # 2. components as dict (not list) -> SBOM_SCHEMA_INVALID (exit 2)
    s_obj_comp = _valid_sbom()
    s_obj_comp["components"] = {"bad": "object"}
    r_obj = ValidationReport()
    validate_sbom_and_licenses(
        s_obj_comp, policy=pol, catalog=cat, fail_on_unlicensed=False, now=NOW, report=r_obj
    )
    assert r_obj.sbom_schema_valid is False
    assert r_obj.exit_code() == 2

    # 3. Missing metadata.component is a policy error (exit 3), NOT schema error
    s_nometa = _valid_sbom()
    del s_nometa["metadata"]
    r_nm = ValidationReport()
    validate_sbom_and_licenses(
        s_nometa, policy=pol, catalog=cat, fail_on_unlicensed=False, now=NOW, report=r_nm
    )
    assert r_nm.sbom_schema_valid is True
    assert r_nm.policy_checks_passed is False
    assert r_nm.exit_code() == 3
    assert any(f.code == "SBOM_PRODUCT_UNIDENTIFIED" for f in r_nm.findings)

    # 4. Duplicate bom-ref in nested metadata.component.components AND nested services
    sdup = _valid_sbom()
    sdup["metadata"]["component"]["components"] = [
        {
            "type": "library",
            "bom-ref": "lib-1",
            "name": "nested-under-root",
            "version": "1.0.0",
            "licenses": [{"license": {"id": "GPL-3.0-only"}}],
        }
    ]
    sdup["services"] = [
        {
            "name": "outer-svc",
            "bom-ref": "svc-1",
            "services": [{"name": "inner-svc", "bom-ref": "svc-1"}],
        }
    ]
    r2 = ValidationReport()
    validate_sbom_and_licenses(
        sdup, policy=pol, catalog=cat, fail_on_unlicensed=False, now=NOW, report=r2
    )
    dup_refs = [f for f in r2.findings if f.code == "SBOM_DUPLICATE_BOM_REF"]
    assert len(dup_refs) == 2
    # Nested library under metadata.component also checked for missing PURL AND denied license
    assert any(f.code == "SBOM_MISSING_LIBRARY_PURL" for f in r2.findings)
    assert any(f.code == "LICENSE_DENIED" for f in r2.findings)


def test_license_edge_cases_and_strict_exceptions() -> None:
    cat = SpdxCatalog.load_default()
    pol = _permissive_policy()

    # 1. Empty / malformed licenses entries MUST NOT bypass --fail-on-unlicensed
    bad_cases: list[list[dict[str, Any]]] = [
        [{}],
        [{"license": {"url": "https://example.org"}}],
        [{"expression": 42}],
    ]
    for bad_licenses in bad_cases:
        sbom = _valid_sbom()
        sbom["components"][0]["licenses"] = bad_licenses
        rep = ValidationReport()
        validate_sbom_and_licenses(
            sbom, policy=pol, catalog=cat, fail_on_unlicensed=True, now=NOW, report=rep
        )
        assert rep.exit_code() == 4
        assert any(f.code == "LICENSE_UNDECLARED" for f in rep.findings)
        assert any(f.code == "LICENSE_DENIED" for f in rep.findings)

    # 2. Known license.name alias resolves cleanly; unknown license.name -> LICENSE_UNSTRUCTURED
    sbom_alias = _valid_sbom()
    sbom_alias["components"][0]["licenses"] = [{"license": {"name": "MIT License"}}]
    r_alias = ValidationReport()
    validate_sbom_and_licenses(
        sbom_alias, policy=pol, catalog=cat, fail_on_unlicensed=True, now=NOW, report=r_alias
    )
    assert r_alias.exit_code() == 0

    sbom_unstruct = _valid_sbom()
    sbom_unstruct["components"][0]["licenses"] = [{"license": {"name": "Custom Corp EULA"}}]
    r_unstruct = ValidationReport()
    validate_sbom_and_licenses(
        sbom_unstruct, policy=pol, catalog=cat, fail_on_unlicensed=True, now=NOW, report=r_unstruct
    )
    assert any(f.code == "LICENSE_UNSTRUCTURED" for f in r_unstruct.findings)

    # 3. Exception missing reason/reviewer or with unknown spdx_unit is REJECTED (never applied)
    sbom_gpl = _valid_sbom()
    sbom_gpl["components"][0]["licenses"] = [{"expression": "GPL-3.0-only"}]
    pol_incomplete_exc = {
        **_permissive_policy(),
        "exceptions": [
            {
                "component_purl_pattern": "pkg:pypi/example-lib@*",
                "spdx_unit": "GPL-3.0-only",
                "expires_at": "2027-01-01T00:00:00Z",
            }
        ],
    }
    r_inc = ValidationReport()
    validate_sbom_and_licenses(
        sbom_gpl,
        policy=pol_incomplete_exc,
        catalog=cat,
        fail_on_unlicensed=False,
        now=NOW,
        report=r_inc,
    )
    assert any(f.code == "POLICY_EXCEPTION_INVALID" for f in r_inc.findings)
    assert any(f.code == "LICENSE_DENIED" for f in r_inc.findings)

    # 4. Valid future exception allows GPL-3.0-only; expired fails EXCEPTION_EXPIRED
    pol_valid_exc = {
        **_permissive_policy(),
        "exceptions": [
            {
                "component_purl_pattern": "pkg:pypi/example-lib@*",
                "spdx_unit": "GPL-3.0-only",
                "reason": "Isolated CLI tool invoked via subprocess",
                "reviewer": "sec-lead@example.org",
                "expires_at": "2027-01-01T00:00:00Z",
            }
        ],
    }
    r_ok = ValidationReport()
    validate_sbom_and_licenses(
        sbom_gpl, policy=pol_valid_exc, catalog=cat, fail_on_unlicensed=False, now=NOW, report=r_ok
    )
    assert r_ok.exit_code() == 0

    pol_expired_exc = {
        **_permissive_policy(),
        "exceptions": [
            {
                "component_purl_pattern": "pkg:pypi/example-lib@*",
                "spdx_unit": "GPL-3.0-only",
                "reason": "Temporary",
                "reviewer": "sec-lead@example.org",
                "expires_at": "2026-01-01T00:00:00Z",
            }
        ],
    }
    r_exp = ValidationReport()
    validate_sbom_and_licenses(
        _valid_sbom(),
        policy=pol_expired_exc,
        catalog=cat,
        fail_on_unlicensed=False,
        now=NOW,
        report=r_exp,
    )
    assert any(f.code == "EXCEPTION_EXPIRED" for f in r_exp.findings)


def test_purl_canonicalization_preserves_subpath_and_sorts_qualifiers() -> None:
    p1 = parse_purl("pkg:PYPI/Example_Lib@1.0.0?b=2&a=1#sub/a")
    p2 = parse_purl("pkg:pypi/example-lib@1.0.0?a=1&b=2#sub/a")
    p3 = parse_purl("pkg:pypi/example-lib@1.0.0?a=1&b=2#sub/b")
    assert p1 is not None and p2 is not None and p3 is not None
    assert p1.canonical == p2.canonical
    assert p1.canonical != p3.canonical
    assert parse_purl("pkg:pypi/example-lib@1.0.0#../escape") is None


def test_openvex_hardening_empty_index_subpaths_and_invalid_justification() -> None:
    idx = SbomIdentityIndex(
        product_exact={"pkg:pypi/example-app@1.0.0"},
        product_unversioned={"pkg:pypi/example-app"},
        component_exact={"pkg:pypi/example-lib@2.1.0"},
        component_unversioned={"pkg:pypi/example-lib"},
    )
    base_vex: dict[str, Any] = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.org/vex/1",
        "author": "Security",
        "timestamp": "2026-12-13t10:00:00z",
        "version": 1,
        "statements": [],
    }

    # 1. List @context does not crash with TypeError -> VEX_INVALID
    r_ctx = ValidationReport()
    validate_openvex(
        {**base_vex, "@context": ["https://openvex.dev/ns/v0.2.0"]},
        sbom_index=idx,
        orphan_mode="fail",
        report=r_ctx,
    )
    assert any(f.code == "VEX_INVALID" for f in r_ctx.findings)

    # 2. Invalid justification paired with impact_statement MUST still fail VEX_INVALID
    vex_bad_just = {
        **base_vex,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2026-1"},
                "products": [{"@id": "pkg:pypi/example-app"}],  # unversioned fallback works!
                "status": "not_affected",
                "justification": "made_up_justification",
                "impact_statement": "Not reachable.",
            }
        ],
    }
    r_just = ValidationReport()
    validate_openvex(vex_bad_just, sbom_index=idx, orphan_mode="fail", report=r_just)
    assert any(f.code == "VEX_INVALID" for f in r_just.findings)

    # 3. Empty SBOM index flags orphan VEX products and blocks component_not_present
    empty_idx = SbomIdentityIndex(set(), set(), set(), set())
    vex_cnp_orphan_parent = {
        **base_vex,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2026-2"},
                "products": [
                    {
                        "@id": "pkg:pypi/missing-app@1.0.0",
                        "subcomponents": [{"@id": "pkg:pypi/absent-lib@1.0.0"}],
                    }
                ],
                "status": "not_affected",
                "justification": "component_not_present",
            }
        ],
    }
    r_empty = ValidationReport()
    validate_openvex(
        vex_cnp_orphan_parent, sbom_index=empty_idx, orphan_mode="fail", report=r_empty
    )
    orphan_findings = [f for f in r_empty.findings if f.code == "VEX_ORPHAN_PRODUCT"]
    assert len(orphan_findings) == 2

    # 4. Valid component_not_present passes when parent resolves (including via unversioned PURL)
    vex_cnp_ok = {
        **base_vex,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2026-3"},
                "products": [
                    {
                        "@id": "pkg:pypi/example-app",
                        "subcomponents": [{"@id": "pkg:pypi/not-installed@9.9.9"}],
                    }
                ],
                "status": "not_affected",
                "justification": "component_not_present",
            }
        ],
    }
    r_ok = ValidationReport()
    validate_openvex(vex_cnp_ok, sbom_index=idx, orphan_mode="fail", report=r_ok)
    assert r_ok.exit_code() == 0


def test_security_txt_rfc9116_hardening() -> None:
    # 1. Case-insensitive fields + lowercase RFC 3339 t/z + PGP cleartext valid
    pgp_signed = (
        "-----BEGIN PGP SIGNED MESSAGE-----\r\n"
        "Hash: SHA512\r\n\r\n"
        "contact: tel:+33-1-23-45-67-89\r\n"
        "expires: 2027-06-01t00:00:00z\r\n"
        "-----BEGIN PGP SIGNATURE-----\r\n"
        "fake-sig\r\n"
        "-----END PGP SIGNATURE-----\r\n"
    )
    r_ok = ValidationReport()
    validate_security_txt(pgp_signed, now=NOW, report=r_ok)
    assert r_ok.exit_code() == 0

    # 2. Truncated PGP framing rejected
    pgp_trunc = (
        "-----BEGIN PGP SIGNED MESSAGE-----\n"
        "Hash: SHA512\n\n"
        "Contact: mailto:sec@example.org\n"
        "Expires: 2027-06-01T00:00:00Z\n"
    )
    r_trunc = ValidationReport()
    validate_security_txt(pgp_trunc, now=NOW, report=r_trunc)
    assert any(f.code == "SECURITY_TXT_INVALID" for f in r_trunc.findings)

    # 3. Duplicate Expires (mixed case) rejected
    dup_exp = (
        "Contact: https://example.org/sec\n"
        "Expires: 2027-06-01T00:00:00Z\n"
        "expires: 2027-07-01T00:00:00Z\n"
    )
    r_dup = ValidationReport()
    validate_security_txt(dup_exp, now=NOW, report=r_dup)
    assert any(f.code == "SECURITY_TXT_INVALID" for f in r_dup.findings)

    # 4. Hostless https:// Contact rejected
    bad_https = "Contact: https:///no-host\nExpires: 2027-06-01T00:00:00Z\n"
    r_https = ValidationReport()
    validate_security_txt(bad_https, now=NOW, report=r_https)
    assert any(f.code == "SECURITY_TXT_INVALID" for f in r_https.findings)

    # 5. Exotic Unicode line separator rejected
    bad_ls = "Contact: mailto:sec@example.org\u2028Expires: 2027-06-01T00:00:00Z\n"
    r_ls = ValidationReport()
    validate_security_txt(bad_ls, now=NOW, report=r_ls)
    assert any(f.code == "SECURITY_TXT_INVALID" for f in r_ls.findings)


def test_markdown_summary_escapes_untrusted_injection_and_malformed_json_writes_report(
    tmp_path: Path,
) -> None:
    rep = ValidationReport()
    sbom = _valid_sbom()
    sbom["components"][0]["name"] = "evil\n![phish](https://evil.test)"
    sbom["components"][0]["licenses"] = [{"expression": "GPL-3.0-only"}]
    validate_sbom_and_licenses(
        sbom,
        policy=_permissive_policy(),
        catalog=SpdxCatalog.load_default(),
        fail_on_unlicensed=False,
        now=NOW,
        report=rep,
    )
    md = render_markdown_summary(rep)
    assert "![phish](https://evil.test)" not in md
    assert "https://evil.test" not in md
    assert r"\!\[phish\]\(https[:]//evil.test\)" in md

    # Malformed SBOM JSON still writes JSON & summary reports and returns exit 2
    bad_sbom = tmp_path / "bad.json"
    bad_sbom.write_text("{not-json", encoding="utf-8")
    pol_p = tmp_path / "pol.json"
    pol_p.write_text(json.dumps(_permissive_policy()), encoding="utf-8")
    js_out = tmp_path / "out.json"
    rc = main(["--sbom", str(bad_sbom), "--policy", str(pol_p), "--json-out", str(js_out)])
    assert rc == 2
    assert js_out.exists()
    assert json.loads(js_out.read_text(encoding="utf-8"))["sbom_schema_valid"] is False


def test_isolated_python_mode_immune_to_cwd_json_hijack(tmp_path: Path) -> None:
    """Verify `python3 -I` ignores a malicious json.py placed in cwd (PR workspace)."""
    (tmp_path / "json.py").write_text("raise RuntimeError('HIJACKED')\n", encoding="utf-8")
    sbom_p = tmp_path / "sbom.json"
    sbom_p.write_text(json.dumps(_valid_sbom()), encoding="utf-8")
    pol_p = tmp_path / "pol.json"
    pol_p.write_text(json.dumps(_permissive_policy()), encoding="utf-8")

    script = Path("actions/cra-sbom-vex/scripts/validate_cra_bundle.py").resolve()
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-I", str(script), "--sbom", str(sbom_p), "--policy", str(pol_p)],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_deep_hardening_null_root_license_cdx16_openvex_purl_and_rfc9116(tmp_path: Path) -> None:
    cat = SpdxCatalog.load_default()
    pol = _permissive_policy()

    # 1. JSON null SBOM / policy / VEX must fail closed (never exit 0)
    null_sbom = tmp_path / "null_sbom.json"
    pol_p = tmp_path / "pol.json"
    null_vex = tmp_path / "null_vex.json"
    null_sbom.write_text("null", encoding="utf-8")
    pol_p.write_text(json.dumps(pol), encoding="utf-8")
    null_vex.write_text("null", encoding="utf-8")
    assert main(["--sbom", str(null_sbom), "--policy", str(pol_p)]) == 2

    valid_sbom_p = tmp_path / "valid_sbom.json"
    valid_sbom_p.write_text(json.dumps(_valid_sbom()), encoding="utf-8")
    assert main(["--sbom", str(valid_sbom_p), "--policy", str(pol_p), "--vex", str(null_vex)]) == 5

    # 2. Root metadata.component license policy is enforced (denied license rejected)
    sbom_root_gpl = _valid_sbom()
    sbom_root_gpl["metadata"]["component"]["licenses"] = [{"license": {"id": "GPL-3.0-only"}}]
    rep_root = ValidationReport()
    validate_sbom_and_licenses(
        sbom_root_gpl, policy=pol, catalog=cat, fail_on_unlicensed=True, now=NOW, report=rep_root
    )
    assert rep_root.exit_code() == 4

    # 3. CycloneDX 1.6 accepts cryptographic-asset; 1.5 rejects it
    sbom_crypto16 = _valid_sbom()
    sbom_crypto16["components"].append(
        {"type": "cryptographic-asset", "bom-ref": "crypto-1", "name": "ed25519-key"}
    )
    r16 = ValidationReport()
    validate_sbom_and_licenses(
        sbom_crypto16, policy=pol, catalog=cat, fail_on_unlicensed=False, now=NOW, report=r16
    )
    assert r16.sbom_schema_valid is True
    sbom_crypto15 = json.loads(json.dumps(sbom_crypto16))
    sbom_crypto15["specVersion"] = "1.5"
    r15 = ValidationReport()
    validate_sbom_and_licenses(
        sbom_crypto15, policy=pol, catalog=cat, fail_on_unlicensed=False, now=NOW, report=r15
    )
    assert r15.sbom_schema_valid is False

    # 4. PURL qualifier canonical re-encoding prevents delimiter collision + PEP 503 PyPI norm
    p_a = parse_purl("pkg:pypi/My.Pkg__Name@1.0?a=1%26b%3D2")
    p_b = parse_purl("pkg:pypi/my-pkg-name@1.0?a=1&b=2")
    assert p_a is not None and p_b is not None
    assert p_a.unversioned == p_b.unversioned == "pkg:pypi/my-pkg-name"
    assert p_a.canonical != p_b.canonical

    # 5. Empty OpenVEX statements[] is rejected
    empty_vex = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.org/vex/empty",
        "author": "Security Team",
        "timestamp": "2026-12-13T00:00:00Z",
        "version": 1,
        "statements": [],
    }
    rv = ValidationReport()
    validate_openvex(
        empty_vex,
        sbom_index=SbomIdentityIndex(set(), set(), set(), set()),
        orphan_mode="fail",
        report=rv,
    )
    assert rv.exit_code() == 5

    # 6. RFC 9116 rejects duplicate Preferred-Languages, HTTP Policy, and bare CR via CLI
    bad_sec = tmp_path / "bad_security.txt"
    bad_sec.write_bytes(
        b"Contact: https://example.org/sec\r"
        b"Expires: 2027-06-01T00:00:00Z\n"
        b"Preferred-Languages: en\n"
        b"Preferred-Languages: fr\n"
        b"Policy: http://example.org/policy\n"
    )
    assert (
        main(
            [
                "--sbom",
                str(valid_sbom_p),
                "--policy",
                str(pol_p),
                "--security-txt",
                str(bad_sec),
                "--now",
                "2026-12-13T12:00:00Z",
            ]
        )
        == 6
    )
