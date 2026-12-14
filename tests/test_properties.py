"""Deterministic property-based tests (Hypothesis, derandomize=True) for cra-readiness-kit."""

from __future__ import annotations

import json
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from spdx_parser import (
    SpdxCatalog,
    evaluate_spdx_policy,
    parse_spdx_expression,
)
from validate_cra_bundle import (
    UTC,
    SbomIdentityIndex,
    ValidationReport,
    normalize_purl,
    parse_purl,
    validate_openvex,
    validate_security_txt,
)
from validate_cra_bundle import main as cli_main

DETERMINISTIC = settings(derandomize=True, database=None, max_examples=60, deadline=None)

CATALOG = SpdxCatalog.load_default()
KNOWN_PERMISSIVE = ("MIT", "Apache-2.0", "BSD-3-Clause", "ISC", "MPL-2.0")
KNOWN_COPYLEFT = ("GPL-3.0-only", "AGPL-3.0-only", "LGPL-3.0-only")
ALL_SAMPLE_LICENSES = KNOWN_PERMISSIVE + KNOWN_COPYLEFT


@DETERMINISTIC
@given(
    lic=st.sampled_from(ALL_SAMPLE_LICENSES),
    randomize_case=st.booleans(),
)
def test_prop_spdx_deny_always_overrides_allow(lic: str, randomize_case: bool) -> None:
    expr = lic.lower() if randomize_case else lic
    ast = parse_spdx_expression(expr, CATALOG)
    res = evaluate_spdx_policy(
        ast,
        allowed_spdx={lic},
        denied_spdx={lic},
        catalog=CATALOG,
    )
    assert not res.allowed
    assert len(res.denied_units) == 1


@DETERMINISTIC
@given(
    a=st.sampled_from(ALL_SAMPLE_LICENSES),
    b=st.sampled_from(ALL_SAMPLE_LICENSES),
    allowed=st.frozensets(st.sampled_from(ALL_SAMPLE_LICENSES)),
    denied=st.frozensets(st.sampled_from(ALL_SAMPLE_LICENSES)),
)
def test_prop_spdx_and_or_commutativity_and_soundness(
    a: str,
    b: str,
    allowed: frozenset[str],
    denied: frozenset[str],
) -> None:
    allow_set = set(allowed)
    deny_set = set(denied)

    res_a = evaluate_spdx_policy(
        parse_spdx_expression(a, CATALOG),
        allowed_spdx=allow_set,
        denied_spdx=deny_set,
        catalog=CATALOG,
    )
    res_b = evaluate_spdx_policy(
        parse_spdx_expression(b, CATALOG),
        allowed_spdx=allow_set,
        denied_spdx=deny_set,
        catalog=CATALOG,
    )

    and_ab = evaluate_spdx_policy(
        parse_spdx_expression(f"{a} AND {b}", CATALOG),
        allowed_spdx=allow_set,
        denied_spdx=deny_set,
        catalog=CATALOG,
    )
    and_ba = evaluate_spdx_policy(
        parse_spdx_expression(f"{b} AND {a}", CATALOG),
        allowed_spdx=allow_set,
        denied_spdx=deny_set,
        catalog=CATALOG,
    )
    assert and_ab.allowed == (res_a.allowed and res_b.allowed)
    assert and_ab.allowed == and_ba.allowed

    or_ab = evaluate_spdx_policy(
        parse_spdx_expression(f"{a} OR {b}", CATALOG),
        allowed_spdx=allow_set,
        denied_spdx=deny_set,
        catalog=CATALOG,
    )
    or_ba = evaluate_spdx_policy(
        parse_spdx_expression(f"{b} OR {a}", CATALOG),
        allowed_spdx=allow_set,
        denied_spdx=deny_set,
        catalog=CATALOG,
    )
    assert or_ab.allowed == (res_a.allowed or res_b.allowed)
    assert or_ab.allowed == or_ba.allowed


@DETERMINISTIC
@given(
    sentinel=st.sampled_from(["NONE", "NOASSERTION", "none", "noassertion"]),
    exempt_also=st.booleans(),
)
def test_prop_spdx_none_and_noassertion_never_allowed(sentinel: str, exempt_also: bool) -> None:
    ast = parse_spdx_expression(sentinel, CATALOG)
    res = evaluate_spdx_policy(
        ast,
        allowed_spdx={"NONE", "NOASSERTION"},
        denied_spdx=set(),
        catalog=CATALOG,
        exempted_units={"NONE", "NOASSERTION"} if exempt_also else None,
    )
    assert not res.allowed


@DETERMINISTIC
@given(
    ptype=st.sampled_from(["pypi", "npm", "cargo", "golang", "maven"]),
    pkg_parts=st.lists(
        st.from_regex(r"[A-Za-z][A-Za-z0-9]{0,6}", fullmatch=True),
        min_size=1,
        max_size=3,
    ),
    version=st.from_regex(r"[0-9]+\.[0-9]+\.[0-9]+", fullmatch=True),
    quals=st.lists(
        st.tuples(
            st.from_regex(r"[a-z]{2,6}", fullmatch=True),
            st.from_regex(r"[a-zA-Z0-9._-]{1,10}", fullmatch=True),
        ),
        max_size=3,
        unique_by=lambda kv: kv[0],
    ),
)
def test_prop_purl_canonicalization_idempotent_and_qualifier_order_invariant(
    ptype: str,
    pkg_parts: list[str],
    version: str,
    quals: list[tuple[str, str]],
) -> None:
    name = "-".join(pkg_parts)
    q_fwd = "&".join(f"{k}={v}" for k, v in quals)
    q_rev = "&".join(f"{k}={v}" for k, v in reversed(quals))
    suffix_fwd = f"?{q_fwd}" if q_fwd else ""
    suffix_rev = f"?{q_rev}" if q_rev else ""

    raw_fwd = f"pkg:{ptype}/{name}@{version}{suffix_fwd}"
    raw_rev = f"pkg:{ptype}/{name}@{version}{suffix_rev}"
    parsed = parse_purl(raw_fwd)
    assert parsed is not None
    assert normalize_purl(raw_fwd) == normalize_purl(raw_rev)
    assert normalize_purl(parsed.canonical) == parsed.canonical


@DETERMINISTIC
@given(
    parts=st.lists(
        st.from_regex(r"[A-Za-z0-9]{1,5}", fullmatch=True),
        min_size=2,
        max_size=4,
    ),
    sep_a=st.sampled_from(["-", "_", ".", "__", "--"]),
    sep_b=st.sampled_from(["-", "_", ".", "..", "-_"]),
)
def test_prop_pypi_pep503_name_normalization_invariant(
    parts: list[str],
    sep_a: str,
    sep_b: str,
) -> None:
    name_a = sep_a.join(parts)
    name_b = sep_b.join(p.upper() for p in parts)
    assert normalize_purl(f"pkg:pypi/{name_a}@1.0.0") == normalize_purl(
        f"pkg:pypi/{name_b}@1.0.0"
    )


@DETERMINISTIC
@given(
    prefix=st.from_regex(r"[a-z]{1,6}", fullmatch=True),
    suffix=st.from_regex(r"[a-z]{1,6}", fullmatch=True),
)
def test_prop_purl_rejects_parent_traversal_subpath(prefix: str, suffix: str) -> None:
    assert parse_purl(f"pkg:npm/pkg@1.0.0#{prefix}/../{suffix}") is None


@DETERMINISTIC
@given(
    scheme=st.sampled_from(["http://", "javascript:", "ftp://", "data:text/plain,"]),
    host=st.from_regex(r"[a-z]{3,8}\.[a-z]{2,4}", fullmatch=True),
    use_crlf=st.booleans(),
)
def test_prop_rfc9116_rejects_unsafe_contact_schemes(
    scheme: str,
    host: str,
    use_crlf: bool,
) -> None:
    now = datetime(2026, 12, 13, 12, 0, 0, tzinfo=UTC)
    future = (now + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
    eol = "\r\n" if use_crlf else "\n"
    raw = f"Contact: {scheme}{host}/sec{eol}Expires: {future}{eol}"
    report = ValidationReport()
    validate_security_txt(raw, now=now, report=report)
    assert report.exit_code() != 0


@DETERMINISTIC
@given(
    langs=st.lists(
        st.sampled_from(["en", "fr", "de", "es"]),
        min_size=2,
        max_size=4,
    ),
)
def test_prop_rfc9116_rejects_duplicate_preferred_languages(langs: list[str]) -> None:
    now = datetime(2026, 12, 13, 12, 0, 0, tzinfo=UTC)
    future = (now + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "Contact: mailto:security@example.org",
        f"Expires: {future}",
        *(f"Preferred-Languages: {lang}" for lang in langs),
    ]
    report = ValidationReport()
    validate_security_txt("\n".join(lines) + "\n", now=now, report=report)
    assert any(
        f.code == "SECURITY_TXT_INVALID" and "multiple Preferred-Languages" in f.message
        for f in report.findings
    )
    assert report.exit_code() != 0


@DETERMINISTIC
@given(
    orphan_mode=st.sampled_from(["fail", "warn"]),
)
def test_prop_openvex_empty_statements_always_rejected(orphan_mode: str) -> None:
    report = ValidationReport()
    validate_openvex(
        {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://example.org/vex/empty",
            "author": "Security Team",
            "timestamp": "2026-12-13T12:00:00Z",
            "statements": [],
        },
        sbom_index=SbomIdentityIndex(
            product_exact=set(),
            product_unversioned=set(),
            component_exact=set(),
            component_unversioned=set(),
        ),
        orphan_mode=orphan_mode,
        report=report,
    )
    assert any(
        f.code == "VEX_INVALID" and "non-empty statements" in f.message for f in report.findings
    )
    assert report.exit_code() != 0


@DETERMINISTIC
@given(
    target_null=st.sampled_from(["sbom", "policy"]),
)
def test_prop_cli_json_null_fails_closed(target_null: str) -> None:
    with tempfile.TemporaryDirectory(prefix="cra-prop-") as tmp:
        root = Path(tmp)
        sbom_path = root / "sbom.json"
        policy_path = root / "policy.json"
        valid_sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "timestamp": "2026-12-13T12:00:00Z",
                "component": {"type": "application", "name": "app", "version": "1.0.0"},
            },
            "components": [],
        }
        valid_policy = {"allowed_spdx": ["MIT"], "denied_spdx": []}
        sbom_path.write_text(
            "null\n" if target_null == "sbom" else json.dumps(valid_sbom),
            encoding="utf-8",
        )
        policy_path.write_text(
            "null\n" if target_null == "policy" else json.dumps(valid_policy),
            encoding="utf-8",
        )
        rc = cli_main(["--sbom", str(sbom_path), "--policy", str(policy_path)])
        assert rc != 0


def test_hardened_purl_distinctness_json_dups_rfc9116_and_orphan_mode() -> None:
    # 1. Distinct PURLs with encoded delimiters MUST NOT collapse to the same canonical identity
    p1 = parse_purl("pkg:generic/a%40b@1")
    p2 = parse_purl("pkg:generic/a@b%401")
    p3 = parse_purl("pkg:npm/evil%2Fx@1.0")
    p4 = parse_purl("pkg:npm/evil/x@1.0")
    assert p1 is not None and p2 is not None and p3 is not None and p4 is not None
    assert p1.canonical != p2.canonical
    assert p3.canonical != p4.canonical
    assert parse_purl(p1.canonical) == p1
    assert parse_purl(p3.canonical) == p3
    # Percent-encoded slash inside a subpath segment MUST be rejected (prevents identity/.. bypass)
    assert parse_purl("pkg:npm/foo@1.0#a%2Fb") is None
    assert parse_purl("pkg:npm/foo@1.0#a%2F..%2Fb") is None

    # 2. Unsupported orphan_mode MUST raise ValueError (never silently downgrade to warn)
    with pytest.raises(ValueError, match="Unsupported orphan_mode"):
        validate_openvex(
            {},
            sbom_index=SbomIdentityIndex(set(), set(), set(), set()),
            orphan_mode="strict",
            report=ValidationReport(),
        )

    # 3. Duplicate JSON keys on an otherwise valid SBOM MUST be refused (parser-differential safety)
    with tempfile.TemporaryDirectory(prefix="cra-dup-") as tmp:
        root = Path(tmp)
        sbom_p = root / "dup.json"
        pol_p = root / "pol.json"
        sbom_p.write_text(
            '{"bomFormat":"CycloneDX","bomFormat":"CycloneDX","specVersion":"1.6","version":1,'
            '"metadata":{"timestamp":"2026-12-13T12:00:00Z",'
            '"component":{"type":"application","name":"app","version":"1.0.0",'
            '"purl":"pkg:pypi/app@1.0.0","licenses":[{"expression":"MIT"}]}},'
            '"components":[]}',
            encoding="utf-8",
        )
        pol_p.write_text('{"allowed_spdx":["MIT"],"denied_spdx":[]}', encoding="utf-8")
        assert cli_main(["--sbom", str(sbom_p), "--policy", str(pol_p)]) != 0

    # 4. RFC 9116 Encryption dns:/openpgp4fpr: & IPv6 Contact valid; malformed Contact fails cleanly
    now = datetime(2026, 12, 13, 12, 0, 0, tzinfo=UTC)
    rep_ok = ValidationReport()
    validate_security_txt(
        "Contact: https://[2001:db8::1]/sec\n"
        "Encryption: dns:security.example.org?type=OPENPGPKEY\n"
        "Expires: 2027-03-01T00:00:00Z\n",
        now=now,
        report=rep_ok,
    )
    assert rep_ok.exit_code() == 0

    rep_bad = ValidationReport()
    validate_security_txt(
        "Contact: https://[\nExpires: 2027-03-01T00:00:00Z\n",
        now=now,
        report=rep_bad,
    )
    assert rep_bad.exit_code() == 6

    # tel: requires digits and RFC 3966 phone-context for local numbers
    rep_tel_bad = ValidationReport()
    validate_security_txt(
        "Contact: tel:---\nExpires: 2027-03-01T00:00:00Z\n",
        now=now,
        report=rep_tel_bad,
    )
    assert rep_tel_bad.exit_code() == 6

    rep_tel_no_ctx = ValidationReport()
    validate_security_txt(
        "Contact: tel:*1234\nExpires: 2027-03-01T00:00:00Z\n",
        now=now,
        report=rep_tel_no_ctx,
    )
    assert rep_tel_no_ctx.exit_code() == 6

    rep_tel_ok = ValidationReport()
    validate_security_txt(
        "Contact: tel:*1234;phone-context=example.org\nExpires: 2027-03-01T00:00:00Z\n",
        now=now,
        report=rep_tel_ok,
    )
    assert rep_tel_ok.exit_code() == 0

    # Malformed UTF-8 percent-sequences and lone surrogates in PURL MUST return None
    assert parse_purl("pkg:generic/bad%FF@1.0") is None
    assert parse_purl("pkg:generic/surr\ud800@1.0") is None

    # Bare email addresses in findings MUST be neutralized in Markdown summary
    from validate_cra_bundle import _sanitize_markdown_text

    sanitized = _sanitize_markdown_text("contact evil@attacker.example or https://evil.example")
    assert "evil[@]attacker.example" in sanitized
    assert "https[:]//evil.example" in sanitized
