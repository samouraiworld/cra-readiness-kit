"""Tests for SPDX 2.2/3.0 recursive-descent parser precedence, WITH, LicenseRef, and policy."""

from __future__ import annotations

import pytest
from spdx_parser import (
    MAX_DEPTH,
    MAX_TOKENS,
    SpdxCatalog,
    SpdxParseError,
    evaluate_spdx_policy,
    parse_atomic_spdx_unit,
    parse_spdx_expression,
)


def test_precedence_and_binds_tighter_than_or() -> None:
    cat = SpdxCatalog.load_default()
    allowed = {"MIT", "Apache-2.0"}
    denied = {"GPL-3.0-only"}

    r1 = evaluate_spdx_policy(
        parse_spdx_expression("MIT OR GPL-3.0-only AND Apache-2.0", cat),
        allowed_spdx=allowed,
        denied_spdx=denied,
        catalog=cat,
    )
    assert r1.allowed is True

    r2 = evaluate_spdx_policy(
        parse_spdx_expression("(MIT OR Apache-2.0) AND GPL-3.0-only", cat),
        allowed_spdx=allowed,
        denied_spdx=denied,
        catalog=cat,
    )
    assert r2.allowed is False
    assert "GPL-3.0-only" in r2.denied_units

    r3 = evaluate_spdx_policy(
        parse_spdx_expression("MIT AND GPL-3.0-only OR Apache-2.0", cat),
        allowed_spdx=allowed,
        denied_spdx=denied,
        catalog=cat,
    )
    assert r3.allowed is True

    r4 = evaluate_spdx_policy(
        parse_spdx_expression("GPL-3.0-only AND (MIT OR Apache-2.0)", cat),
        allowed_spdx=allowed,
        denied_spdx=denied,
        catalog=cat,
    )
    assert r4.allowed is False


def test_with_exception_evaluated_as_atomic_policy_unit() -> None:
    cat = SpdxCatalog.load_default()
    res_ok = evaluate_spdx_policy(
        parse_spdx_expression("Apache-2.0 WITH LLVM-exception", cat),
        allowed_spdx={"Apache-2.0 WITH LLVM-exception"},
        denied_spdx={"GPL-3.0-only"},
        catalog=cat,
    )
    assert res_ok.allowed is True

    res_bad = evaluate_spdx_policy(
        parse_spdx_expression("Apache-2.0 WITH OpenSSL-exception", cat),
        allowed_spdx={"Apache-2.0"},
        denied_spdx=set(),
        catalog=cat,
    )
    assert res_bad.allowed is False


def test_full_spdx_catalog_and_documentref_licenseref() -> None:
    cat = SpdxCatalog.load_default()
    # Official SPDX 3.25.0 catalog includes BlueOak-1.0.0 (previously absent from subset)
    res_blueoak = evaluate_spdx_policy(
        parse_spdx_expression("BlueOak-1.0.0", cat),
        allowed_spdx={"BlueOak-1.0.0"},
        denied_spdx=set(),
        catalog=cat,
    )
    assert res_blueoak.allowed is True

    # DocumentRef-x:LicenseRef-y parses cleanly and can be explicitly allowed
    doc_ref = parse_spdx_expression("DocumentRef-spdx-tool-1.2:LicenseRef-Custom-1", cat)
    res_docref = evaluate_spdx_policy(
        doc_ref,
        allowed_spdx={"DocumentRef-spdx-tool-1.2:LicenseRef-Custom-1"},
        denied_spdx=set(),
        catalog=cat,
    )
    assert res_docref.allowed is True

    # Case insensitivity and + suffix
    r_ci = evaluate_spdx_policy(
        parse_spdx_expression("mit or apache-2.0", cat),
        allowed_spdx={"MIT"},
        denied_spdx=set(),
        catalog=cat,
    )
    assert r_ci.allowed is True

    r_plus = evaluate_spdx_policy(
        parse_spdx_expression("GPL-2.0+", cat),
        allowed_spdx={"MIT"},
        denied_spdx={"GPL-2.0"},
        catalog=cat,
    )
    assert r_plus.allowed is False


def test_unknown_branch_in_or_warns_without_failing_valid_branch() -> None:
    cat = SpdxCatalog.load_default()
    res = evaluate_spdx_policy(
        parse_spdx_expression("MIT OR UnknownFake-1.0", cat),
        allowed_spdx={"MIT"},
        denied_spdx=set(),
        catalog=cat,
    )
    assert res.allowed is True
    assert any("UnknownFake-1.0" in w for w in res.warnings)


def test_none_noassertion_standalone_only_and_malformed_tokens_raise() -> None:
    cat = SpdxCatalog.load_default()
    # Standalone NONE / NOASSERTION parse as atoms but fail policy
    for special in ("NONE", "NOASSERTION"):
        res = evaluate_spdx_policy(
            parse_spdx_expression(special, cat),
            allowed_spdx={"MIT"},
            denied_spdx=set(),
            catalog=cat,
        )
        assert res.allowed is False
        assert special in res.unknown_units

    # NONE / NOASSERTION inside compound expressions or malformed tokens MUST raise SpdxParseError
    for bad in (
        "",
        "MIT AND",
        "(MIT OR Apache-2.0",
        "AND MIT",
        "MIT OR NONE",
        "NOASSERTION AND MIT",
        "MIT++",
        "MIT+extra",
        "foo_bar",
        "DocumentRef-x:InvalidRef",
        "MIT OR foo_bar",
        "MIT WITH LLVM-exception+",
    ):
        with pytest.raises(SpdxParseError):
            parse_spdx_expression(bad, cat)


def test_depth_and_token_limits_prevent_recursion_crash() -> None:
    cat = SpdxCatalog.load_default()
    deep = "(" * (MAX_DEPTH + 5) + "MIT" + ")" * (MAX_DEPTH + 5)
    with pytest.raises(SpdxParseError, match="depth"):
        parse_spdx_expression(deep, cat)

    huge = " OR ".join(["MIT"] * (MAX_TOKENS // 2 + 5))
    with pytest.raises(SpdxParseError, match="token"):
        parse_spdx_expression(huge, cat)


def test_parse_atomic_spdx_unit_validation() -> None:
    cat = SpdxCatalog.load_default()
    atom = parse_atomic_spdx_unit("gpl-3.0-only", cat)
    assert atom.canonical() == "GPL-3.0-only"

    for invalid_unit in ("MIT OR Apache-2.0", "UnknownFake-9.9", "NONE", "MIT WITH FakeExc"):
        with pytest.raises(SpdxParseError):
            parse_atomic_spdx_unit(invalid_unit, cat)
