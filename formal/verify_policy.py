"""Z3 SMT formal proofs for cra-readiness-kit SPDX, SBOM, OpenVEX, and RFC 9116 invariants.

Each theorem models the decision predicates implemented in
``actions/cra-sbom-vex/scripts/{spdx_parser,validate_cra_bundle}.py`` over unconstrained
symbolic inputs and checks:
  1. Non-vacuity: both accepted/valid and rejected/invalid executions are satisfiable.
  2. Safety: no symbolic assignment can produce an accepted violation (UNSAT).
"""

from __future__ import annotations

import sys
from dataclasses import dataclass

from z3 import And, Bool, If, Int, Not, Or, Solver, sat, unsat


@dataclass(frozen=True)
class ProofResult:
    name: str
    proved: bool
    detail: str


def _prove_transition_safety(
    name: str,
    model: list[object],
    *,
    witness_accept: object,
    witness_reject: object,
    bad_state: object,
) -> ProofResult:
    """Verify non-vacuity (both accept and reject reachable) and UNSAT of bad_state."""
    for label, witness in (("accept", witness_accept), ("reject", witness_reject)):
        s = Solver()
        s.add(*model)
        s.add(witness)
        if s.check() != sat:
            return ProofResult(name, False, f"Vacuous model: {label} witness is unsatisfiable.")

    solver = Solver()
    solver.add(*model)
    solver.add(bad_state)
    result = solver.check()
    if result == unsat:
        return ProofResult(name, True, "UNSAT (no counterexample exists; accept/reject reachable)")
    return ProofResult(name, False, f"Counterexample found: {solver.model()}")


def prove_t1_spdx_deny_overrides_allow() -> ProofResult:
    """T1: Deny overrides allow; NONE/NOASSERTION and unknown unexempted atoms always fail."""
    is_none_or_noassert = Bool("is_none_or_noassert")
    is_exempt = Bool("is_exempt")
    in_deny = Bool("in_deny")
    in_allow = Bool("in_allow")
    lic_known = Bool("lic_known")
    exc_known = Bool("exc_known")
    allowed = Bool("allowed")

    # Matches spdx_parser.evaluate_spdx_policy() atom branch verbatim.
    atom_eval = If(
        is_none_or_noassert,
        False,
        If(
            is_exempt,
            True,
            If(
                in_deny,
                False,
                If(Or(Not(lic_known), Not(exc_known)), False, in_allow),
            ),
        ),
    )

    model: list[object] = [allowed == atom_eval]
    bad_state = And(
        allowed,
        Or(
            is_none_or_noassert,
            And(Not(is_exempt), in_deny),
            And(Not(is_exempt), Or(Not(lic_known), Not(exc_known))),
            And(Not(is_exempt), Not(in_allow)),
        ),
    )
    return _prove_transition_safety(
        "T1_spdx_deny_overrides_allow_and_fail_closed",
        model,
        witness_accept=And(allowed, Not(is_exempt)),
        witness_reject=And(in_allow, in_deny, Not(is_exempt), Not(allowed)),
        bad_state=bad_state,
    )


def prove_t2_spdx_compound_monotonicity() -> ProofResult:
    """T2: SPDX AND/OR algebra is monotonic and conjoining a failing branch never passes."""
    a = Bool("a")
    b = Bool("b")
    c = Bool("c")
    and_ab = Bool("and_ab")
    or_ab = Bool("or_ab")
    compound = Bool("compound")

    model: list[object] = [
        and_ab == And(a, b),
        or_ab == Or(a, b),
        compound == And(or_ab, c),
    ]
    bad_state = Or(
        And(and_ab, Or(Not(a), Not(b))),
        And(or_ab, Not(a), Not(b)),
        And(compound, Not(c)),
        And(compound, Not(a), Not(b)),
    )
    return _prove_transition_safety(
        "T2_spdx_compound_boolean_soundness",
        model,
        witness_accept=compound,
        witness_reject=And(or_ab, Not(c), Not(compound)),
        bad_state=bad_state,
    )


def prove_t3_sbom_monotonic_error_aggregation() -> ProofResult:
    """T3: Adding any error finding to ValidationReport can never flip exit_code to 0."""
    err_before = Bool("err_before")
    schema_valid_before = Bool("schema_valid_before")
    new_finding_is_error = Bool("new_finding_is_error")
    new_finding_is_schema = Bool("new_finding_is_schema")
    err_after = Bool("err_after")
    schema_valid_after = Bool("schema_valid_after")
    exit_zero_after = Bool("exit_zero_after")

    model: list[object] = [
        If(Not(schema_valid_before), err_before, True),
        err_after == Or(err_before, new_finding_is_error),
        schema_valid_after
        == And(schema_valid_before, Not(And(new_finding_is_error, new_finding_is_schema))),
        exit_zero_after == Not(err_after),
    ]
    bad_state = Or(
        And(err_before, exit_zero_after),
        And(new_finding_is_error, exit_zero_after),
        And(Not(schema_valid_before), schema_valid_after),
        And(Not(schema_valid_after), exit_zero_after),
    )
    return _prove_transition_safety(
        "T3_sbom_monotonic_error_aggregation",
        model,
        witness_accept=exit_zero_after,
        witness_reject=And(Not(err_before), new_finding_is_error, Not(exit_zero_after)),
        bad_state=bad_state,
    )


def prove_t4_openvex_triage_soundness() -> ProofResult:
    """T4: OpenVEX v0.2.0 rejects empty statements, invalid justifications, and strict orphans."""
    stmt_count = Int("stmt_count")
    is_not_affected = Bool("is_not_affected")
    justification_present = Bool("justification_present")
    justification_valid = Bool("justification_valid")
    has_impact_statement = Bool("has_impact_statement")
    matches_sbom = Bool("matches_sbom")
    orphan_mode_strict = Bool("orphan_mode_strict")
    vex_valid = Bool("vex_valid")

    # Matches validate_openvex(): invalid justification is rejected even with impact_statement.
    not_affected_ok = And(
        If(justification_present, justification_valid, True),
        Or(And(justification_present, justification_valid), has_impact_statement),
    )

    model: list[object] = [
        stmt_count >= 0,
        # A justification cannot be valid unless it is present.
        If(justification_valid, justification_present, True),
        vex_valid
        == And(
            stmt_count >= 1,
            If(is_not_affected, not_affected_ok, True),
            If(orphan_mode_strict, matches_sbom, True),
        ),
    ]
    bad_state = And(
        vex_valid,
        Or(
            stmt_count == 0,
            And(is_not_affected, justification_present, Not(justification_valid)),
            And(is_not_affected, Not(justification_present), Not(has_impact_statement)),
            And(orphan_mode_strict, Not(matches_sbom)),
        ),
    )
    return _prove_transition_safety(
        "T4_openvex_triage_and_strict_orphan_soundness",
        model,
        witness_accept=And(vex_valid, is_not_affected, orphan_mode_strict),
        witness_reject=And(
            is_not_affected, justification_present, Not(justification_valid), has_impact_statement,
            Not(vex_valid),
        ),
        bad_state=bad_state,
    )


def prove_t5_rfc9116_security_txt_guards() -> ProofResult:
    """T5: RFC 9116 validation rejects expired, unsafe-URI, duplicate-lang, or smuggled files."""
    now_ts = Int("now_ts")
    expires_ts = Int("expires_ts")
    has_contact = Bool("has_contact")
    contact_uri_safe = Bool("contact_uri_safe")
    has_expires = Bool("has_expires")
    preferred_lang_count = Int("preferred_lang_count")
    has_forbidden_line_sep = Bool("has_forbidden_line_sep")
    valid = Bool("valid")

    model: list[object] = [
        now_ts >= 0,
        preferred_lang_count >= 0,
        valid
        == And(
            Not(has_forbidden_line_sep),
            has_contact,
            contact_uri_safe,
            has_expires,
            expires_ts > now_ts,
            preferred_lang_count <= 1,
        ),
    ]
    bad_state = And(
        valid,
        Or(
            has_forbidden_line_sep,
            Not(has_contact),
            Not(contact_uri_safe),
            Not(has_expires),
            expires_ts <= now_ts,
            preferred_lang_count > 1,
        ),
    )
    return _prove_transition_safety(
        "T5_rfc9116_security_txt_expiry_and_uri_guards",
        model,
        witness_accept=valid,
        witness_reject=And(preferred_lang_count == 2, Not(valid)),
        bad_state=bad_state,
    )


def verify_model_implementation_correspondence() -> ProofResult:
    """Cross-check SMT decision boundaries directly against the Python validator implementation."""
    from datetime import datetime
    from pathlib import Path

    scripts_dir = str(Path(__file__).resolve().parents[1] / "actions" / "cra-sbom-vex" / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)

    from spdx_parser import SpdxCatalog, evaluate_spdx_policy, parse_spdx_expression
    from validate_cra_bundle import (
        UTC,
        SbomIdentityIndex,
        ValidationReport,
        validate_openvex,
        validate_security_txt,
    )

    cat = SpdxCatalog.load_default()
    # T1 correspondence: deny overrides allow
    res_deny = evaluate_spdx_policy(
        parse_spdx_expression("MIT", cat), allowed_spdx={"MIT"}, denied_spdx={"MIT"}, catalog=cat
    )
    if res_deny.allowed:
        return ProofResult(
            "C1_model_impl_correspondence", False, "SPDX deny did not override allow"
        )

    # T4 correspondence: valid envelope with invalid justification + valid impact_statement
    # MUST be rejected specifically with VEX_INVALID (and accepted when justification is valid).
    base_sbom_idx = SbomIdentityIndex(
        product_exact={"pkg:pypi/demo@1.0.0"},
        product_unversioned={"pkg:pypi/demo"},
        component_exact=set(),
        component_unversioned=set(),
    )
    rep_vex_ok = ValidationReport()
    validate_openvex(
        {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://example.org/vex/1",
            "author": "Sec",
            "timestamp": "2026-12-13T12:00:00Z",
            "version": 1,
            "statements": [
                {
                    "vulnerability": {"name": "CVE-2026-0001"},
                    "products": [{"@id": "pkg:pypi/demo@1.0.0"}],
                    "status": "not_affected",
                    "justification": "vulnerable_code_not_in_execute_path",
                    "impact_statement": "Not reachable.",
                }
            ],
        },
        sbom_index=base_sbom_idx,
        orphan_mode="fail",
        report=rep_vex_ok,
    )
    if rep_vex_ok.exit_code() != 0:
        return ProofResult(
            "C1_model_impl_correspondence",
            False,
            f"validate_openvex rejected valid baseline statement: {rep_vex_ok.findings}",
        )

    rep_vex = ValidationReport()
    validate_openvex(
        {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://example.org/vex/1",
            "author": "Sec",
            "timestamp": "2026-12-13T12:00:00Z",
            "version": 1,
            "statements": [
                {
                    "vulnerability": {"name": "CVE-2026-0001"},
                    "products": [{"@id": "pkg:pypi/demo@1.0.0"}],
                    "status": "not_affected",
                    "justification": "bogus_justification",
                    "impact_statement": "Not reachable.",
                }
            ],
        },
        sbom_index=base_sbom_idx,
        orphan_mode="fail",
        report=rep_vex,
    )
    if not any(f.code == "VEX_INVALID" for f in rep_vex.findings):
        return ProofResult(
            "C1_model_impl_correspondence",
            False,
            "validate_openvex accepted invalid justification with impact_statement",
        )

    # T5 correspondence: duplicate Preferred-Languages rejected
    rep_sec = ValidationReport()
    now = datetime(2026, 12, 13, 12, 0, 0, tzinfo=UTC)
    validate_security_txt(
        "Contact: https://example.org/sec\nExpires: 2027-03-01T00:00:00Z\n"
        "Preferred-Languages: en\nPreferred-Languages: fr\n",
        now=now,
        report=rep_sec,
    )
    if rep_sec.exit_code() == 0:
        return ProofResult(
            "C1_model_impl_correspondence", False, "validate_security_txt accepted duplicate langs"
        )

    return ProofResult(
        "C1_model_impl_correspondence",
        True,
        "Verified SMT boundary correspondence against spdx_parser and validate_cra_bundle",
    )


def run_all_proofs() -> list[ProofResult]:
    return [
        prove_t1_spdx_deny_overrides_allow(),
        prove_t2_spdx_compound_monotonicity(),
        prove_t3_sbom_monotonic_error_aggregation(),
        prove_t4_openvex_triage_soundness(),
        prove_t5_rfc9116_security_txt_guards(),
        verify_model_implementation_correspondence(),
    ]


def main() -> int:
    results = run_all_proofs()
    failed = 0
    for res in results:
        status = "PROVED" if res.proved else "FAILED"
        print(f"[{status}] {res.name}: {res.detail}")
        if not res.proved:
            failed += 1
    print(f"Summary: {len(results) - failed}/{len(results)} Z3 SMT theorems proved.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
